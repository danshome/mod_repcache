// SPDX-License-Identifier: Apache-2.0
#include "rs_store.hpp"

#include <algorithm>
#include <deque>
#include <functional>
#include <iterator>
#include <limits>
#include <mutex>
#include <set>
#include <utility>

#include "rs_tag.hpp"
#include "rs_wire.hpp"

namespace rs {

uint64_t record_cost(size_t context, size_t key, size_t value) {
    return record_overhead + context + key + value + tombstone_overhead + context + key;
}

uint64_t tombstone_cost(size_t context, size_t key) { return tombstone_overhead + context + key; }

uint64_t touch_cost(size_t context) { return tombstone_overhead + context; }

namespace {

int64_t saturating_add(int64_t a, int64_t b) {
    return b > 0 && a > std::numeric_limits<int64_t>::max() - b ? std::numeric_limits<int64_t>::max() : a + b;
}

}  // namespace

Status Store::validate(const Config& c) {
    if (c.binding.empty() || c.binding.size() > 255) return Status::invalid;
    if (c.classes.empty()) return Status::invalid;
    if (c.tombstone_seconds <= 0) return Status::invalid;
    if (c.default_class >= c.classes.size()) return Status::invalid;
    // The encoder keeps context and key lengths in 16 bits.
    constexpr uint32_t width = 65535;
    if (c.max_context == 0 || c.max_context > width) return Status::invalid;
    if (c.max_key == 0 || c.max_key > width) return Status::invalid;
    for (const auto& k : c.classes) {
        if (k.bytes == 0) return Status::invalid;
        // The largest record must stay decodable.
        if (uint64_t{c.max_context} + c.max_key + k.max_value > max_item) return Status::invalid;
    }
    std::set<std::string> names;
    for (const auto& entry : c.contexts) {
        if (entry.second >= c.classes.size()) return Status::invalid;
        if (!names.insert(entry.first).second) return Status::invalid;
    }
    return Status::ok;
}

Store::Store(Config c) : config_(std::move(c)), usage_(config_.classes.size()) {
    for (const auto& entry : config_.contexts) class_by_context_.emplace(entry.first, entry.second);
    for (size_t i = 0; i < usage_.size(); ++i) usage_[i].limit = config_.classes[i].bytes;
}

bool Store::Ledger::reserve(uint64_t bytes) {
    uint64_t used = counters_.used.load(std::memory_order_relaxed);
    do {
        if (used > counters_.limit || bytes > counters_.limit - used) return false;
    } while (!counters_.used.compare_exchange_weak(used, used + bytes, std::memory_order_relaxed));
    reserved_ += static_cast<int64_t>(bytes);
    return true;
}

bool Store::Ledger::charge(uint64_t bytes) {
    const int64_t net = bytes_ + static_cast<int64_t>(bytes);
    if (net > reserved_ && !reserve(static_cast<uint64_t>(net - reserved_))) return false;
    bytes_ = net;
    return true;
}

void Store::Ledger::commit() {
    // Unsigned addition wraps, so adding a negative difference subtracts it.
    counters_.used.fetch_add(static_cast<uint64_t>(bytes_ - reserved_), std::memory_order_relaxed);
    counters_.records.fetch_add(static_cast<uint64_t>(records), std::memory_order_relaxed);
    counters_.tombstones.fetch_add(static_cast<uint64_t>(tombstones), std::memory_order_relaxed);
    bytes_ = reserved_ = records = tombstones = 0;
}

unsigned Store::class_of(std::string_view context) const {
    auto it = class_by_context_.find(context);
    return it == class_by_context_.end() ? config_.default_class : it->second;
}

// The hash only picks a lock. A context is still found by its exact bytes.
Store::Stripe& Store::stripe_of(std::string_view context) const {
    return stripes_[std::hash<std::string_view>{}(context) % stripe_count];
}

bool Store::within_limits(const Op& op) const {
    return !op.context.empty() && !op.key.empty() && op.context.size() <= config_.max_context &&
           op.key.size() <= config_.max_key;
}

uint64_t Store::tag_of(const std::string& context, const std::string& key, const Record& r) const {
    Item item;
    item.kind = Item::record;
    item.context = context;
    item.key = key;
    item.value = r.value;
    item.version = r.version;
    item.expires = r.expires;
    item.incarnation = r.incarnation;
    item.stamp = r.stamp;
    return item_tag(config_.binding, item);
}

int64_t Store::effective_expires(const Stripe& s, std::string_view context, const Record& r) const {
    const auto t = s.touches.find(context);
    return t != s.touches.end() && r.stamp < t->second.stamp ? t->second.expires : r.expires;
}

Store::Decision Store::decide(const Stripe& s, const Op& op, int64_t now) const {
    Decision d;
    d.cls = class_of(op.context);
    if (op.kind == Op::remove_context || op.kind == Op::touch) {
        if (!op.context.empty() && op.context.size() <= config_.max_context &&
            newer_than_context(s, op.context, op.stamp))
            d.status = Status::ok;
        return d;
    }
    if (op.kind != Op::create && op.kind != Op::update && op.kind != Op::remove) return d;
    if (!within_limits(op)) return d;
    if (!newer_than_key(s, op.context, op.key, op.stamp)) return d;  // invalid: a stale stamp
    const auto table = s.records.find(op.context);
    if (table != s.records.end()) {
        const auto it = table->second.find(op.key);
        if (it != table->second.end()) {
            d.found = &it->second;
            d.old_cost = record_cost(op.context.size(), op.key.size(), it->second.value.size());
        }
    }
    const bool live = d.found != nullptr && effective_expires(s, op.context, *d.found) > now;
    const ClassCounters& u = usage_[d.cls];
    // A record stored in a context that holds none releases the charge of the
    // context's touch entry.
    const auto touch = table == s.records.end() ? s.touches.find(op.context) : s.touches.end();
    d.touch_credit = touch != s.touches.end() && touch->second.charged ? touch_cost(op.context.size()) : 0;
    // Other stripes change the class while this one is held, so this answers
    // for the moment it is asked. apply settles it by reserving.
    const auto fits = [&](bool frees_old) {
        const uint64_t released = (frees_old ? d.old_cost : 0) + d.touch_credit;
        if (d.new_cost <= released) return true;
        const uint64_t used = u.used.load(std::memory_order_relaxed);
        return used <= u.limit && d.new_cost - released <= u.limit - used;
    };

    if (op.kind == Op::remove) {
        d.drop_old = live;
        d.status = live ? Status::ok : Status::missing;
        if (live) d.covered_expiry = effective_expires(s, op.context, *d.found);
        return d;
    }
    if (op.kind == Op::create) {
        if (live) {
            d.status = Status::exists;
            return d;
        }
        if (op.value.size() > config_.classes[d.cls].max_value) {
            d.status = Status::too_large;
            return d;
        }
        if (op.expires <= now) {  // already expired: nothing to keep
            d.status = Status::ok;
            return d;
        }
        d.new_cost = record_cost(op.context.size(), op.key.size(), op.value.size());
        d.drop_old = d.found != nullptr;  // replaces an expired record
        d.status = fits(d.drop_old) ? Status::ok : Status::no_room;
        d.store = d.status == Status::ok;
        d.version = 1;
        return d;
    }
    // update
    if (!live) {
        d.status = Status::missing;
        return d;
    }
    if (op.expected_version != 0 && op.expected_version != d.found->version) {
        d.status = Status::conflict;
        return d;
    }
    if (d.found->version == std::numeric_limits<int32_t>::max()) return d;  // invalid: would wrap
    if (op.value.size() > config_.classes[d.cls].max_value) {
        d.status = Status::too_large;
        return d;
    }
    d.new_cost = record_cost(op.context.size(), op.key.size(), op.value.size());
    d.drop_old = true;
    d.status = fits(true) ? Status::ok : Status::no_room;
    d.store = d.status == Status::ok;
    d.version = d.found->version + 1;
    return d;
}

bool Store::newer_than_key(const Stripe& s, std::string_view context, std::string_view key,
                           const Stamp& stamp) const {
    const auto floor = s.context_tombs.find(context);
    if (floor != s.context_tombs.end() && !(floor->second.stamp < stamp)) return false;
    const auto tombs = s.tombs.find(context);
    if (tombs != s.tombs.end()) {
        const auto tomb = tombs->second.find(key);
        if (tomb != tombs->second.end() && !(tomb->second.stamp < stamp)) return false;
    }
    const auto table = s.records.find(context);
    if (table != s.records.end()) {
        const auto r = table->second.find(key);
        if (r != table->second.end() && !(r->second.incarnation < stamp && r->second.stamp < stamp))
            return false;
    }
    return true;
}

bool Store::newer_than_context(const Stripe& s, std::string_view context, const Stamp& stamp) const {
    const auto floor = s.context_tombs.find(context);
    if (floor != s.context_tombs.end() && !(floor->second.stamp < stamp)) return false;
    const auto touch = s.touches.find(context);
    if (touch != s.touches.end() && !(touch->second.stamp < stamp)) return false;
    const auto tombs = s.tombs.find(context);
    if (tombs != s.tombs.end())
        for (const auto& entry : tombs->second)
            if (!(entry.second.stamp < stamp)) return false;
    const auto table = s.records.find(context);
    if (table != s.records.end())
        for (const auto& entry : table->second)
            if (!(entry.second.incarnation < stamp && entry.second.stamp < stamp)) return false;
    return true;
}

ReadResult Store::read(std::string_view context, std::string_view key, int64_t now) const {
    ReadResult out;
    if (context.empty() || key.empty() || context.size() > config_.max_context ||
        key.size() > config_.max_key)
        return out;
    const Stripe& s = stripe_of(context);
    std::shared_lock lock(s.mutex);
    const auto table = s.records.find(context);
    if (table == s.records.end()) return out;
    const auto it = table->second.find(key);
    if (it == table->second.end()) return out;
    const Record& r = it->second;
    const int64_t expires = effective_expires(s, table->first, r);
    if (expires <= now) return out;
    if (tag_of(table->first, it->first, r) != r.tag) {
        corrupt_.fetch_add(1, std::memory_order_relaxed);
        out.status = Status::corrupt;
        return out;
    }
    out.status = Status::ok;
    out.version = r.version;
    out.expires = expires;
    out.value = r.value;
    return out;
}

Status Store::check(const Op& op, int64_t now) const {
    const Stripe& s = stripe_of(op.context);
    std::shared_lock lock(s.mutex);
    return decide(s, op, now).status;
}

Status Store::apply(const Op& op, int64_t now, int32_t* version) {
    Stripe& s = stripe_of(op.context);
    std::unique_lock lock(s.mutex);
    const Decision d = decide(s, op, now);
    ClassCounters& u = usage_[d.cls];
    Ledger ledger(u);  // committed before the lock is released
    if (d.status == Status::ok && op.kind == Op::remove_context) {
        drop_context(s, op, now, ledger);
        return Status::ok;
    }
    if (d.status == Status::ok && op.kind == Op::touch) {
        apply_touch(s, op, now);
        return Status::ok;
    }
    Status status = d.status;
    if (d.store) {
        // The class may have filled from another stripe since decide looked, so
        // take what the record adds beyond what storing it frees before
        // anything changes.
        const uint64_t released = (d.drop_old ? d.old_cost : 0) + d.touch_credit;
        if (d.new_cost > released && !ledger.reserve(d.new_cost - released)) status = Status::no_room;
    }
    if (status == Status::no_room) u.refused.fetch_add(1, std::memory_order_relaxed);
    if (status != Status::ok) return status;

    // d.found dies with the erase below, so keep what the new record inherits.
    const Stamp incarnation = op.kind == Op::update ? d.found->incarnation : op.stamp;
    if (d.drop_old) {
        const auto table = s.records.find(op.context);
        table->second.erase(op.key);  // present whenever drop_old is set
        ledger.release(d.old_cost);
        --ledger.records;
        if (table->second.empty()) s.records.erase(table);  // the touch entry stays: see sweep
    }
    if (op.kind == Op::remove) {
        // The tombstone takes the reserve the record just released, or the place
        // of the key's older tombstone. Its keep_until is fixed here, from the
        // expiry it covers and the tombstone it replaces, and never changes after.
        Tomb t{op.stamp, std::max(saturating_add(now, config_.tombstone_seconds),
                                  saturating_add(d.covered_expiry, config_.clock_tolerance))};
        const auto slot = s.tombs[op.context].try_emplace(op.key);
        if (slot.second) {
            ledger.add(tombstone_cost(op.context.size(), op.key.size()));
            ++ledger.tombstones;
        } else {
            t.keep_until = std::max(t.keep_until, slot.first->second.keep_until);
        }
        slot.first->second = t;
    }
    if (!d.store) {
        settle_touch(s, op.context, ledger);
        return Status::ok;
    }

    Record r;
    r.value = op.value;
    r.version = d.version;
    r.expires = op.expires;
    r.incarnation = incarnation;
    r.stamp = op.stamp;
    r.tag = tag_of(op.context, op.key, r);
    s.records[op.context].emplace(op.key, std::move(r));
    ledger.add(d.new_cost);
    ++ledger.records;
    settle_touch(s, op.context, ledger);
    if (version != nullptr) *version = d.version;
    return Status::ok;
}

void Store::drop_context(Stripe& s, const Op& op, int64_t now, Ledger& ledger) {
    // The stamp is newer than everything the context holds, so all of it goes
    // and one context tombstone stays. Its keep_until is fixed here, from the
    // expiries and tombstones it covers, and never changes after.
    const std::string& context = op.context;
    int64_t keep_until = saturating_add(now, config_.tombstone_seconds);
    const auto table = s.records.find(context);
    if (table != s.records.end()) {
        int64_t latest = 0;
        for (const auto& entry : table->second)
            latest = std::max(latest, effective_expires(s, context, entry.second));
        keep_until = std::max(keep_until, saturating_add(latest, config_.clock_tolerance));
    }
    const auto tombs = s.tombs.find(context);
    if (tombs != s.tombs.end())
        for (const auto& entry : tombs->second) keep_until = std::max(keep_until, entry.second.keep_until);
    clear_covered(s, context, op.stamp, ledger);

    const auto existing = s.context_tombs.find(context);
    if (existing != s.context_tombs.end()) {
        existing->second = ContextTomb{op.stamp, std::max(keep_until, existing->second.keep_until)};
        return;
    }
    // Whatever the context held was charged at least one tombstone's cost, so
    // this is refused only when there was nothing to delete.
    if (!ledger.charge(touch_cost(context.size()))) return;
    ++ledger.tombstones;
    s.context_tombs.emplace(context, ContextTomb{op.stamp, keep_until});
}

void Store::clear_covered(Stripe& s, const std::string& context, const Stamp& floor, Ledger& ledger) {
    const auto table = s.records.find(context);
    if (table != s.records.end()) {
        for (auto it = table->second.begin(); it != table->second.end();) {
            if (floor < it->second.incarnation) {
                ++it;
                continue;
            }
            ledger.release(record_cost(context.size(), it->first.size(), it->second.value.size()));
            --ledger.records;
            it = table->second.erase(it);
        }
        if (table->second.empty()) s.records.erase(table);
    }
    const auto tombs = s.tombs.find(context);
    if (tombs != s.tombs.end()) {
        for (auto it = tombs->second.begin(); it != tombs->second.end();) {
            if (floor < it->second.stamp) {
                ++it;
                continue;
            }
            ledger.release(tombstone_cost(context.size(), it->first.size()));
            --ledger.tombstones;
            it = tombs->second.erase(it);
        }
        if (tombs->second.empty()) s.tombs.erase(tombs);
    }
    const auto touch = s.touches.find(context);
    if (touch != s.touches.end() && !(floor < touch->second.stamp)) {
        if (touch->second.charged) ledger.release(touch_cost(context.size()));
        s.touches.erase(touch);
    }
    settle_touch(s, context, ledger);  // a newer touch is charged once its context is empty
}

void Store::settle_touch(Stripe& s, std::string_view context, Ledger& ledger) {
    const auto t = s.touches.find(context);
    if (t == s.touches.end()) return;
    const bool empty = s.records.find(context) == s.records.end();
    if (empty == t->second.charged) return;
    // Charging follows the removal of the context's last record, which freed at
    // least this much in the same class and the same ledger, so the class never
    // goes over its limit.
    if (empty) {
        ledger.add(touch_cost(context.size()));
    } else {
        ledger.release(touch_cost(context.size()));
    }
    t->second.charged = empty;
}

void Store::apply_touch(Stripe& s, const Op& op, int64_t now) {
    const auto table = s.records.find(op.context);
    if (table == s.records.end()) return;
    const bool covers_live = std::any_of(table->second.begin(), table->second.end(), [&](const auto& e) {
        return effective_expires(s, op.context, e.second) > now;
    });
    if (!covers_live) return;  // no live record: nothing is stored
    // The context holds records here, so the entry is not charged.
    s.touches[op.context] = Touch{op.stamp, op.expires, false};
}

void Store::sweep(int64_t now) {
    // One ledger per class, committed before each stripe's lock is released.
    std::deque<Ledger> ledgers;
    for (ClassCounters& u : usage_) ledgers.emplace_back(u);
    for (Stripe& s : stripes_) {
        std::unique_lock lock(s.mutex);
        for (auto table = s.records.begin(); table != s.records.end();) {
            Ledger& ledger = ledgers[class_of(table->first)];
            for (auto it = table->second.begin(); it != table->second.end();) {
                if (effective_expires(s, table->first, it->second) <= now) {
                    ledger.release(record_cost(table->first.size(), it->first.size(), it->second.value.size()));
                    --ledger.records;
                    it = table->second.erase(it);
                } else {
                    ++it;
                }
            }
            table = table->second.empty() ? s.records.erase(table) : std::next(table);
        }
        for (auto table = s.tombs.begin(); table != s.tombs.end();) {
            Ledger& ledger = ledgers[class_of(table->first)];
            for (auto it = table->second.begin(); it != table->second.end();) {
                if (it->second.keep_until <= now) {
                    ledger.release(tombstone_cost(table->first.size(), it->first.size()));
                    --ledger.tombstones;
                    it = table->second.erase(it);
                } else {
                    ++it;
                }
            }
            table = table->second.empty() ? s.tombs.erase(table) : std::next(table);
        }
        for (auto it = s.context_tombs.begin(); it != s.context_tombs.end();) {
            if (it->second.keep_until <= now) {
                Ledger& ledger = ledgers[class_of(it->first)];
                ledger.release(touch_cost(it->first.size()));
                --ledger.tombstones;
                it = s.context_tombs.erase(it);
            } else {
                ++it;
            }
        }
        // A touch entry is dropped here by state alone, so every store keeps or
        // drops it by the same rule.
        // A kept entry whose context was just emptied starts to be charged.
        for (auto t = s.touches.begin(); t != s.touches.end();) {
            Ledger& ledger = ledgers[class_of(t->first)];
            settle_touch(s, t->first, ledger);
            if (t->second.charged && t->second.expires <= now) {
                ledger.release(touch_cost(t->first.size()));
                t = s.touches.erase(t);
            } else {
                ++t;
            }
        }
        for (Ledger& ledger : ledgers) ledger.commit();
    }
}

ClassUsage Store::usage(unsigned class_index) const {
    ClassUsage out;
    if (class_index >= usage_.size()) return out;
    const ClassCounters& u = usage_[class_index];
    out.used = u.used.load(std::memory_order_relaxed);
    out.limit = u.limit;
    out.records = u.records.load(std::memory_order_relaxed);
    out.tombstones = u.tombstones.load(std::memory_order_relaxed);
    out.refused = u.refused.load(std::memory_order_relaxed);
    return out;
}

uint64_t Store::tombstone_count() const {
    uint64_t total = 0;
    for (const auto& u : usage_) total += u.tombstones.load(std::memory_order_relaxed);
    return total;
}

uint64_t Store::corrupt_count() const { return corrupt_.load(std::memory_order_relaxed); }

}  // namespace rs
