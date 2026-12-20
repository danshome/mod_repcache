// SPDX-License-Identifier: Apache-2.0
#include "rs_store.hpp"

#include <algorithm>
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

unsigned Store::class_of(std::string_view context) const {
    auto it = class_by_context_.find(context);
    return it == class_by_context_.end() ? config_.default_class : it->second;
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

int64_t Store::effective_expires(std::string_view context, const Record& r) const {
    const auto t = touches_.find(context);
    return t != touches_.end() && r.stamp < t->second.stamp ? t->second.expires : r.expires;
}

Store::Decision Store::decide(const Op& op, int64_t now) const {
    Decision d;
    if (op.kind == Op::remove_context || op.kind == Op::touch) {
        if (!op.context.empty() && op.context.size() <= config_.max_context &&
            newer_than_context(op.context, op.stamp))
            d.status = Status::ok;
        return d;
    }
    if (op.kind != Op::create && op.kind != Op::update && op.kind != Op::remove) return d;
    if (!within_limits(op)) return d;
    if (!newer_than_key(op.context, op.key, op.stamp)) return d;  // invalid: a stale stamp
    d.cls = class_of(op.context);
    const auto table = records_.find(op.context);
    if (table != records_.end()) {
        const auto it = table->second.find(op.key);
        if (it != table->second.end()) {
            d.found = &it->second;
            d.old_cost = record_cost(op.context.size(), op.key.size(), it->second.value.size());
        }
    }
    const bool live = d.found != nullptr && effective_expires(op.context, *d.found) > now;
    const ClassUsage& u = usage_[d.cls];
    // A record stored in a context that holds none releases the charge of the
    // context's touch entry.
    const auto touch = table == records_.end() ? touches_.find(op.context) : touches_.end();
    const uint64_t touch_credit =
        touch != touches_.end() && touch->second.charged ? touch_cost(op.context.size()) : 0;
    const auto fits = [&](bool frees_old) {
        const uint64_t base = u.used - (frees_old ? d.old_cost : 0) - touch_credit;
        return base <= u.limit && d.new_cost <= u.limit - base;
    };

    if (op.kind == Op::remove) {
        d.drop_old = live;
        d.status = live ? Status::ok : Status::missing;
        if (live) d.covered_expiry = effective_expires(op.context, *d.found);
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

bool Store::newer_than_key(std::string_view context, std::string_view key, const Stamp& stamp) const {
    const auto floor = context_tombs_.find(context);
    if (floor != context_tombs_.end() && !(floor->second.stamp < stamp)) return false;
    const auto tombs = tombs_.find(context);
    if (tombs != tombs_.end()) {
        const auto tomb = tombs->second.find(key);
        if (tomb != tombs->second.end() && !(tomb->second.stamp < stamp)) return false;
    }
    const auto table = records_.find(context);
    if (table != records_.end()) {
        const auto r = table->second.find(key);
        if (r != table->second.end() && !(r->second.incarnation < stamp && r->second.stamp < stamp))
            return false;
    }
    return true;
}

bool Store::newer_than_context(std::string_view context, const Stamp& stamp) const {
    const auto floor = context_tombs_.find(context);
    if (floor != context_tombs_.end() && !(floor->second.stamp < stamp)) return false;
    const auto touch = touches_.find(context);
    if (touch != touches_.end() && !(touch->second.stamp < stamp)) return false;
    const auto tombs = tombs_.find(context);
    if (tombs != tombs_.end())
        for (const auto& entry : tombs->second)
            if (!(entry.second.stamp < stamp)) return false;
    const auto table = records_.find(context);
    if (table != records_.end())
        for (const auto& entry : table->second)
            if (!(entry.second.incarnation < stamp && entry.second.stamp < stamp)) return false;
    return true;
}

bool Store::charge(ClassUsage& u, uint64_t bytes) {
    if (u.used > u.limit || bytes > u.limit - u.used) return false;
    u.used += bytes;
    return true;
}

ReadResult Store::read(std::string_view context, std::string_view key, int64_t now) const {
    ReadResult out;
    if (context.empty() || key.empty() || context.size() > config_.max_context ||
        key.size() > config_.max_key)
        return out;
    std::shared_lock lock(mutex_);
    const auto table = records_.find(context);
    if (table == records_.end()) return out;
    const auto it = table->second.find(key);
    if (it == table->second.end()) return out;
    const Record& r = it->second;
    const int64_t expires = effective_expires(table->first, r);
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
    std::shared_lock lock(mutex_);
    return decide(op, now).status;
}

Status Store::apply(const Op& op, int64_t now, int32_t* version) {
    std::unique_lock lock(mutex_);
    const Decision d = decide(op, now);
    if (d.status == Status::ok && op.kind == Op::remove_context) {
        drop_context(op, now);
        return Status::ok;
    }
    if (d.status == Status::ok && op.kind == Op::touch) {
        apply_touch(op, now);
        return Status::ok;
    }
    ClassUsage& u = usage_[d.cls];
    if (d.status == Status::no_room) ++u.refused;
    if (d.status != Status::ok) return d.status;

    // d.found dies with the erase below, so keep what the new record inherits.
    const Stamp incarnation = op.kind == Op::update ? d.found->incarnation : op.stamp;
    if (d.drop_old) {
        const auto table = records_.find(op.context);
        table->second.erase(op.key);  // present whenever drop_old is set
        u.used -= d.old_cost;
        --u.records;
        if (table->second.empty()) records_.erase(table);  // the touch entry stays: see sweep
    }
    if (op.kind == Op::remove) {
        // The tombstone takes the reserve the record just released, or the place
        // of the key's older tombstone. Its keep_until is fixed here, from the
        // expiry it covers and the tombstone it replaces, and never changes after.
        Tomb t{op.stamp, std::max(saturating_add(now, config_.tombstone_seconds),
                                  saturating_add(d.covered_expiry, config_.clock_tolerance))};
        const auto slot = tombs_[op.context].try_emplace(op.key);
        if (slot.second) {
            u.used += tombstone_cost(op.context.size(), op.key.size());
            ++u.tombstones;
        } else {
            t.keep_until = std::max(t.keep_until, slot.first->second.keep_until);
        }
        slot.first->second = t;
    }
    if (!d.store) {
        settle_touch(op.context);
        return Status::ok;
    }

    Record r;
    r.value = op.value;
    r.version = d.version;
    r.expires = op.expires;
    r.incarnation = incarnation;
    r.stamp = op.stamp;
    r.tag = tag_of(op.context, op.key, r);
    records_[op.context].emplace(op.key, std::move(r));
    u.used += d.new_cost;
    ++u.records;
    settle_touch(op.context);
    if (version != nullptr) *version = d.version;
    return Status::ok;
}

void Store::drop_context(const Op& op, int64_t now) {
    // The stamp is newer than everything the context holds, so all of it goes
    // and one context tombstone stays. Its keep_until is fixed here, from the
    // expiries and tombstones it covers, and never changes after.
    const std::string& context = op.context;
    ClassUsage& u = usage_[class_of(context)];
    int64_t keep_until = saturating_add(now, config_.tombstone_seconds);
    const auto table = records_.find(context);
    if (table != records_.end()) {
        int64_t latest = 0;
        for (const auto& entry : table->second)
            latest = std::max(latest, effective_expires(context, entry.second));
        keep_until = std::max(keep_until, saturating_add(latest, config_.clock_tolerance));
    }
    const auto tombs = tombs_.find(context);
    if (tombs != tombs_.end())
        for (const auto& entry : tombs->second) keep_until = std::max(keep_until, entry.second.keep_until);
    clear_covered(context, op.stamp);

    const auto existing = context_tombs_.find(context);
    if (existing != context_tombs_.end()) {
        existing->second = ContextTomb{op.stamp, std::max(keep_until, existing->second.keep_until)};
        return;
    }
    // Whatever the context held was charged at least one tombstone's cost, so
    // this is refused only when there was nothing to delete.
    if (!charge(u, touch_cost(context.size()))) return;
    ++u.tombstones;
    context_tombs_.emplace(context, ContextTomb{op.stamp, keep_until});
}

void Store::clear_covered(const std::string& context, const Stamp& floor) {
    ClassUsage& u = usage_[class_of(context)];
    const auto table = records_.find(context);
    if (table != records_.end()) {
        for (auto it = table->second.begin(); it != table->second.end();) {
            if (floor < it->second.incarnation) {
                ++it;
                continue;
            }
            u.used -= record_cost(context.size(), it->first.size(), it->second.value.size());
            --u.records;
            it = table->second.erase(it);
        }
        if (table->second.empty()) records_.erase(table);
    }
    const auto tombs = tombs_.find(context);
    if (tombs != tombs_.end()) {
        for (auto it = tombs->second.begin(); it != tombs->second.end();) {
            if (floor < it->second.stamp) {
                ++it;
                continue;
            }
            u.used -= tombstone_cost(context.size(), it->first.size());
            --u.tombstones;
            it = tombs->second.erase(it);
        }
        if (tombs->second.empty()) tombs_.erase(tombs);
    }
    const auto touch = touches_.find(context);
    if (touch != touches_.end() && !(floor < touch->second.stamp)) {
        if (touch->second.charged) u.used -= touch_cost(context.size());
        touches_.erase(touch);
    }
    settle_touch(context);  // a newer touch is charged once its context is empty
}

void Store::settle_touch(std::string_view context) {
    const auto t = touches_.find(context);
    if (t == touches_.end()) return;
    const bool empty = records_.find(context) == records_.end();
    if (empty == t->second.charged) return;
    // Charging follows the removal of the context's last record, which freed at
    // least this much in the same class, so the class never goes over its limit.
    ClassUsage& u = usage_[class_of(context)];
    if (empty) {
        u.used += touch_cost(context.size());
    } else {
        u.used -= touch_cost(context.size());
    }
    t->second.charged = empty;
}

void Store::apply_touch(const Op& op, int64_t now) {
    const auto table = records_.find(op.context);
    if (table == records_.end()) return;
    const bool covers_live = std::any_of(table->second.begin(), table->second.end(), [&](const auto& e) {
        return effective_expires(op.context, e.second) > now;
    });
    if (!covers_live) return;  // no live record: nothing is stored
    // The context holds records here, so the entry is not charged.
    touches_[op.context] = Touch{op.stamp, op.expires, false};
}

void Store::sweep(int64_t now) {
    std::unique_lock lock(mutex_);
    for (auto table = records_.begin(); table != records_.end();) {
        ClassUsage& u = usage_[class_of(table->first)];
        for (auto it = table->second.begin(); it != table->second.end();) {
            if (effective_expires(table->first, it->second) <= now) {
                u.used -= record_cost(table->first.size(), it->first.size(), it->second.value.size());
                --u.records;
                it = table->second.erase(it);
            } else {
                ++it;
            }
        }
        table = table->second.empty() ? records_.erase(table) : std::next(table);
    }
    for (auto table = tombs_.begin(); table != tombs_.end();) {
        ClassUsage& u = usage_[class_of(table->first)];
        for (auto it = table->second.begin(); it != table->second.end();) {
            if (it->second.keep_until <= now) {
                u.used -= tombstone_cost(table->first.size(), it->first.size());
                --u.tombstones;
                it = table->second.erase(it);
            } else {
                ++it;
            }
        }
        table = table->second.empty() ? tombs_.erase(table) : std::next(table);
    }
    for (auto it = context_tombs_.begin(); it != context_tombs_.end();) {
        if (it->second.keep_until <= now) {
            ClassUsage& u = usage_[class_of(it->first)];
            u.used -= touch_cost(it->first.size());
            --u.tombstones;
            it = context_tombs_.erase(it);
        } else {
            ++it;
        }
    }
    // A touch entry is dropped here by state alone, so every store keeps or
    // drops it by the same rule.
    // A kept entry whose context was just emptied starts to be charged.
    for (auto t = touches_.begin(); t != touches_.end();) {
        settle_touch(t->first);
        if (t->second.charged && t->second.expires <= now) {
            usage_[class_of(t->first)].used -= touch_cost(t->first.size());
            t = touches_.erase(t);
        } else {
            ++t;
        }
    }
}

ClassUsage Store::usage(unsigned class_index) const {
    std::shared_lock lock(mutex_);
    return class_index < usage_.size() ? usage_[class_index] : ClassUsage{};
}

uint64_t Store::tombstone_count() const {
    std::shared_lock lock(mutex_);
    uint64_t total = 0;
    for (const auto& u : usage_) total += u.tombstones;
    return total;
}

uint64_t Store::corrupt_count() const { return corrupt_.load(std::memory_order_relaxed); }

}  // namespace rs
