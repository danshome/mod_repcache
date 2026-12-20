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
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) return std::numeric_limits<int64_t>::max();
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) return std::numeric_limits<int64_t>::min();
    return a + b;
}

}  // namespace

Status Store::validate(const Config& c) {
    if (c.binding.empty() || c.binding.size() > 255) return Status::invalid;
    if (c.classes.empty()) return Status::invalid;
    if (c.tombstone_seconds <= 0) return Status::invalid;
    if (c.clock_tolerance < 0) return Status::invalid;
    if (c.max_lifetime == 0) return Status::invalid;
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
Store::Stripe& Store::stripe_of(std::string_view context) {
    return stripes_[std::hash<std::string_view>{}(context) % stripe_count];
}

const Store::Stripe& Store::stripe_of(std::string_view context) const {
    return stripes_[std::hash<std::string_view>{}(context) % stripe_count];
}

uint64_t Store::tag_of(std::string_view context, std::string_view key, const Record& r) const {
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

const Store::Tomb* Store::floor_in_force(const Context& c, int64_t now) {
    return c.floor && c.floor->keep_until > now ? &*c.floor : nullptr;
}

const Store::Tomb* Store::tomb_in_force(const Context& c, std::string_view key, int64_t now) {
    const auto it = c.tombs.find(key);
    return it != c.tombs.end() && it->second.keep_until > now ? &it->second : nullptr;
}

void Store::drop_passed(Context& c, std::string_view context, const std::string* key, int64_t now,
                        Ledger& ledger) {
    if (c.floor && c.floor->keep_until <= now) {
        ledger.release(touch_cost(context.size()));
        --ledger.tombstones;
        c.floor.reset();
    }
    if (key == nullptr) return;
    const auto tomb = c.tombs.find(*key);
    if (tomb == c.tombs.end() || tomb->second.keep_until > now) return;
    ledger.release(tombstone_cost(context.size(), key->size()));
    --ledger.tombstones;
    c.tombs.erase(tomb);
}

int64_t Store::effective_expires(const Context& c, const Record& r) {
    return c.touch && r.stamp < c.touch->stamp ? c.touch->expires : r.expires;
}

bool Store::expiry_stamp(const Context& c, const Record& r, Stamp& out) {
    if (c.touch && r.stamp < c.touch->stamp) {
        out = c.touch->stamp;
        return true;
    }
    if (r.incarnation < r.stamp) {
        out = r.stamp;
        return true;
    }
    return false;
}

void Store::leave_tomb(Context& c, std::string_view context, const std::string& key, const Stamp& stamp,
                       int64_t now, Ledger& ledger) {
    Tomb tomb{stamp, saturating_add(now, config_.tombstone_seconds)};
    const auto slot = c.tombs.try_emplace(key, tomb);
    if (slot.second) {
        ledger.add(tombstone_cost(context.size(), key.size()));
        ++ledger.tombstones;
    } else if (slot.first->second.stamp < stamp) {
        // It covers what the older one covered, so it is kept at least as long.
        tomb.keep_until = std::max(tomb.keep_until, slot.first->second.keep_until);
        slot.first->second = tomb;
    }
}

Store::Decision Store::decide(const Stripe& s, const Op& op, int64_t now) const {
    Decision d;
    d.cls = class_of(op.context);
    // Malformed input first.
    const bool keyed = op.kind == Op::create || op.kind == Op::update || op.kind == Op::remove;
    if (!keyed && op.kind != Op::remove_context && op.kind != Op::touch) return d;
    if (op.context.empty() || op.context.size() > config_.max_context) return d;
    if (keyed && (op.key.empty() || op.key.size() > config_.max_key)) return d;
    const bool sets_expiry = op.kind == Op::create || op.kind == Op::update || op.kind == Op::touch;
    if (sets_expiry && op.expires > saturating_add(now, config_.max_lifetime)) return d;

    const auto entry = s.contexts.find(op.context);
    const Context* c = entry == s.contexts.end() ? nullptr : &entry->second;
    // Other stripes change the class while this one is held, so this answers
    // for the moment it is asked. apply settles it by reserving.
    const ClassCounters& u = usage_[d.cls];
    const auto fits = [&u](uint64_t added, uint64_t released) {
        if (added <= released) return true;
        const uint64_t used = u.used.load(std::memory_order_relaxed);
        return used <= u.limit && added - released <= u.limit - used;
    };

    if (!keyed) {
        if (c != nullptr && !(c->newest < op.stamp)) return d;  // invalid: a stale stamp
        // Only the tombstone of a context that holds nothing is new bytes.
        const bool refused =
            op.kind == Op::remove_context && c == nullptr && !fits(touch_cost(op.context.size()), 0);
        d.status = refused ? Status::no_room : Status::ok;
        return d;
    }

    // Then a stale stamp.
    if (c != nullptr) {
        const Tomb* floor = floor_in_force(*c, now);
        if (floor != nullptr && !(floor->stamp < op.stamp)) return d;
        if (c->touch && !(c->touch->stamp < op.stamp)) return d;
        const Tomb* tomb = tomb_in_force(*c, op.key, now);
        if (tomb != nullptr && !(tomb->stamp < op.stamp)) return d;
        const auto it = c->records.find(op.key);
        if (it != c->records.end()) {
            const Record& r = it->second;
            if (!(r.incarnation < op.stamp && r.stamp < op.stamp)) return d;
            d.found = &r;
            d.old_cost = record_cost(op.context.size(), op.key.size(), r.value.size());
        }
    }
    // Only now the state of the key.
    const bool live = d.found != nullptr && effective_expires(*c, *d.found) > now;
    // A record stored in a context that holds none releases the charge of the
    // context's touch entry.
    const bool credit = c != nullptr && c->records.empty() && c->touch && c->touch->charged;
    d.touch_credit = credit ? touch_cost(op.context.size()) : 0;

    if (op.kind == Op::remove) {
        d.drop_old = live;
        d.status = live ? Status::ok : Status::missing;
        if (live) d.covered_expiry = effective_expires(*c, *d.found);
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
        if (d.drop_old && expiry_stamp(*c, *d.found, d.tomb_stamp)) {
            d.leave_tomb = true;
            // A tombstone the key already holds, in force or not, gives its place.
            if (c->tombs.find(op.key) == c->tombs.end())
                d.tomb_cost = tombstone_cost(op.context.size(), op.key.size());
        }
        const bool room = fits(d.new_cost + d.tomb_cost, d.old_cost + d.touch_credit);
        d.status = room ? Status::ok : Status::no_room;
        d.store = room;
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
    const bool room = fits(d.new_cost, d.old_cost + d.touch_credit);
    d.status = room ? Status::ok : Status::no_room;
    d.store = room;
    d.version = d.found->version + 1;
    return d;
}

Status Store::validate_item(const Item& item, int64_t now) const {
    const bool keyed = item.kind == Item::record || item.kind == Item::tombstone;
    if (!keyed && item.kind != Item::context_tombstone && item.kind != Item::touch) return Status::invalid;
    if (item.context.empty() || item.context.size() > config_.max_context) return Status::invalid;
    if (keyed ? item.key.empty() || item.key.size() > config_.max_key : !item.key.empty())
        return Status::invalid;
    // No stamp lies further ahead than clocks are allowed to differ. now is in
    // whole seconds and a stamp is issued anywhere inside its second, so the
    // stamp's second is what is compared: the whole of the last second counts.
    const int64_t ahead = saturating_add(now, config_.clock_tolerance);
    const auto too_late = [ahead](const Stamp& stamp) {
        return ahead < 0 || stamp.ms / 1000 > static_cast<uint64_t>(ahead);
    };
    if (too_late(item.stamp) || too_late(item.incarnation)) return Status::invalid;
    // An expiry was at most max_lifetime ahead on the clock of the store that set it.
    const int64_t lifetime =
        saturating_add(saturating_add(now, config_.max_lifetime), config_.clock_tolerance);

    if (item.kind == Item::record) {
        if (item.keep_until != 0) return Status::invalid;
        if (item.version < 1 || item.stamp < item.incarnation) return Status::invalid;
        // A create leaves version 1 at the incarnation; every update raises both.
        if ((item.version == 1) != (item.stamp == item.incarnation)) return Status::invalid;
        if (item.value.size() > config_.classes[class_of(item.context)].max_value) return Status::invalid;
        return item.expires > lifetime ? Status::invalid : Status::ok;
    }
    if (!item.value.empty() || item.version != 0 || !item.incarnation.zero()) return Status::invalid;
    if (item.kind == Item::touch)
        return item.keep_until != 0 || item.expires > lifetime ? Status::invalid : Status::ok;
    // A tombstone is kept for the retention, or a tolerance past the latest
    // expiry it covered, which may itself have come from another store.
    const int64_t retention = saturating_add(
        saturating_add(saturating_add(saturating_add(now, config_.tombstone_seconds), config_.max_lifetime),
                       config_.clock_tolerance),
        config_.clock_tolerance);
    return item.expires != 0 || item.keep_until > retention ? Status::invalid : Status::ok;
}

ReadResult Store::read(std::string_view context, std::string_view key, int64_t now) const {
    ReadResult out;
    if (context.empty() || key.empty() || context.size() > config_.max_context ||
        key.size() > config_.max_key)
        return out;
    const Stripe& s = stripe_of(context);
    std::shared_lock lock(s.mutex);
    const auto entry = s.contexts.find(context);
    if (entry == s.contexts.end()) return out;
    const auto it = entry->second.records.find(key);
    if (it == entry->second.records.end()) return out;
    const Record& r = it->second;
    const int64_t expires = effective_expires(entry->second, r);
    if (expires <= now) return out;
    if (tag_of(context, key, r) != r.tag) {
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
    Status status = d.status;
    if (status == Status::ok && op.kind == Op::remove_context) {
        // The class may have filled from another stripe since decide looked.
        if (drop_context(s, op, now, ledger)) return Status::ok;
        status = Status::no_room;
    }
    if (status == Status::ok && op.kind == Op::touch) {
        apply_touch(s, op, now, ledger);
        return Status::ok;
    }
    if (status == Status::ok && d.store) {
        // The same for a record: take what it adds beyond what storing it frees
        // before anything changes.
        const uint64_t added = d.new_cost + d.tomb_cost;
        const uint64_t released = (d.drop_old ? d.old_cost : 0) + d.touch_credit;
        if (added > released && !ledger.reserve(added - released)) status = Status::no_room;
    }
    if (status == Status::no_room) u.refused.fetch_add(1, std::memory_order_relaxed);
    if (status != Status::ok) return status;
    if (!d.store && !d.drop_old) return Status::ok;  // a create that had already expired

    Context& c = s.contexts.try_emplace(op.context).first->second;
    drop_passed(c, op.context, &op.key, now, ledger);
    // d.found dies with the erase below, so keep what the new record inherits.
    const Stamp incarnation = op.kind == Op::update ? d.found->incarnation : op.stamp;
    if (d.drop_old) {
        c.records.erase(op.key);  // present whenever drop_old is set
        ledger.release(d.old_cost);
        --ledger.records;
    }
    if (d.leave_tomb) leave_tomb(c, op.context, op.key, d.tomb_stamp, now, ledger);
    if (op.kind == Op::remove) {
        // The tombstone takes the reserve the record just released, or the place
        // of the key's older tombstone. Its keep_until is fixed here, from the
        // expiry it covers and the tombstone it replaces, and never changes after.
        Tomb t{op.stamp, std::max(saturating_add(now, config_.tombstone_seconds),
                                  saturating_add(d.covered_expiry, config_.clock_tolerance))};
        const auto slot = c.tombs.try_emplace(op.key);
        if (slot.second) {
            ledger.add(tombstone_cost(op.context.size(), op.key.size()));
            ++ledger.tombstones;
        } else {
            t.keep_until = std::max(t.keep_until, slot.first->second.keep_until);
        }
        slot.first->second = t;
    }
    if (d.store) {
        Record r;
        r.value = op.value;
        r.version = d.version;
        r.expires = op.expires;
        r.incarnation = incarnation;
        r.stamp = op.stamp;
        r.tag = tag_of(op.context, op.key, r);
        c.records.emplace(op.key, std::move(r));
        ledger.add(d.new_cost);
        ++ledger.records;
        if (version != nullptr) *version = d.version;
    }
    settle_touch(c, op.context, ledger);  // the touch entry stays when the last record goes: see sweep
    c.seen(op.stamp);
    return Status::ok;
}

bool Store::drop_context(Stripe& s, const Op& op, int64_t now, Ledger& ledger) {
    // The stamp is newer than everything the context holds, so all of it goes
    // and one context tombstone stays. Its keep_until is fixed here, from the
    // expiries and tombstones it covers, and never changes after.
    const std::string& context = op.context;
    const auto entry = s.contexts.try_emplace(context).first;
    Context& c = entry->second;
    int64_t keep_until = saturating_add(now, config_.tombstone_seconds);
    if (!c.records.empty()) {
        int64_t latest = std::numeric_limits<int64_t>::min();
        for (const auto& record : c.records) latest = std::max(latest, effective_expires(c, record.second));
        keep_until = std::max(keep_until, saturating_add(latest, config_.clock_tolerance));
    }
    for (const auto& tomb : c.tombs) keep_until = std::max(keep_until, tomb.second.keep_until);
    clear_covered(c, context, op.stamp, ledger);

    if (c.floor) {
        keep_until = std::max(keep_until, c.floor->keep_until);
    } else if (ledger.charge(touch_cost(context.size()))) {
        ++ledger.tombstones;
    } else {
        // Whatever the context held was charged at least one tombstone's cost,
        // so this is refused only when there was nothing to delete.
        s.contexts.erase(entry);
        return false;
    }
    c.floor = Tomb{op.stamp, keep_until};
    c.seen(op.stamp);
    return true;
}

void Store::clear_covered(Context& c, std::string_view context, const Stamp& floor, Ledger& ledger) {
    for (auto it = c.records.begin(); it != c.records.end();) {
        if (floor < it->second.incarnation) {
            ++it;
            continue;
        }
        ledger.release(record_cost(context.size(), it->first.size(), it->second.value.size()));
        --ledger.records;
        it = c.records.erase(it);
    }
    for (auto it = c.tombs.begin(); it != c.tombs.end();) {
        if (floor < it->second.stamp) {
            ++it;
            continue;
        }
        ledger.release(tombstone_cost(context.size(), it->first.size()));
        --ledger.tombstones;
        it = c.tombs.erase(it);
    }
    if (c.touch && !(floor < c.touch->stamp)) {
        if (c.touch->charged) ledger.release(touch_cost(context.size()));
        c.touch.reset();
    }
    settle_touch(c, context, ledger);  // a newer touch is charged once its context is empty
}

void Store::settle_touch(Context& c, std::string_view context, Ledger& ledger) {
    if (!c.touch) return;
    const bool empty = c.records.empty();
    if (empty == c.touch->charged) return;
    // Charging follows the removal of the context's last record, which freed at
    // least this much in the same class and the same ledger, so the class never
    // goes over its limit.
    if (empty) {
        ledger.add(touch_cost(context.size()));
    } else {
        ledger.release(touch_cost(context.size()));
    }
    c.touch->charged = empty;
}

void Store::apply_touch(Stripe& s, const Op& op, int64_t now, Ledger& ledger) {
    const auto entry = s.contexts.find(op.context);
    if (entry == s.contexts.end()) return;  // nothing is stored for a context that holds nothing
    Context& c = entry->second;
    c.seen(op.stamp);
    const bool covers_live = std::any_of(c.records.begin(), c.records.end(), [&](const auto& record) {
        return effective_expires(c, record.second) > now;
    });
    if (!covers_live) return;  // no live record: nothing is stored
    // The touch is for the records that are live now. A record that has
    // expired and not yet been swept goes first, as sweep would remove it, or
    // the touch would lift its expiry and make it readable again. Each one
    // leaves a tombstone, so that a store which still holds the record drops
    // it when the touch arrives there. Only bytes are freed, and the live
    // records stay.
    sweep_context(c, entry->first, now, ledger, true);
    // The context holds records here, so the entry is not charged.
    c.touch = Touch{op.stamp, op.expires, false};
}

void Store::sweep_context(Context& c, const std::string& context, int64_t now, Ledger& ledger,
                          bool cover_all) {
    drop_passed(c, context, nullptr, now, ledger);
    for (auto it = c.tombs.begin(); it != c.tombs.end();) {
        if (it->second.keep_until > now) {
            ++it;
            continue;
        }
        ledger.release(tombstone_cost(context.size(), it->first.size()));
        --ledger.tombstones;
        it = c.tombs.erase(it);
    }

    // The tombstones the expired records leave, and whether the touch expired any.
    std::vector<std::pair<std::string, Stamp>> leaving;
    bool by_touch = false;
    for (auto it = c.records.begin(); it != c.records.end();) {
        const Record& r = it->second;
        if (effective_expires(c, r) > now) {
            ++it;
            continue;
        }
        Stamp stamp;
        if (expiry_stamp(c, r, stamp)) {
            leaving.emplace_back(it->first, stamp);
        } else if (cover_all) {
            leaving.emplace_back(it->first, r.stamp);  // created with this expiry: the record itself
        }
        by_touch = by_touch || (c.touch && r.stamp < c.touch->stamp);
        ledger.release(record_cost(context.size(), it->first.size(), r.value.size()));
        --ledger.records;
        it = c.records.erase(it);
    }

    if (c.touch && c.touch->expires <= now && (by_touch || c.records.empty())) {
        const Stamp at = c.touch->stamp;
        // A record still held that was created before the touch was written
        // after it and is live; the context tombstone would cover it.
        const bool beneath = std::any_of(c.records.begin(), c.records.end(), [&](const auto& record) {
            return !(at < record.second.incarnation);
        });
        if (!beneath) {
            // It fits: it takes the charge of the touch of an empty context, or
            // part of what a record expired by the touch has just freed.
            int64_t keep_until = saturating_add(now, config_.tombstone_seconds);
            for (const auto& tomb : c.tombs)
                if (!(at < tomb.second.stamp)) keep_until = std::max(keep_until, tomb.second.keep_until);
            if (c.floor) {
                keep_until = std::max(keep_until, c.floor->keep_until);
            } else {
                ledger.add(touch_cost(context.size()));
                ++ledger.tombstones;
            }
            clear_covered(c, context, at, ledger);  // the touch goes with what else it covers
            c.floor = Tomb{at, keep_until};
        }
    }
    for (const auto& entry : leaving)
        if (!c.floor || c.floor->stamp < entry.second) leave_tomb(c, context, entry.first, entry.second, now, ledger);
    settle_touch(c, context, ledger);  // a kept touch whose context was just emptied starts to be charged
}

void Store::sweep(int64_t now) {
    // One ledger per class, committed before each stripe's lock is released.
    std::deque<Ledger> ledgers;
    for (ClassCounters& u : usage_) ledgers.emplace_back(u);
    for (Stripe& s : stripes_) {
        std::unique_lock lock(s.mutex);
        for (auto entry = s.contexts.begin(); entry != s.contexts.end();) {
            sweep_context(entry->second, entry->first, now, ledgers[class_of(entry->first)], false);
            entry = entry->second.empty() ? s.contexts.erase(entry) : std::next(entry);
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
