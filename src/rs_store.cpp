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
    // Half of the retention is the unit the caller's freshness rule is stated
    // in, and the sweep grace must end well inside it.
    if (c.tombstone_seconds < 2) return Status::invalid;
    if (2 * uint64_t{c.sweep_grace} >= static_cast<uint64_t>(c.tombstone_seconds)) return Status::invalid;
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

const Store::Husk* Store::husk_in_force(const Context& c, std::string_view key, int64_t now) {
    const auto it = c.husks.find(key);
    return it != c.husks.end() && it->second.keep_until > now ? &it->second : nullptr;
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
    if (tomb != c.tombs.end() && tomb->second.keep_until <= now) {
        ledger.release(tombstone_cost(context.size(), key->size()));
        --ledger.tombstones;
        c.tombs.erase(tomb);
    }
    const auto husk = c.husks.find(*key);
    if (husk != c.husks.end() && husk->second.keep_until <= now) drop_husk(c, context, *key, ledger);
}

int64_t Store::effective_expires(const Context& c, const Record& r) {
    return c.touch && r.stamp < c.touch->stamp ? c.touch->expires : r.expires;
}

Store::Table::iterator Store::leave_husk(Context& c, std::string_view context, Table::iterator record,
                                         int64_t now, Ledger& ledger) {
    const std::string& key = record->first;
    const Record& r = record->second;
    // A key that holds a record holds no husk, so this one is new.
    c.husks.emplace(key, Husk{r.version, r.incarnation, r.stamp, saturating_add(now, config_.tombstone_seconds)});
    ledger.release(record_cost(context.size(), key.size(), r.value.size()));
    --ledger.records;
    ledger.add(tombstone_cost(context.size(), key.size()));
    ++ledger.tombstones;
    return c.records.erase(record);
}

void Store::drop_husk(Context& c, std::string_view context, std::string_view key, Ledger& ledger) {
    const auto husk = c.husks.find(key);
    if (husk == c.husks.end()) return;
    ledger.release(tombstone_cost(context.size(), key.size()));
    --ledger.tombstones;
    c.husks.erase(husk);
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
        // A husk's value stamp is never below its incarnation.
        const Husk* husk = husk_in_force(*c, op.key, now);
        if (husk != nullptr && !(husk->stamp < op.stamp)) return d;
        // A husk the key holds, in force or not, gives its place to a record.
        if (c->husks.find(op.key) != c->husks.end())
            d.husk_credit = tombstone_cost(op.context.size(), op.key.size());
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
        if (op.expires <= now) {  // already expired: no record to keep
            d.status = Status::ok;
            d.leave_husk = d.found != nullptr;  // the expired record found still leaves its husk
            return d;
        }
        d.new_cost = record_cost(op.context.size(), op.key.size(), op.value.size());
        // An expired record would leave its husk, and the new record, a later
        // incarnation, would take that husk's place at once: it goes whole.
        d.drop_old = d.found != nullptr;
        const bool room = fits(d.new_cost, d.old_cost + d.husk_credit + d.touch_credit);
        d.status = room ? Status::ok : Status::no_room;
        d.store = room;
        d.version = 1;
        return d;
    }
    // update
    if (!live) {
        d.status = Status::missing;
        d.leave_husk = d.found != nullptr;  // expired: nothing to update, and it leaves its husk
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
    const bool versioned = item.kind == Item::record || item.kind == Item::husk;
    const bool keyed = versioned || item.kind == Item::tombstone;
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

    if (versioned) {
        // A husk has the version and stamps of the record it is of.
        if (item.version < 1 || item.stamp < item.incarnation) return Status::invalid;
        // A create leaves version 1 at the incarnation; every update raises both.
        if ((item.version == 1) != (item.stamp == item.incarnation)) return Status::invalid;
    } else if (item.version != 0 || !item.incarnation.zero()) {
        return Status::invalid;
    }
    if (item.kind == Item::record) {
        if (item.keep_until != 0) return Status::invalid;
        if (item.value.size() > config_.classes[class_of(item.context)].max_value) return Status::invalid;
        return item.expires > lifetime ? Status::invalid : Status::ok;
    }
    if (!item.value.empty()) return Status::invalid;
    if (item.kind == Item::touch)
        return item.keep_until != 0 || item.expires > lifetime ? Status::invalid : Status::ok;
    // A tombstone is kept for the retention, or a tolerance past the latest
    // expiry it covered, which may itself have come from another store. A
    // husk is held to the same bound.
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
        const uint64_t released = (d.drop_old ? d.old_cost : 0) + d.husk_credit + d.touch_credit;
        if (d.new_cost > released && !ledger.reserve(d.new_cost - released)) status = Status::no_room;
    }
    if (status == Status::no_room) u.refused.fetch_add(1, std::memory_order_relaxed);
    if (d.leave_husk) {
        // An update, or a create that had already expired, found an expired
        // record. Nothing is stored and no stamp is taken, and the record
        // leaves its husk as it would in a sweep.
        Context& c = s.contexts.find(op.context)->second;
        leave_husk(c, op.context, c.records.find(op.key), now, ledger);
        settle_touch(c, op.context, ledger);
        return status;
    }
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
    if (d.store) drop_husk(c, op.context, op.key, ledger);  // a create takes the place of the key's husk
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
    for (const auto& husk : c.husks) keep_until = std::max(keep_until, husk.second.keep_until);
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
    for (auto it = c.husks.begin(); it != c.husks.end();) {
        if (floor < it->second.incarnation) {
            ++it;
            continue;
        }
        ledger.release(tombstone_cost(context.size(), it->first.size()));
        --ledger.tombstones;
        it = c.husks.erase(it);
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
    // expired and not yet been swept leaves its husk first, or the touch
    // would lift its expiry and make it readable again, here and on every
    // store that merges the touch. The husk is of that version only, so a
    // later one written on a store this one has not heard from still lives.
    for (auto it = c.records.begin(); it != c.records.end();)
        it = effective_expires(c, it->second) > now ? std::next(it) : leave_husk(c, entry->first, it, now, ledger);
    // The context holds records here, so the entry is not charged.
    c.touch = Touch{op.stamp, op.expires, false};
}

void Store::sweep_context(Context& c, const std::string& context, int64_t now, bool peers_current,
                          Ledger& ledger) {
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
    for (auto it = c.husks.begin(); it != c.husks.end();) {
        if (it->second.keep_until > now) {
            ++it;
            continue;
        }
        ledger.release(tombstone_cost(context.size(), it->first.size()));
        --ledger.tombstones;
        it = c.husks.erase(it);
    }

    for (auto it = c.records.begin(); it != c.records.end();) {
        const Record& r = it->second;
        // Held for the grace after it expired: a touch that lengthened it
        // elsewhere may still be on its way.
        if (saturating_add(effective_expires(c, r), config_.sweep_grace) > now) {
            ++it;
            continue;
        }
        if (peers_current || r.incarnation < r.stamp) {
            it = leave_husk(c, context, it, now, ledger);
            continue;
        }
        // Cut off from a peer, a record that expires as it was created leaves
        // nothing: the other side may have kept it alive.
        ledger.release(record_cost(context.size(), it->first.size(), r.value.size()));
        --ledger.records;
        it = c.records.erase(it);
    }

    // An expired touch has nothing left to do once its context holds no
    // record. It goes in the same pass that removed the last of them.
    if (c.touch && c.touch->expires <= now && c.records.empty()) {
        if (c.touch->charged) ledger.release(touch_cost(context.size()));
        c.touch.reset();
    }
    settle_touch(c, context, ledger);  // a kept touch whose context was just emptied starts to be charged
}

void Store::sweep(int64_t now, bool peers_current) {
    // One ledger per class, committed before each stripe's lock is released.
    std::deque<Ledger> ledgers;
    for (ClassCounters& u : usage_) ledgers.emplace_back(u);
    for (Stripe& s : stripes_) {
        std::unique_lock lock(s.mutex);
        for (auto entry = s.contexts.begin(); entry != s.contexts.end();) {
            sweep_context(entry->second, entry->first, now, peers_current, ledgers[class_of(entry->first)]);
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
