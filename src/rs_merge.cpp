// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <tuple>
#include <utility>

#include "rs_store.hpp"

// The state merge maintains is described on Store. Each kind of item is a
// maximum of its own (by stamp, or for records and husks together by
// incarnation, version, value stamp and then husk over record), filtered by
// the maxima that cover it, so the result does not depend on the order of
// arrival.
namespace rs {

Status Store::merge(const Item& item, int64_t now) {
    Status status = validate_item(item, now);  // needs no lock
    // The kinds that are kept until a time of their own, and counted together.
    const bool tombstone = item.kind == Item::tombstone || item.kind == Item::context_tombstone ||
                           item.kind == Item::husk;
    if (status == Status::ok && !(tombstone && item.keep_until <= now)) {  // passed: no effect at all
        Stripe& s = stripe_of(item.context);
        std::unique_lock lock(s.mutex);
        ClassCounters& u = usage_[class_of(item.context)];
        Ledger ledger(u);  // committed before the lock is released
        const auto entry = s.contexts.try_emplace(item.context).first;
        Context& c = entry->second;
        // What has passed covers nothing, so it goes before the item is judged.
        drop_passed(c, item.context, item.key.empty() ? nullptr : &item.key, now, ledger);
        status = merge_item(c, item, ledger);
        if (c.empty()) s.contexts.erase(entry);
        if (status == Status::no_room) u.refused.fetch_add(1, std::memory_order_relaxed);
    }
    if (status == Status::invalid) merge_invalid_.fetch_add(1, std::memory_order_relaxed);
    if (status == Status::no_room) {
        merge_refused_.fetch_add(1, std::memory_order_relaxed);
        if (tombstone) merge_refused_tombstones_.fetch_add(1, std::memory_order_relaxed);
    }
    return status;
}

// The item is well formed, and neither the context tombstone nor the
// tombstone or husk of the item's key is one that has passed.
Status Store::merge_item(Context& c, const Item& item, Ledger& ledger) {
    const std::string& context = item.context;

    if (item.kind == Item::context_tombstone) {
        if (c.floor) {
            if (item.stamp < c.floor->stamp) return Status::ok;
            if (item.stamp == c.floor->stamp) {
                c.floor->keep_until = std::max(c.floor->keep_until, item.keep_until);
                return Status::ok;
            }
        }
        clear_covered(c, context, item.stamp, ledger);
        if (!c.floor) {
            if (!ledger.charge(touch_cost(context.size()))) return Status::no_room;
            ++ledger.tombstones;
        }
        c.floor = Tomb{item.stamp, item.keep_until};
        c.seen(item.stamp);
        return Status::ok;
    }

    if (item.kind == Item::touch) {
        if (c.floor && !(c.floor->stamp < item.stamp)) return Status::ok;
        if (c.touch) {
            if (item.stamp < c.touch->stamp) return Status::ok;
            if (item.stamp == c.touch->stamp)
                return item.expires == c.touch->expires ? Status::ok : Status::invalid;
            c.touch->stamp = item.stamp;  // the charge follows the context, not the touch
            c.touch->expires = item.expires;
            c.seen(item.stamp);
            return Status::ok;
        }
        const bool empty = c.records.empty();
        if (empty && !ledger.charge(touch_cost(context.size()))) return Status::no_room;
        c.touch = Touch{item.stamp, item.expires, empty};
        c.seen(item.stamp);
        return Status::ok;
    }

    const auto record = c.records.find(item.key);
    const bool has_record = record != c.records.end();
    const auto tomb = c.tombs.find(item.key);
    const bool has_tomb = tomb != c.tombs.end();
    const auto husk = c.husks.find(item.key);
    const bool has_husk = husk != c.husks.end();  // never beside a record

    if (item.kind == Item::tombstone) {
        if (c.floor && !(c.floor->stamp < item.stamp)) return Status::ok;
        if (has_tomb) {
            if (item.stamp < tomb->second.stamp) return Status::ok;
            if (item.stamp == tomb->second.stamp) {
                tomb->second.keep_until = std::max(tomb->second.keep_until, item.keep_until);
                return Status::ok;
            }
        }
        if (has_record && !(item.stamp < record->second.incarnation)) {
            ledger.release(record_cost(context.size(), item.key.size(), record->second.value.size()));
            --ledger.records;
            c.records.erase(record);
            settle_touch(c, context, ledger);
        }
        if (has_husk && !(item.stamp < husk->second.incarnation)) drop_husk(c, context, item.key, ledger);
        if (has_tomb) {
            tomb->second = Tomb{item.stamp, item.keep_until};
        } else {
            if (!ledger.charge(tombstone_cost(context.size(), item.key.size()))) return Status::no_room;
            ++ledger.tombstones;
            c.tombs.emplace(item.key, Tomb{item.stamp, item.keep_until});
        }
        c.seen(item.stamp);
        return Status::ok;
    }

    // A record or a husk: covered alike, and one order between them.
    if (c.floor && !(c.floor->stamp < item.incarnation)) return Status::ok;
    if (has_tomb && !(tomb->second.stamp < item.incarnation)) return Status::ok;
    const auto arriving = std::tie(item.incarnation, item.version, item.stamp);

    if (item.kind == Item::husk) {
        const Husk left{item.version, item.incarnation, item.stamp, item.keep_until};
        if (has_husk) {
            Husk& held = husk->second;
            const auto holding = std::tie(held.incarnation, held.version, held.stamp);
            if (arriving < holding) return Status::ok;
            if (holding < arriving) {
                held = left;  // nothing of the earlier one is carried over
                c.seen(item.stamp);
            } else {
                held.keep_until = std::max(held.keep_until, item.keep_until);
            }
            return Status::ok;
        }
        if (has_record) {
            const Record& held = record->second;
            if (arriving < std::tie(held.incarnation, held.version, held.stamp)) return Status::ok;
            // The husk of the held record, or of a later one this store never
            // held: the record goes, and part of its charge pays for the husk.
            ledger.release(record_cost(context.size(), item.key.size(), held.value.size()));
            --ledger.records;
            c.records.erase(record);
            ledger.add(tombstone_cost(context.size(), item.key.size()));
        } else if (!ledger.charge(tombstone_cost(context.size(), item.key.size()))) {
            return Status::no_room;
        }
        ++ledger.tombstones;
        c.husks.emplace(item.key, left);
        settle_touch(c, context, ledger);  // charged once the context holds no record
        c.seen(item.stamp);
        return Status::ok;
    }

    const uint64_t cost = record_cost(context.size(), item.key.size(), item.value.size());
    uint64_t released = 0;
    if (has_record) {
        const Record& held = record->second;
        const auto holding = std::tie(held.incarnation, held.version, held.stamp);
        if (arriving < holding) return Status::ok;
        if (!(holding < arriving)) {  // the same record: anything else in it must agree
            if (item.value == held.value && item.expires == held.expires) return Status::ok;
            // They differ. If the held one still matches its tag, the two are
            // twins. If it does not, it is the held one that is damaged, and
            // the arriving copy of the same record takes its place.
            if (tag_of(context, item.key, held) == held.tag) return Status::invalid;
            corrupt_.fetch_add(1, std::memory_order_relaxed);
        }
        // A later version or incarnation takes the held record's place whole,
        // whether that record is live or has expired.
        released = record_cost(context.size(), item.key.size(), held.value.size());
    } else {
        if (has_husk) {
            const Husk& held = husk->second;
            // The record the husk is of, or an older one, stays out.
            if (!(std::tie(held.incarnation, held.version, held.stamp) < arriving)) return Status::ok;
            released = tombstone_cost(context.size(), item.key.size());
        }
        // The first record of a context releases the charge of the context's touch.
        if (c.records.empty() && c.touch && c.touch->charged) released += touch_cost(context.size());
    }
    // Take what the record adds beyond what storing it frees before anything changes.
    if (cost > released && !ledger.reserve(cost - released)) return Status::no_room;

    Record r;
    r.value = item.value;
    r.version = item.version;
    r.expires = item.expires;
    r.incarnation = item.incarnation;
    r.stamp = item.stamp;
    r.tag = tag_of(context, item.key, r);
    if (has_record) {
        ledger.release(released);
        ledger.add(cost);
        record->second = std::move(r);
    } else {
        drop_husk(c, context, item.key, ledger);  // a later record takes the husk's place
        ledger.add(cost);  // the touch's charge is released by settle_touch
        ++ledger.records;
        c.records.emplace(item.key, std::move(r));
        settle_touch(c, context, ledger);
    }
    c.seen(item.stamp);
    return Status::ok;
}

void Store::for_each_item(const std::function<void(const Item&)>& fn) const {
    for (const Stripe& s : stripes_) {
        std::shared_lock lock(s.mutex);
        for (const auto& entry : s.contexts) {
            const Context& c = entry.second;
            if (c.floor) {
                Item item;
                item.kind = Item::context_tombstone;
                item.context = entry.first;
                item.stamp = c.floor->stamp;
                item.keep_until = c.floor->keep_until;
                fn(item);
            }
            if (c.touch) {
                Item item;
                item.kind = Item::touch;
                item.context = entry.first;
                item.stamp = c.touch->stamp;
                item.expires = c.touch->expires;
                fn(item);
            }
            for (const auto& tomb : c.tombs) {
                Item item;
                item.kind = Item::tombstone;
                item.context = entry.first;
                item.key = tomb.first;
                item.stamp = tomb.second.stamp;
                item.keep_until = tomb.second.keep_until;
                fn(item);
            }
            for (const auto& husk : c.husks) {
                Item item;
                item.kind = Item::husk;
                item.context = entry.first;
                item.key = husk.first;
                item.version = husk.second.version;
                item.incarnation = husk.second.incarnation;
                item.stamp = husk.second.stamp;
                item.keep_until = husk.second.keep_until;
                fn(item);
            }
            for (const auto& record : c.records) {
                // A record that no longer matches its tag is damaged. It is
                // not handed out: whoever encodes it would tag the damage
                // afresh and every store given it would serve it as sound.
                if (tag_of(entry.first, record.first, record.second) != record.second.tag) {
                    corrupt_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                Item item;
                item.kind = Item::record;
                item.context = entry.first;
                item.key = record.first;
                item.value = record.second.value;
                item.version = record.second.version;
                item.expires = record.second.expires;  // its own, not the touched one
                item.incarnation = record.second.incarnation;
                item.stamp = record.second.stamp;
                fn(item);
            }
        }
    }
}

uint64_t Store::merge_refused() const { return merge_refused_.load(std::memory_order_relaxed); }

uint64_t Store::merge_refused_tombstones() const {
    return merge_refused_tombstones_.load(std::memory_order_relaxed);
}

uint64_t Store::merge_invalid() const { return merge_invalid_.load(std::memory_order_relaxed); }

}  // namespace rs
