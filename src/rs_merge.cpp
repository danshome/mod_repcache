// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cstdint>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <tuple>
#include <utility>

#include "rs_store.hpp"
#include "rs_wire.hpp"

// The state merge maintains is described on Store. Each kind of item is a
// maximum of its own (by stamp, or for records and husks together by
// incarnation, version, value stamp and then husk over record), filtered by
// the maxima that cover it, so the result does not depend on the order of
// arrival.
namespace rs {

Status Store::merge(const Item& item, int64_t now) { return merge_held(item, now, 0); }

Status Store::commit(const Item& item, Hold& hold, int64_t now) {
    uint64_t held = 0;
    if (hold.cls == class_of(item.context)) {
        held = hold.bytes;
        hold.bytes = 0;
    } else {
        release(hold);  // not this item's class: nothing the merge could draw on
    }
    return merge_held(item, now, held);
}

Status Store::merge_held(const Item& item, int64_t now, uint64_t held) {
    Status status = validate_item(item, now);  // needs no lock
    // The kinds that are kept until a time of their own, and counted together.
    const bool tombstone = item.kind == Item::tombstone || item.kind == Item::context_tombstone ||
                           item.kind == Item::husk;
    const unsigned cls = class_of(item.context);
    Hold unused{cls, held};
    if (status == Status::ok && !(tombstone && item.keep_until <= now)) {  // passed: no effect at all
        Stripe& s = stripe_of(item.context);
        std::unique_lock lock(s.mutex);
        ClassCounters& u = usage_[cls];
        Ledger ledger(u);  // committed before the lock is released
        // The held bytes become the ledger's reservation: the merge draws on
        // them first, and the ledger gives back what is left over.
        ledger.adopt(unused.bytes);
        u.held.fetch_sub(unused.bytes, std::memory_order_relaxed);
        unused.bytes = 0;
        const auto entry = s.contexts.try_emplace(item.context).first;
        Context& c = entry->second;
        // What has passed covers nothing, so it goes before the item is judged.
        drop_passed(c, item.context, item.key.empty() ? nullptr : &item.key, now, ledger);
        status = merge_item(c, item, ledger);
        if (c.empty()) s.contexts.erase(entry);
        if (status == Status::no_room) u.refused.fetch_add(1, std::memory_order_relaxed);
    }
    release(unused);  // an item that was not merged at all used none of it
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
    // Take what the record adds beyond what storing it frees before anything
    // changes. Nothing has been added to the ledger yet, so whatever it has
    // reserved, the bytes of a hold, goes towards this first.
    if (cost > released && !ledger.cover(cost - released)) return Status::no_room;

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

// What is held, as the item merge would store unchanged.
Item Store::floor_item(std::string_view context, const Tomb& floor) {
    Item item;
    item.kind = Item::context_tombstone;
    item.context = context;
    item.stamp = floor.stamp;
    item.keep_until = floor.keep_until;
    return item;
}

Item Store::touch_item(std::string_view context, const Touch& touch) {
    Item item;
    item.kind = Item::touch;
    item.context = context;
    item.stamp = touch.stamp;
    item.expires = touch.expires;
    return item;
}

Item Store::tomb_item(std::string_view context, std::string_view key, const Tomb& tomb) {
    Item item;
    item.kind = Item::tombstone;
    item.context = context;
    item.key = key;
    item.stamp = tomb.stamp;
    item.keep_until = tomb.keep_until;
    return item;
}

Item Store::husk_item(std::string_view context, std::string_view key, const Husk& husk) {
    Item item;
    item.kind = Item::husk;
    item.context = context;
    item.key = key;
    item.version = husk.version;
    item.incarnation = husk.incarnation;
    item.stamp = husk.stamp;
    item.keep_until = husk.keep_until;
    return item;
}

Item Store::record_item(std::string_view context, std::string_view key, const Record& record) {
    Item item;
    item.kind = Item::record;
    item.context = context;
    item.key = key;
    item.value = record.value;
    item.version = record.version;
    item.expires = record.expires;  // its own, not the touched one
    item.incarnation = record.incarnation;
    item.stamp = record.stamp;
    return item;
}

// A record that no longer matches its tag is damaged. It is not handed out:
// whoever encodes it would tag the damage afresh and every store given it
// would serve it as sound.
bool Store::sound(std::string_view context, std::string_view key, const Record& record) const {
    if (tag_of(context, key, record) == record.tag) return true;
    corrupt_.fetch_add(1, std::memory_order_relaxed);
    return false;
}

void Store::for_each_item(const std::function<void(const Item&)>& fn) const {
    for (const Stripe& s : stripes_) {
        std::shared_lock lock(s.mutex);
        for (const auto& entry : s.contexts) {
            const Context& c = entry.second;
            if (c.floor) fn(floor_item(entry.first, *c.floor));
            if (c.touch) fn(touch_item(entry.first, *c.touch));
            for (const auto& tomb : c.tombs) fn(tomb_item(entry.first, tomb.first, tomb.second));
            for (const auto& husk : c.husks) fn(husk_item(entry.first, husk.first, husk.second));
            for (const auto& record : c.records)
                if (sound(entry.first, record.first, record.second))
                    fn(record_item(entry.first, record.first, record.second));
        }
    }
}

std::optional<Item> Store::touch_of(std::string_view context) const {
    const Stripe& s = stripe_of(context);
    std::shared_lock lock(s.mutex);
    const auto entry = s.contexts.find(context);
    if (entry == s.contexts.end() || !entry->second.touch) return std::nullopt;
    return touch_item(context, *entry->second.touch);
}

namespace {

// Appends the item as 4 bytes of length and its encoding. Returns false and
// appends nothing when that would take what the call has appended since start
// past max_bytes, unless it is the call's first item.
bool append_item(std::string_view binding, const Item& item, size_t max_bytes, size_t start, bool first,
                 std::string& out) {
    const size_t before = out.size();
    out.append(4, '\0');
    encode(binding, item, out);
    if (!first && out.size() - start > max_bytes) {
        out.resize(before);
        return false;
    }
    // An encoded item is far below 4 GiB: see max_item.
    const uint32_t length = static_cast<uint32_t>(out.size() - before - 4);
    for (size_t i = 0; i < 4; ++i) out[before + i] = static_cast<char>(length >> (24 - 8 * i));
    return true;
}

// The position of each kind within a context, per pass. A cursor holds the
// rank and key of the last item it passed, and 0 before the first.
constexpr uint8_t rank_floor = 1, rank_tomb = 2, rank_cover_husk = 3;  // covers
constexpr uint8_t rank_touch = 1, rank_record = 2;                     // records
constexpr uint8_t rank_husk = 1, rank_husk_touch = 2;                  // touches

}  // namespace

bool Store::export_context(const std::string& name, const Context& c, Export what, size_t max_bytes,
                           size_t start, Cursor& cursor, std::string& out, size_t& count) const {
    // Where the cursor stands in this context: nowhere yet unless it is the
    // context the cursor stopped in.
    const bool resumed = cursor.context == name;
    const uint8_t passed = resumed ? cursor.rank : uint8_t{0};
    const std::string after = resumed ? cursor.key : std::string();
    const auto put = [&](const Item& item, uint8_t rank) {
        if (!append_item(config_.binding, item, max_bytes, start, count == 0, out)) return false;
        ++count;
        cursor.context = name;
        cursor.rank = rank;
        cursor.key = item.key;
        return true;
    };
    // The entries of one kind that lie after the cursor, keys ascending.
    // make returns nothing for an entry that is left out.
    const auto each = [&](const auto& held, uint8_t rank, const auto& make) {
        if (passed > rank) return true;
        for (auto it = passed == rank ? held.upper_bound(after) : held.begin(); it != held.end(); ++it) {
            const std::optional<Item> item = make(it->first, it->second);
            if (item && !put(*item, rank)) return false;
        }
        return true;
    };
    const auto tomb = [&](const std::string& key, const Tomb& t) {
        return std::optional<Item>(tomb_item(name, key, t));
    };
    const auto husk = [&](const std::string& key, const Husk& h) {
        return std::optional<Item>(husk_item(name, key, h));
    };
    const auto record = [&](const std::string& key, const Record& r) {
        return sound(name, key, r) ? std::optional<Item>(record_item(name, key, r)) : std::nullopt;
    };

    switch (what) {
    case Export::covers:
        if (passed < rank_floor && c.floor && !put(floor_item(name, *c.floor), rank_floor)) return false;
        return each(c.tombs, rank_tomb, tomb) && each(c.husks, rank_cover_husk, husk);
    case Export::records:
        if (passed < rank_touch && c.touch && !put(touch_item(name, *c.touch), rank_touch)) return false;
        return each(c.records, rank_record, record);
    case Export::touches:
        // The husks go first: a receiver that still holds the record must
        // take its husk before the touch, or the touch would lift the
        // record's expiry and make it readable again.
        if (!c.touch) return true;
        if (!each(c.husks, rank_husk, husk)) return false;
        return passed >= rank_husk_touch || put(touch_item(name, *c.touch), rank_husk_touch);
    }
    return true;
}

size_t Store::export_some(Cursor& cursor, Export what, size_t max_bytes, std::string& out) const {
    const size_t start = out.size();
    size_t count = 0;
    while (!cursor.done) {
        if (cursor.stripe >= stripe_count) {
            cursor.done = true;
            break;
        }
        const Stripe& s = stripes_[cursor.stripe];
        {
            std::shared_lock lock(s.mutex);
            // The cursor's context, if it is still held, for what it has
            // gained after the cursor's place, and then the ones after it.
            for (auto entry = s.contexts.lower_bound(cursor.context); entry != s.contexts.end(); ++entry)
                if (!export_context(entry->first, entry->second, what, max_bytes, start, cursor, out, count))
                    return count;
        }
        ++cursor.stripe;
        cursor.rank = 0;
        cursor.context.clear();
        cursor.key.clear();
    }
    return count;
}

size_t Store::export_touch(Cursor& cursor, size_t max_bytes, std::string& out) const {
    if (cursor.done) return 0;
    const size_t start = out.size();
    size_t count = 0;
    const Stripe& s = stripe_of(cursor.context);
    std::shared_lock lock(s.mutex);
    const auto entry = s.contexts.find(cursor.context);
    if (entry != s.contexts.end()) {
        const Context& c = entry->second;
        // Husks before the touch, as in a pass of touches.
        for (auto husk = c.husks.upper_bound(cursor.key); husk != c.husks.end(); ++husk) {
            const Item item = husk_item(entry->first, husk->first, husk->second);
            if (!append_item(config_.binding, item, max_bytes, start, count == 0, out)) return count;
            ++count;
            cursor.key = husk->first;
        }
        if (c.touch) {
            const Item item = touch_item(entry->first, *c.touch);
            if (!append_item(config_.binding, item, max_bytes, start, count == 0, out)) return count;
            ++count;
        }
    }
    cursor.done = true;
    return count;
}

uint64_t Store::merge_refused() const { return merge_refused_.load(std::memory_order_relaxed); }

uint64_t Store::merge_refused_tombstones() const {
    return merge_refused_tombstones_.load(std::memory_order_relaxed);
}

uint64_t Store::merge_invalid() const { return merge_invalid_.load(std::memory_order_relaxed); }

}  // namespace rs
