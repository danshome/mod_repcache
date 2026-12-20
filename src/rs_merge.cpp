// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <tuple>
#include <utility>

#include "rs_store.hpp"

// The state merge maintains is described on Store. Each kind of item is a
// maximum of its own (by stamp, or for records by incarnation, version and
// value stamp), filtered by the maxima that cover it, so the result does not
// depend on the order of arrival.
namespace rs {

Status Store::merge(const Item& item, int64_t now) {
    std::unique_lock lock(mutex_);
    const Status status = merge_item(item, now);
    if (status == Status::invalid) ++merge_invalid_;
    if (status == Status::no_room) {
        ++merge_refused_;
        ++usage_[class_of(item.context)].refused;
        if (item.kind == Item::tombstone || item.kind == Item::context_tombstone) ++merge_refused_tombstones_;
    }
    return status;
}

Status Store::merge_item(const Item& item, int64_t now) {
    const std::string& context = item.context;
    const bool keyed = item.kind == Item::record || item.kind == Item::tombstone;
    if (!keyed && item.kind != Item::context_tombstone && item.kind != Item::touch) return Status::invalid;
    if (context.empty() || context.size() > config_.max_context) return Status::invalid;
    if (keyed ? item.key.empty() || item.key.size() > config_.max_key : !item.key.empty())
        return Status::invalid;
    const unsigned cls = class_of(context);
    if (item.kind == Item::record) {
        if (item.version < 1 || item.stamp < item.incarnation) return Status::invalid;
        if (item.value.size() > config_.classes[cls].max_value) return Status::invalid;
    } else if (!item.value.empty()) {
        return Status::invalid;
    }
    ClassUsage& u = usage_[cls];
    const auto floor = context_tombs_.find(context);
    const bool has_floor = floor != context_tombs_.end();

    if (item.kind == Item::context_tombstone) {
        if (item.keep_until <= now) return Status::ok;  // passed: no effect at all
        if (has_floor) {
            if (item.stamp < floor->second.stamp) return Status::ok;
            if (item.stamp == floor->second.stamp) {
                floor->second.keep_until = std::max(floor->second.keep_until, item.keep_until);
                return Status::ok;
            }
        }
        clear_covered(context, item.stamp);
        if (has_floor) {
            floor->second = ContextTomb{item.stamp, item.keep_until};
            return Status::ok;
        }
        if (!charge(u, touch_cost(context.size()))) return Status::no_room;
        ++u.tombstones;
        context_tombs_.emplace(context, ContextTomb{item.stamp, item.keep_until});
        return Status::ok;
    }

    if (item.kind == Item::touch) {
        if (has_floor && !(floor->second.stamp < item.stamp)) return Status::ok;
        const auto held = touches_.find(context);
        if (held != touches_.end()) {
            if (item.stamp < held->second.stamp) return Status::ok;
            if (item.stamp == held->second.stamp)
                return item.expires == held->second.expires ? Status::ok : Status::invalid;
            held->second.stamp = item.stamp;  // the charge follows the context, not the touch
            held->second.expires = item.expires;
            return Status::ok;
        }
        const bool empty = records_.find(context) == records_.end();
        if (empty && !charge(u, touch_cost(context.size()))) return Status::no_room;
        touches_.emplace(context, Touch{item.stamp, item.expires, empty});
        return Status::ok;
    }

    const auto table = records_.find(context);
    const auto record =
        table == records_.end() ? Table::iterator{} : table->second.find(item.key);
    const bool has_record = table != records_.end() && record != table->second.end();
    Tomb* tomb = nullptr;
    const auto tombs = tombs_.find(context);
    if (tombs != tombs_.end()) {
        const auto it = tombs->second.find(item.key);
        if (it != tombs->second.end()) tomb = &it->second;
    }

    if (item.kind == Item::tombstone) {
        if (item.keep_until <= now) return Status::ok;  // passed: no effect at all
        if (has_floor && !(floor->second.stamp < item.stamp)) return Status::ok;
        if (tomb != nullptr) {
            if (item.stamp < tomb->stamp) return Status::ok;
            if (item.stamp == tomb->stamp) {
                tomb->keep_until = std::max(tomb->keep_until, item.keep_until);
                return Status::ok;
            }
        }
        if (has_record && !(item.stamp < record->second.incarnation)) {
            u.used -= record_cost(context.size(), item.key.size(), record->second.value.size());
            --u.records;
            table->second.erase(record);
            if (table->second.empty()) records_.erase(table);
            settle_touch(context);
        }
        if (tomb != nullptr) {
            *tomb = Tomb{item.stamp, item.keep_until};
            return Status::ok;
        }
        if (!charge(u, tombstone_cost(context.size(), item.key.size()))) return Status::no_room;
        ++u.tombstones;
        tombs_[context].emplace(item.key, Tomb{item.stamp, item.keep_until});
        return Status::ok;
    }

    // A record.
    if (has_floor && !(floor->second.stamp < item.incarnation)) return Status::ok;
    if (tomb != nullptr && !(tomb->stamp < item.incarnation)) return Status::ok;
    const uint64_t cost = record_cost(context.size(), item.key.size(), item.value.size());
    uint64_t released = 0;
    if (has_record) {
        const Record& held = record->second;
        const auto arriving = std::tie(item.incarnation, item.version, item.stamp);
        const auto holding = std::tie(held.incarnation, held.version, held.stamp);
        if (arriving < holding) return Status::ok;
        if (!(holding < arriving))  // the same record: anything else in it must agree
            return item.value == held.value && item.expires == held.expires ? Status::ok : Status::invalid;
        released = record_cost(context.size(), item.key.size(), held.value.size());
    } else if (table == records_.end()) {
        // The first record of a context releases the charge of the context's touch.
        const auto touch = touches_.find(context);
        if (touch != touches_.end() && touch->second.charged) released = touch_cost(context.size());
    }
    if (cost > u.limit - (u.used - released)) return Status::no_room;

    Record r;
    r.value = item.value;
    r.version = item.version;
    r.expires = item.expires;
    r.incarnation = item.incarnation;
    r.stamp = item.stamp;
    r.tag = tag_of(context, item.key, r);
    if (has_record) {
        u.used = u.used - released + cost;
        record->second = std::move(r);
    } else {
        u.used += cost;  // the touch's charge is released by settle_touch
        ++u.records;
        records_[context].emplace(item.key, std::move(r));
        settle_touch(context);
    }
    return Status::ok;
}

void Store::for_each_item(const std::function<void(const Item&)>& fn) const {
    std::shared_lock lock(mutex_);
    for (const auto& entry : context_tombs_) {
        Item item;
        item.kind = Item::context_tombstone;
        item.context = entry.first;
        item.stamp = entry.second.stamp;
        item.keep_until = entry.second.keep_until;
        fn(item);
    }
    for (const auto& entry : touches_) {
        Item item;
        item.kind = Item::touch;
        item.context = entry.first;
        item.stamp = entry.second.stamp;
        item.expires = entry.second.expires;
        fn(item);
    }
    for (const auto& table : tombs_) {
        for (const auto& entry : table.second) {
            Item item;
            item.kind = Item::tombstone;
            item.context = table.first;
            item.key = entry.first;
            item.stamp = entry.second.stamp;
            item.keep_until = entry.second.keep_until;
            fn(item);
        }
    }
    for (const auto& table : records_) {
        for (const auto& entry : table.second) {
            Item item;
            item.kind = Item::record;
            item.context = table.first;
            item.key = entry.first;
            item.value = entry.second.value;
            item.version = entry.second.version;
            item.expires = entry.second.expires;  // its own, not the touched one
            item.incarnation = entry.second.incarnation;
            item.stamp = entry.second.stamp;
            fn(item);
        }
    }
}

uint64_t Store::merge_refused() const {
    std::shared_lock lock(mutex_);
    return merge_refused_;
}

uint64_t Store::merge_refused_tombstones() const {
    std::shared_lock lock(mutex_);
    return merge_refused_tombstones_;
}

uint64_t Store::merge_invalid() const {
    std::shared_lock lock(mutex_);
    return merge_invalid_;
}

}  // namespace rs
