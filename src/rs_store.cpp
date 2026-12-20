// SPDX-License-Identifier: Apache-2.0
#include "rs_store.hpp"

#include <algorithm>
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

Store::Decision Store::decide(const Op& op, int64_t now) const {
    Decision d;
    if (op.kind != Op::create && op.kind != Op::update && op.kind != Op::remove) return d;
    if (!within_limits(op)) return d;
    d.cls = class_of(op.context);
    const auto table = records_.find(op.context);
    if (table != records_.end()) {
        const auto it = table->second.find(op.key);
        if (it != table->second.end()) {
            d.found = &it->second;
            d.old_cost = record_cost(op.context.size(), op.key.size(), it->second.value.size());
        }
    }
    const bool live = d.found != nullptr && d.found->expires > now;
    const ClassUsage& u = usage_[d.cls];
    const auto fits = [&](bool frees_old) {
        const uint64_t base = u.used - (frees_old ? d.old_cost : 0);
        return base <= u.limit && d.new_cost <= u.limit - base;
    };

    if (op.kind == Op::remove) {
        d.drop_old = live;
        d.status = live ? Status::ok : Status::missing;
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

ReadResult Store::read(std::string_view context, std::string_view key, int64_t now) const {
    ReadResult out;
    if (context.empty() || key.empty() || context.size() > config_.max_context ||
        key.size() > config_.max_key)
        return out;
    std::shared_lock lock(mutex_);
    const auto table = records_.find(context);
    if (table == records_.end()) return out;
    const auto it = table->second.find(key);
    if (it == table->second.end() || it->second.expires <= now) return out;
    const Record& r = it->second;
    if (tag_of(table->first, it->first, r) != r.tag) {
        corrupt_.fetch_add(1, std::memory_order_relaxed);
        out.status = Status::corrupt;
        return out;
    }
    out.status = Status::ok;
    out.version = r.version;
    out.expires = r.expires;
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
        if (table->second.empty()) records_.erase(table);
    }
    if (!d.store) return Status::ok;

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
    if (version != nullptr) *version = d.version;
    return Status::ok;
}

ClassUsage Store::usage(unsigned class_index) const {
    std::shared_lock lock(mutex_);
    return class_index < usage_.size() ? usage_[class_index] : ClassUsage{};
}

uint64_t Store::corrupt_count() const { return corrupt_.load(std::memory_order_relaxed); }

}  // namespace rs
