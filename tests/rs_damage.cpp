// SPDX-License-Identifier: Apache-2.0
// What the store does with a record whose stored fields no longer match the
// tag it was stored with. Nothing in the store's interface produces such a
// record, so this file alone reaches into the store to make one.
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

#include "rs_check.hpp"
#include "rs_types.hpp"

#include "rs_store.hpp"
#include "rs_wire.hpp"

namespace rs {

// The store's declared test hook: reaches the stored record of a key.
struct StoreTestAccess {
    static auto& held(Store& s, const std::string& ctx, const std::string& key) {
        auto& contexts = s.stripe_of(ctx).contexts;
        const auto entry = contexts.find(ctx);
        CHECK(entry != contexts.end());
        const auto record = entry->second.records.find(key);
        CHECK(record != entry->second.records.end());
        return record->second;
    }
};

}  // namespace rs

namespace {

constexpr int64_t now = 10;

rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.budget = 1 << 16;
    c.max_value = 1024;
    c.tombstone_seconds = 100;
    c.sweep_grace = 0;
    return c;
}

rs::Op create(std::string ctx, std::string key, std::string value, uint64_t stamp_ms) {
    rs::Op o;
    o.kind = rs::Op::create;
    o.context = std::move(ctx);
    o.key = std::move(key);
    o.value = std::move(value);
    o.expires = 900;
    o.stamp = rs::Stamp{stamp_ms, 0, 1};
    return o;
}

// The stored record, to be altered behind the store's back.
auto& held(rs::Store& s, const std::string& ctx, const std::string& key) {
    return rs::StoreTestAccess::held(s, ctx, key);
}

std::vector<rs::Item> exported(const rs::Store& s) {
    std::vector<rs::Item> out;
    s.for_each_item([&](const rs::Item& item) { out.push_back(item); });
    return out;
}

bool exports_record(const rs::Store& s, const std::string& ctx, const std::string& key) {
    const auto items = exported(s);
    return std::any_of(items.begin(), items.end(), [&](const rs::Item& item) {
        return item.kind == rs::Item::record && item.context == ctx && item.key == key;
    });
}

// Everything the store exports, as a peer would be sent it.
std::string wire_of(const rs::Store& s, const rs::Config& c) {
    std::string wire;
    s.for_each_item([&](const rs::Item& item) { rs::encode(c.binding, item, wire); });
    return wire;
}

// Decodes every item and merges it; every one must decode and merge cleanly.
void deliver(const std::string& wire, const rs::Config& c, rs::Store& to) {
    size_t at = 0;
    while (at < wire.size()) {
        rs::Item item;
        size_t used = 0;
        CHECK(rs::decode(c.binding, reinterpret_cast<const unsigned char*>(wire.data()) + at,
                         wire.size() - at, item, used) == rs::Status::ok);
        CHECK(used > 0);
        at += used;
        CHECK(to.merge(item, now) == rs::Status::ok);
    }
}

// A read does not check the tag: it returns what is stored. A damaged record
// is left out of the export, and so never reaches another store, while the
// records beside it still do.
void read_but_not_exported() {
    const auto c = cfg();
    rs::Store a(c), b(c);
    CHECK(a.apply(create("ctx", "k1", "value-a", 1000), now) == rs::Status::ok);
    CHECK(a.apply(create("ctx", "other", "plain", 1001), now) == rs::Status::ok);
    CHECK(a.read("ctx", "k1", now).status == rs::Status::ok);
    CHECK(exports_record(a, "ctx", "k1"));
    CHECK(a.corrupt_count() == 0);

    held(a, "ctx", "k1").value = "value-b";

    const auto read = a.read("ctx", "k1", now);
    CHECK(read.status == rs::Status::ok && read.value == "value-b");
    CHECK(a.corrupt_count() == 0);

    CHECK(!exports_record(a, "ctx", "k1"));
    CHECK(a.corrupt_count() == 1);  // the export found it
    CHECK(exports_record(a, "ctx", "other"));
    for (const auto& item : exported(a)) CHECK(item.value != "value-b");

    deliver(wire_of(a, c), c, b);
    CHECK(b.read("ctx", "k1", now).status == rs::Status::missing);
    const auto other = b.read("ctx", "other", now);
    CHECK(other.status == rs::Status::ok && other.value == "plain");
    CHECK(b.corrupt_count() == 0);
    CHECK(b.merge_invalid() == 0);
}

// Whichever tagged field was altered, the record is read as stored and not
// exported.
void every_field() {
    const auto c = cfg();
    const std::function<void(rs::Store&)> damage[] = {
        [](rs::Store& s) { held(s, "ctx", "k").value[0] ^= 1; },
        [](rs::Store& s) { held(s, "ctx", "k").value.push_back('x'); },
        [](rs::Store& s) { held(s, "ctx", "k").expires += 1; },
        [](rs::Store& s) { held(s, "ctx", "k").version += 1; },
        [](rs::Store& s) { held(s, "ctx", "k").incarnation.counter += 1; },
        [](rs::Store& s) { held(s, "ctx", "k").stamp.ms += 1; },
        [](rs::Store& s) { held(s, "ctx", "k").tag ^= 1; },
    };
    for (const auto& alter : damage) {
        rs::Store a(c), b(c);
        CHECK(a.apply(create("ctx", "k", "value", 1000), now) == rs::Status::ok);
        alter(a);
        CHECK(a.read("ctx", "k", now).status == rs::Status::ok && a.corrupt_count() == 0);
        CHECK(!exports_record(a, "ctx", "k"));
        CHECK(exported(a).empty());
        deliver(wire_of(a, c), c, b);
        CHECK(b.read("ctx", "k", now).status == rs::Status::missing);
    }
}

// A sound copy of the same record from another store takes the damaged one's
// place instead of being refused as a twin.
void repaired_by_a_sound_copy() {
    const auto c = cfg();
    rs::Store a(c), b(c);
    CHECK(a.apply(create("ctx", "k1", "value-a", 1000), now) == rs::Status::ok);
    deliver(wire_of(a, c), c, b);
    CHECK(b.read("ctx", "k1", now).value == "value-a");
    const auto sound = wire_of(a, c);
    const auto used = a.usage().used;

    held(a, "ctx", "k1").value = "value-b";
    CHECK(a.read("ctx", "k1", now).value == "value-b");
    const auto found = a.corrupt_count();
    CHECK(found == 0);

    deliver(wire_of(b, c), c, a);  // merge returned ok, not invalid
    CHECK(a.merge_invalid() == 0);
    CHECK(a.corrupt_count() == found + 1);
    const auto read = a.read("ctx", "k1", now);
    CHECK(read.status == rs::Status::ok && read.value == "value-a" && read.version == 1);
    CHECK(wire_of(a, c) == sound);
    CHECK(wire_of(a, c) == wire_of(b, c));
    CHECK(a.usage().used == used);
    CHECK(a.usage().records == 1);
    CHECK(a.corrupt_count() == found + 1);  // sound again: nothing more is found

    // The same holds when the damage is in the expiry.
    held(a, "ctx", "k1").expires = 20;
    deliver(wire_of(b, c), c, a);
    CHECK(a.read("ctx", "k1", now).expires == 900);
    CHECK(wire_of(a, c) == sound);
}

// The damaged copy does not travel the other way: the store that holds the
// sound record is given nothing for that key.
void damage_does_not_replace_a_sound_copy() {
    const auto c = cfg();
    rs::Store a(c), b(c);
    CHECK(a.apply(create("ctx", "k1", "value-a", 1000), now) == rs::Status::ok);
    deliver(wire_of(a, c), c, b);
    held(a, "ctx", "k1").value = "value-b";
    deliver(wire_of(a, c), c, b);
    const auto read = b.read("ctx", "k1", now);
    CHECK(read.status == rs::Status::ok && read.value == "value-a");
    CHECK(b.merge_invalid() == 0);
}

// A sound held record still refuses a twin, and is not counted as damaged.
void a_twin_of_a_sound_record_is_still_refused() {
    const auto c = cfg();
    rs::Store a(c);
    CHECK(a.apply(create("ctx", "k1", "value-a", 1000), now) == rs::Status::ok);
    auto items = exported(a);
    CHECK(items.size() == 1);
    items[0].value = "value-b";
    CHECK(a.merge(items[0], now) == rs::Status::invalid);
    CHECK(a.merge_invalid() == 1);
    CHECK(a.corrupt_count() == 0);
    CHECK(a.read("ctx", "k1", now).value == "value-a");
}

// A later version replaces a damaged record as it replaces any other.
void replaced_by_a_later_version() {
    const auto c = cfg();
    rs::Store a(c), b(c);
    CHECK(a.apply(create("ctx", "k", "one", 1000), now) == rs::Status::ok);
    deliver(wire_of(a, c), c, b);
    rs::Op update = create("ctx", "k", "two", 2000);
    update.kind = rs::Op::update;
    CHECK(b.apply(update, now) == rs::Status::ok);

    held(a, "ctx", "k").value = "bad";
    deliver(wire_of(b, c), c, a);
    const auto read = a.read("ctx", "k", now);
    CHECK(read.status == rs::Status::ok && read.value == "two" && read.version == 2);
    CHECK(wire_of(a, c) == wire_of(b, c));
    CHECK(a.usage().used == b.usage().used);
}

// An item damaged on its way from a peer is still caught: decode checks the
// tag and refuses it.
void a_damaged_item_is_refused_by_decode() {
    const auto c = cfg();
    rs::Store a(c);
    CHECK(a.apply(create("ctx", "k1", "value-a", 1000), now) == rs::Status::ok);
    std::string wire = wire_of(a, c);
    const size_t at = wire.find("value-a");
    CHECK(at != std::string::npos);
    wire[at] ^= 1;
    rs::Item item;
    size_t used = 0;
    CHECK(rs::decode(c.binding, reinterpret_cast<const unsigned char*>(wire.data()), wire.size(), item, used) ==
          rs::Status::corrupt);
}

}  // namespace

int main() {
    read_but_not_exported();
    a_damaged_item_is_refused_by_decode();
    every_field();
    repaired_by_a_sound_copy();
    damage_does_not_replace_a_sound_copy();
    a_twin_of_a_sound_record_is_still_refused();
    replaced_by_a_later_version();
    return 0;
}
