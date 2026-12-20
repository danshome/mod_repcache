// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <numeric>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "rs_check.hpp"
#include "rs_store.hpp"
#include "rs_wire.hpp"

namespace {

constexpr auto C = rs::Op::create;
constexpr auto U = rs::Op::update;
constexpr auto D = rs::Op::remove;
constexpr auto X = rs::Op::remove_context;
constexpr auto T = rs::Op::touch;
constexpr auto ok = rs::Status::ok;
constexpr auto invalid = rs::Status::invalid;
constexpr auto missing = rs::Status::missing;
constexpr auto no_room = rs::Status::no_room;

// Two roomy classes; contexts "c2" and "c3" use the second.
rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.classes = {{"a", 1u << 20, 1024}, {"b", 1u << 20, 1024}};
    c.contexts = {{"c2", 1}, {"c3", 1}};
    c.tombstone_seconds = 100;
    c.clock_tolerance = 5;
    return c;
}

// One class of exactly this many bytes.
rs::Config tight(uint64_t bytes) {
    rs::Config c = cfg();
    c.classes = {{"a", bytes, 1024}};
    c.contexts.clear();
    return c;
}

rs::Op op(rs::Op::Kind kind, std::string ctx, std::string key, std::string value, int64_t expires,
          uint64_t stamp_ms) {
    rs::Op o;
    o.kind = kind;
    o.context = std::move(ctx);
    o.key = std::move(key);
    o.value = std::move(value);
    o.expires = expires;
    o.stamp = rs::Stamp{stamp_ms, 0, 1};
    return o;
}

// A record written at this stamp. Version 1 was created then; a later version
// was created one millisecond earlier, since only an update leaves a version
// above 1 and its stamp is always after the create's.
rs::Item record_item(std::string context, std::string key, std::string value, int32_t version,
                     uint64_t stamp_ms, int64_t expires = 900) {
    rs::Item i;
    i.kind = rs::Item::record;
    i.context = std::move(context);
    i.key = std::move(key);
    i.value = std::move(value);
    i.version = version;
    i.expires = expires;
    i.stamp = rs::Stamp{stamp_ms, 0, 1};
    i.incarnation = rs::Stamp{version == 1 ? stamp_ms : stamp_ms - 1, 0, 1};
    return i;
}

rs::Item touch_item(std::string context, int64_t expires, uint64_t stamp_ms) {
    rs::Item i;
    i.kind = rs::Item::touch;
    i.context = std::move(context);
    i.expires = expires;
    i.stamp = rs::Stamp{stamp_ms, 0, 1};
    return i;
}

rs::Item tomb_item(std::string context, std::string key, uint64_t stamp_ms, int64_t keep_until) {
    rs::Item i;
    i.kind = rs::Item::tombstone;
    i.context = std::move(context);
    i.key = std::move(key);
    i.stamp = rs::Stamp{stamp_ms, 0, 1};
    i.keep_until = keep_until;
    return i;
}

rs::Item context_tomb_item(std::string context, uint64_t stamp_ms, int64_t keep_until) {
    rs::Item i;
    i.kind = rs::Item::context_tombstone;
    i.context = std::move(context);
    i.stamp = rs::Stamp{stamp_ms, 0, 1};
    i.keep_until = keep_until;
    return i;
}

std::vector<rs::Item> items(const rs::Store& s) {
    std::vector<rs::Item> out;
    s.for_each_item([&](const rs::Item& i) { out.push_back(i); });
    return out;
}

// The store's export as sorted encodings: equal exactly when two stores hold
// the same items.
std::vector<std::string> snapshot(const rs::Store& s) {
    std::vector<std::string> out;
    for (const rs::Item& i : items(s)) {
        out.emplace_back();
        rs::encode("b1", i, out.back());
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool same_usage(const rs::Store& a, const rs::Store& b) {
    for (unsigned c = 0; c < 2; ++c) {
        const rs::ClassUsage x = a.usage(c), y = b.usage(c);
        if (x.used != y.used || x.records != y.records || x.tombstones != y.tombstones) return false;
    }
    return true;
}

void copy(const rs::Store& from, rs::Store& to, int64_t now = 10) {
    for (const rs::Item& i : items(from)) CHECK(to.merge(i, now) == ok);
}

void exchange(rs::Store& a, rs::Store& b) {
    copy(a, b);
    copy(b, a);
}

// Delivers the list to fresh stores in every order, once, with every item
// twice in a row, and with the whole order repeated. Every store must export
// the same items and report the same usage; returns that export.
std::vector<std::string> every_order(const std::vector<rs::Item>& list, int64_t now = 10) {
    std::vector<size_t> order(list.size());
    std::iota(order.begin(), order.end(), size_t{0});
    std::unique_ptr<rs::Store> first;
    do {
        auto once = std::make_unique<rs::Store>(cfg());
        rs::Store twice(cfg()), again(cfg());
        for (size_t i : order) {
            CHECK(once->merge(list[i], now) == ok);
            CHECK(twice.merge(list[i], now) == ok && twice.merge(list[i], now) == ok);
        }
        for (int round = 0; round < 2; ++round)
            for (size_t i : order) CHECK(again.merge(list[i], now) == ok);
        const auto held = snapshot(*once);
        CHECK(snapshot(twice) == held && snapshot(again) == held);
        CHECK(same_usage(*once, twice) && same_usage(*once, again));
        if (first) CHECK(snapshot(*first) == held && same_usage(*first, *once));
        else first = std::move(once);
    } while (std::next_permutation(order.begin(), order.end()));
    return snapshot(*first);
}

// A delete beats a later update of the record it deleted.
void delete_beats_later_update() {
    rs::Store A(cfg()), B(cfg());
    CHECK(A.apply(op(C, "s", "k", "v1", 900, 1), 10) == ok);
    copy(A, B);
    CHECK(B.apply(op(X, "s", "", "", 0, 5), 10) == ok);  // delete on B at stamp 5
    auto u = op(U, "s", "k", "v2", 900, 9);
    CHECK(A.apply(u, 10) == ok);  // later update on A at stamp 9
    exchange(A, B);
    CHECK(A.read("s", "k", 10).status == missing && B.read("s", "k", 10).status == missing);
    CHECK(snapshot(A) == snapshot(B) && snapshot(A).size() == 1);
}

// Equal versions, different stamps: the higher stamp's value on both, the
// version unchanged, and stable when repeated.
void equal_versions() {
    rs::Store A2(cfg()), B2(cfg());
    CHECK(A2.apply(op(C, "n", "u", "v", 900, 1), 10) == ok);
    copy(A2, B2);
    CHECK(A2.apply(op(U, "n", "u", "fromA", 900, 20), 10) == ok);
    CHECK(B2.apply(op(U, "n", "u", "fromB", 900, 21), 10) == ok);  // both at version 2
    exchange(A2, B2);
    exchange(A2, B2);
    CHECK(A2.read("n", "u", 10).value == "fromB" && A2.read("n", "u", 10).version == 2);
    CHECK(B2.read("n", "u", 10).value == "fromB" && B2.read("n", "u", 10).version == 2);
    CHECK(snapshot(A2) == snapshot(B2));
}

// A merged record at the version ceiling cannot be updated: the version would wrap.
void version_ceiling() {
    rs::Store S(cfg());
    rs::Item top = record_item("m", "k", "x", INT32_MAX, 30);
    CHECK(S.merge(top, 10) == ok);
    CHECK(S.apply(op(U, "m", "k", "y", 900, 31), 10) == invalid);
    CHECK(S.read("m", "k", 10).value == "x" && S.read("m", "k", 10).version == INT32_MAX);
}

// A touch applies to a record whichever arrives first, and is not copied into it.
void touch_before_record() {
    rs::Store J(cfg()), K(cfg());
    CHECK(J.merge(touch_item("s9", 950, 40), 10) == ok);
    CHECK(J.usage(0).used == rs::touch_cost(2));  // kept for a context with no records
    CHECK(J.merge(record_item("s9", "k", "v", 1, 35, /*expires*/ 500), 10) == ok);
    CHECK(J.read("s9", "k", 10).expires == 950);
    CHECK(J.usage(0).used == rs::record_cost(2, 1, 1));  // free beside a record
    CHECK(K.merge(record_item("s9", "k", "v", 1, 35, 500), 10) == ok);
    CHECK(K.merge(touch_item("s9", 950, 40), 10) == ok);
    CHECK(K.read("s9", "k", 10).expires == 950);
    CHECK(snapshot(J) == snapshot(K) && same_usage(J, K));
    // The exported record carries its own expiry.
    for (const rs::Item& i : items(J))
        if (i.kind == rs::Item::record) CHECK(i.expires == 500);
    // A record written after the touch keeps its own expiry; an older touch is dropped.
    CHECK(J.merge(record_item("s9", "n", "v", 1, 41, 300), 10) == ok);
    CHECK(J.read("s9", "n", 10).expires == 300);
    CHECK(J.merge(touch_item("s9", 990, 39), 10) == ok);
    CHECK(J.read("s9", "k", 10).expires == 950);
    // A newer touch may lower the expiry, even below now.
    CHECK(J.merge(touch_item("s9", 10, 45), 10) == ok);
    CHECK(J.read("s9", "k", 10).status == missing && J.read("s9", "n", 10).status == missing);
}

// Incarnations 3 and 7 of one key and a context tombstone at 5: the later
// incarnation survives in every order.
void incarnations_around_context_tombstone() {
    const std::vector<rs::Item> list = {record_item("s", "k", "old", 1, 3), record_item("s", "k", "new", 1, 7),
                                        context_tomb_item("s", 5, 500)};
    const auto held = every_order(list);
    rs::Store s(cfg());
    for (const rs::Item& i : list) CHECK(s.merge(i, 10) == ok);
    CHECK(snapshot(s) == held && held.size() == 2);
    CHECK(s.read("s", "k", 10).value == "new");
    CHECK(s.usage(0).used == rs::record_cost(1, 1, 3) + rs::touch_cost(1));
}

// One incarnation at (version 2, stamp 20), (version 2, stamp 21) and
// (version 3, stamp 25): the highest version stays, at its own version.
void versions_of_one_incarnation() {
    std::vector<rs::Item> list = {record_item("s", "k", "a", 2, 20), record_item("s", "k", "b", 2, 21),
                                  record_item("s", "k", "c", 3, 25)};
    for (rs::Item& i : list) i.incarnation = rs::Stamp{10, 0, 1};
    const auto held = every_order(list);
    rs::Store s(cfg());
    for (const rs::Item& i : list) CHECK(s.merge(i, 10) == ok);
    CHECK(snapshot(s) == held && held.size() == 1);
    CHECK(s.read("s", "k", 10).value == "c" && s.read("s", "k", 10).version == 3);
    // At equal versions the higher value stamp wins.
    list.pop_back();
    every_order(list);
    rs::Store t(cfg());
    for (const rs::Item& i : list) CHECK(t.merge(i, 10) == ok);
    CHECK(t.read("s", "k", 10).value == "b" && t.read("s", "k", 10).version == 2);
}

// A touch at stamp 4 and a context tombstone at stamp 9, against a store that
// created a record, touched and deleted the context locally.
void touch_below_context_tombstone() {
    rs::Store local(cfg());
    CHECK(local.apply(op(C, "s", "k", "v", 500, 2), 10) == ok);
    CHECK(local.apply(op(T, "s", "", "", 900, 4), 10) == ok);
    std::vector<rs::Item> list = items(local);  // the record and the touch
    CHECK(list.size() == 2);
    CHECK(local.apply(op(X, "s", "", "", 0, 9), 10) == ok);
    const std::vector<rs::Item> after = items(local);
    CHECK(after.size() == 1 && after[0].kind == rs::Item::context_tombstone);
    CHECK(after[0].keep_until == 905);  // the touched expiry plus the tolerance
    list.push_back(after[0]);
    CHECK(every_order(list) == snapshot(local));
    // The touch and the context tombstone alone.
    CHECK(every_order({touch_item("s", 900, 4), after[0]}) == snapshot(local));
    rs::Store merged(cfg());
    for (const rs::Item& i : list) CHECK(merged.merge(i, 10) == ok);
    CHECK(same_usage(merged, local) && local.usage(0).used == rs::touch_cost(1));
}

// Record tombstones at 5 and 12 for one key and a context tombstone at 9: each
// survivor keeps its own keep_until.
void tombstones_around_context_tombstone() {
    const std::vector<rs::Item> list = {tomb_item("s", "k", 5, 100), tomb_item("s", "k", 12, 20),
                                        context_tomb_item("s", 9, 50)};
    const auto held = every_order(list);
    rs::Store s(cfg());
    for (const rs::Item& i : list) CHECK(s.merge(i, 10) == ok);
    CHECK(snapshot(s) == held && held.size() == 2 && s.tombstone_count() == 2);
    for (const rs::Item& i : items(s)) {
        if (i.kind == rs::Item::context_tombstone) CHECK(i.stamp.ms == 9 && i.keep_until == 50);
        else CHECK(i.kind == rs::Item::tombstone && i.stamp.ms == 12 && i.keep_until == 20);
    }
    CHECK(s.usage(0).used == rs::touch_cost(1) + rs::tombstone_overhead + 2);
}

// A record at incarnation 3, its tombstone at 5, a re-create at 7 that expires
// and is swept: the first record, delivered again, stays deleted.
void deleted_record_stays_deleted() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "s", "k", "first", 900, 3), 10) == ok);
    const std::vector<rs::Item> first = items(s);
    CHECK(first.size() == 1);
    CHECK(s.apply(op(D, "s", "k", "", 0, 5), 10) == ok);
    CHECK(s.apply(op(C, "s", "k", "second", 50, 7), 10) == ok);
    // The key holds its tombstone beside the later record, and pays for both.
    CHECK(items(s).size() == 2 && s.tombstone_count() == 1);
    CHECK(s.usage(0).used == rs::record_cost(1, 1, 6) + rs::tombstone_overhead + 2);
    s.sweep(60);
    CHECK(s.read("s", "k", 60).status == missing && s.tombstone_count() == 1);
    CHECK(s.merge(first[0], 60) == ok);
    CHECK(s.read("s", "k", 60).status == missing && s.usage(0).records == 0);
    // The same through merge alone.
    rs::Store m(cfg());
    CHECK(m.merge(record_item("s", "k", "first", 1, 3), 10) == ok);
    CHECK(m.merge(tomb_item("s", "k", 5, 905), 10) == ok);
    CHECK(m.read("s", "k", 10).status == missing);
    CHECK(m.merge(record_item("s", "k", "second", 1, 7, 50), 10) == ok);
    CHECK(m.read("s", "k", 10).value == "second" && m.tombstone_count() == 1);
    m.sweep(60);
    CHECK(m.merge(record_item("s", "k", "first", 1, 3), 60) == ok);
    CHECK(m.read("s", "k", 60).status == missing && m.usage(0).records == 0);
    // The tombstone is held beside the later record whichever arrives first.
    CHECK(every_order({record_item("s", "k", "first", 1, 3), tomb_item("s", "k", 5, 905),
                       record_item("s", "k", "second", 1, 7, 50)})
              .size() == 2);
}

// A local operation whose stamp is not strictly greater than everything the
// store holds for what it affects is invalid and changes nothing.
void stale_stamps() {
    rs::Store s(cfg());
    const auto refused = [&](const rs::Op& o) {
        const auto before = snapshot(s);
        const rs::ClassUsage used = s.usage(0);
        CHECK(s.check(o, 10) == invalid && s.apply(o, 10) == invalid);
        CHECK(snapshot(s) == before && s.usage(0).used == used.used && s.usage(0).refused == used.refused);
    };
    CHECK(s.apply(op(C, "c", "k", "v", 900, 10), 10) == ok);
    CHECK(s.apply(op(U, "c", "k", "w", 900, 20), 10) == ok);  // incarnation 10, value stamp 20
    // Against the held record.
    refused(op(C, "c", "k", "x", 900, 20));
    refused(op(U, "c", "k", "x", 900, 20));
    refused(op(U, "c", "k", "x", 900, 15));
    refused(op(D, "c", "k", "", 0, 20));
    refused(op(T, "c", "", "", 950, 20));
    refused(op(X, "c", "", "", 0, 20));
    CHECK(s.check(op(C, "c", "k", "x", 900, 21), 10) == rs::Status::exists);
    CHECK(s.check(op(C, "c", "j", "x", 900, 5), 10) == ok);  // another key holds nothing
    // Against the touch.
    CHECK(s.apply(op(T, "c", "", "", 950, 21), 10) == ok);
    refused(op(T, "c", "", "", 960, 21));
    refused(op(X, "c", "", "", 0, 21));
    // Against the record tombstone.
    CHECK(s.apply(op(D, "c", "k", "", 0, 30), 10) == ok);
    refused(op(C, "c", "k", "x", 900, 30));
    refused(op(U, "c", "k", "x", 900, 30));
    refused(op(D, "c", "k", "", 0, 30));
    refused(op(T, "c", "", "", 950, 30));
    refused(op(X, "c", "", "", 0, 30));
    CHECK(s.check(op(D, "c", "k", "", 0, 31), 10) == missing);
    // Against the context tombstone.
    CHECK(s.apply(op(X, "c", "", "", 0, 40), 10) == ok);
    refused(op(C, "c", "k", "x", 900, 40));
    refused(op(U, "c", "k", "x", 900, 40));
    refused(op(D, "c", "k", "", 0, 40));
    refused(op(T, "c", "", "", 950, 40));
    refused(op(X, "c", "", "", 0, 40));
    CHECK(s.apply(op(C, "c", "k", "x", 900, 41), 10) == ok);
    // Against a record that arrived by merge.
    CHECK(s.merge(record_item("c", "m", "v", 1, 70), 10) == ok);
    refused(op(U, "c", "m", "x", 900, 70));
    refused(op(D, "c", "m", "", 0, 69));
    refused(op(T, "c", "", "", 950, 70));
    refused(op(X, "c", "", "", 0, 70));
    CHECK(s.apply(op(U, "c", "m", "x", 900, 71), 10) == ok);
}

// "Greater than" is strict: an item level with what covers it is dropped.
void strict_comparisons() {
    rs::Store s(cfg());
    CHECK(s.merge(context_tomb_item("s", 9, 500), 10) == ok);
    CHECK(s.merge(record_item("s", "k", "v", 1, 9), 10) == ok);
    CHECK(s.merge(touch_item("s", 900, 9), 10) == ok);
    CHECK(s.merge(tomb_item("s", "k", 9, 500), 10) == ok);
    CHECK(items(s).size() == 1 && s.read("s", "k", 10).status == missing);
    CHECK(s.merge(tomb_item("s", "k", 12, 500), 10) == ok);
    CHECK(s.merge(record_item("s", "k", "v", 1, 12), 10) == ok);
    CHECK(items(s).size() == 2 && s.read("s", "k", 10).status == missing);
    CHECK(s.merge(record_item("s", "k", "v", 1, 13), 10) == ok);
    CHECK(items(s).size() == 3 && s.read("s", "k", 10).status == ok);
    // A context tombstone level with a record's incarnation or a touch removes them.
    rs::Store t(cfg());
    CHECK(t.merge(record_item("s", "k", "v", 1, 9), 10) == ok);
    CHECK(t.merge(touch_item("s", 900, 9), 10) == ok);
    CHECK(t.merge(tomb_item("s", "j", 9, 500), 10) == ok);
    CHECK(t.merge(context_tomb_item("s", 9, 500), 10) == ok);
    CHECK(items(t).size() == 1 && t.usage(0).used == rs::touch_cost(1));
    // A superseded tombstone leaves nothing of itself behind.
    rs::Store w(cfg());
    CHECK(w.merge(context_tomb_item("s", 5, 800), 10) == ok);
    CHECK(w.merge(context_tomb_item("s", 6, 300), 10) == ok);
    CHECK(w.merge(context_tomb_item("s", 4, 900), 10) == ok);
    CHECK(items(w).size() == 1 && items(w)[0].stamp.ms == 6 && items(w)[0].keep_until == 300);
}

// A tombstone whose keep_until has passed has no effect at all; a touch is
// never refused for its age.
void expired_items() {
    rs::Store s(cfg());
    CHECK(s.merge(record_item("s", "k", "v", 1, 3), 10) == ok);
    CHECK(s.merge(tomb_item("s", "k", 5, 10), 10) == ok);       // passed at exactly now
    CHECK(s.merge(context_tomb_item("s", 5, 9), 10) == ok);
    CHECK(items(s).size() == 1 && s.read("s", "k", 10).status == ok && s.tombstone_count() == 0);
    // One second later the same tombstone would have been kept.
    CHECK(s.merge(tomb_item("s", "k", 5, 300), 12) == ok);
    CHECK(s.merge(tomb_item("s", "k", 5, 12), 12) == ok);  // passed: not joined
    CHECK(s.read("s", "k", 12).status == missing && s.tombstone_count() == 1);
    CHECK(items(s).size() == 1 && items(s)[0].keep_until == 300);
    // Tombstones of one identity join by the later keep_until, in either order.
    CHECK(s.merge(tomb_item("s", "k", 5, 400), 12) == ok);
    CHECK(s.merge(tomb_item("s", "k", 5, 350), 12) == ok);
    CHECK(items(s)[0].keep_until == 400);
    rs::Store c(cfg());
    CHECK(c.merge(context_tomb_item("s", 5, 300), 10) == ok);
    CHECK(c.merge(context_tomb_item("s", 5, 400), 10) == ok);
    CHECK(c.merge(context_tomb_item("s", 5, 350), 10) == ok);
    CHECK(items(c).size() == 1 && items(c)[0].keep_until == 400 && c.usage(0).used == rs::touch_cost(1));
    // An expired touch is stored: it may be shortening a lifetime.
    rs::Store t(cfg());
    CHECK(t.merge(touch_item("s", 5, 40), 10) == ok);
    CHECK(items(t).size() == 1);
    CHECK(t.merge(record_item("s", "k", "v", 1, 3), 10) == ok);
    CHECK(t.read("s", "k", 10).status == missing);
    // The record it expired is stored all the same: expiry plays no part in what is kept.
    CHECK(items(t).size() == 2);
}

// Items that no legal history produces are invalid, counted, and change nothing.
void invalid_items() {
    rs::Store s(cfg());
    CHECK(s.merge(record_item("s", "k", "v", 2, 20), 10) == ok);
    CHECK(s.merge(touch_item("s", 900, 30), 10) == ok);
    const auto before = snapshot(s);
    CHECK(s.merge(record_item("s", "k", "other", 2, 20), 10) == invalid);  // a twin with another value
    CHECK(s.merge(record_item("s", "k", "v", 2, 20, 901), 10) == invalid);  // or another expiry
    CHECK(s.merge(touch_item("s", 901, 30), 10) == invalid);
    CHECK(s.merge_invalid() == 3 && snapshot(s) == before);
    CHECK(s.merge(record_item("s", "k", "v", 2, 20), 10) == ok);  // the same item again
    CHECK(s.merge(touch_item("s", 900, 30), 10) == ok);
    CHECK(s.merge_invalid() == 3 && snapshot(s) == before);
    // Malformed items.
    rs::Item bad = record_item("", "k", "v", 1, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item(std::string(256, 'c'), "k", "v", 1, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item("s", "", "v", 1, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item("s", std::string(1025, 'k'), "v", 1, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item("s", "n", std::string(1025, 'v'), 1, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item("s", "n", "v", 0, 40);
    CHECK(s.merge(bad, 10) == invalid);
    bad = record_item("s", "n", "v", 1, 40);
    bad.incarnation = rs::Stamp{41, 0, 1};  // created after its value was written
    CHECK(s.merge(bad, 10) == invalid);
    bad = tomb_item("s", "", 40, 500);
    CHECK(s.merge(bad, 10) == invalid);
    bad = context_tomb_item("s", 40, 500);
    bad.key = "k";
    CHECK(s.merge(bad, 10) == invalid);
    bad = touch_item("s", 900, 40);
    bad.value = "v";
    CHECK(s.merge(bad, 10) == invalid);
    bad = touch_item("s", 900, 40);
    bad.kind = static_cast<rs::Item::Kind>(9);
    CHECK(s.merge(bad, 10) == invalid);
    CHECK(s.merge_invalid() == 14 && snapshot(s) == before && s.merge_refused() == 0);
    // A twin is told only from the item held. Of two that arrive first, the
    // first is stored; under a greater record both are dropped unseen.
    const rs::Item one = record_item("s", "k", "a", 2, 20), other = record_item("s", "k", "b", 2, 20);
    rs::Store first(cfg()), under(cfg());
    CHECK(first.merge(one, 10) == ok && first.merge(other, 10) == invalid);
    CHECK(first.read("s", "k", 10).value == "a" && first.merge_invalid() == 1);
    rs::Item top = record_item("s", "k", "top", 3, 30);
    top.incarnation = one.incarnation;
    CHECK(under.merge(top, 10) == ok);
    CHECK(under.merge(one, 10) == ok && under.merge(other, 10) == ok);
    CHECK(under.read("s", "k", 10).value == "top" && under.merge_invalid() == 0);
}

// What does not fit is refused and counted; a tombstone first frees what it covers.
void space() {
    {
        rs::Store s(tight(rs::record_cost(1, 1, 1)));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3), 10) == ok);  // the class is full
        CHECK(s.merge(record_item("t", "j", "v", 1, 4), 10) == no_room);
        CHECK(s.merge_refused() == 1 && s.merge_refused_tombstones() == 0 && s.usage(0).refused == 1);
        CHECK(s.merge(record_item("t", "k", "longer", 2, 5), 10) == no_room);  // a replacement that grows
        CHECK(s.read("t", "k", 10).value == "v" && s.merge_refused() == 2);
        CHECK(s.merge(touch_item("u", 900, 6), 10) == no_room);  // a context with no records
        CHECK(s.merge_refused() == 3 && s.merge_refused_tombstones() == 0);
        CHECK(s.merge(tomb_item("t", "j", 7, 500), 10) == no_room);  // covers nothing held
        CHECK(s.merge(context_tomb_item("u", 7, 500), 10) == no_room);
        CHECK(s.merge_refused() == 5 && s.merge_refused_tombstones() == 2 && s.usage(0).refused == 5);
        CHECK(items(s).size() == 1 && s.usage(0).used == s.usage(0).limit);
        CHECK(s.merge(touch_item("t", 900, 8), 10) == ok);  // free beside a record
        // A tombstone for the held record always fits; the touch it leaves is charged.
        CHECK(s.merge(tomb_item("t", "k", 9, 500), 10) == ok);
        CHECK(s.usage(0).records == 0 && s.usage(0).tombstones == 1);
        CHECK(s.usage(0).used == rs::tombstone_overhead + 2 + rs::touch_cost(1));
        CHECK(s.merge_refused() == 5);
    }
    {
        // A context tombstone frees every record it covers before it is charged.
        rs::Store s(tight(rs::record_cost(1, 1, 1)));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3), 10) == ok);
        CHECK(s.merge(context_tomb_item("t", 4, 500), 10) == ok);
        CHECK(s.usage(0).used == rs::touch_cost(1) && s.usage(0).records == 0);
        CHECK(s.merge(context_tomb_item("t", 6, 500), 10) == ok);  // a replacement costs nothing more
        CHECK(s.usage(0).used == rs::touch_cost(1) && s.tombstone_count() == 1);
    }
    {
        // A kept touch is charged, released by an arriving record, and once it
        // has expired its records sweep puts a context tombstone in its place.
        rs::Store s(cfg());
        CHECK(s.merge(touch_item("t", 300, 9), 10) == ok);
        CHECK(s.usage(0).used == rs::touch_cost(1));
        CHECK(s.merge(touch_item("t", 400, 10), 10) == ok);  // replaced, charged once
        CHECK(s.usage(0).used == rs::touch_cost(1));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3, 200), 10) == ok);
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 1));
        s.sweep(399);
        CHECK(s.usage(0).records == 1);  // lives by the touch
        s.sweep(400);
        CHECK(s.usage(0).used == rs::touch_cost(1) && s.usage(0).records == 0);
        CHECK(items(s).size() == 1 && items(s)[0].kind == rs::Item::context_tombstone);
        CHECK(items(s)[0].stamp.ms == 10 && items(s)[0].keep_until == 500);
        s.sweep(500);
        CHECK(s.usage(0).used == 0 && items(s).empty());
    }
}

// The limit of the guarantee: a sweep between two deliveries changes the
// result. A record with expiry 5 and a touch that lifts it to 900, at now 10.
// The layer above merges a full exchange before it sweeps.
void sweep_between_deliveries() {
    rs::Store merged(cfg()), swept(cfg());
    CHECK(merged.merge(record_item("s", "k", "v", 1, 3, 5), 10) == ok);
    CHECK(merged.merge(touch_item("s", 900, 4), 10) == ok);
    merged.sweep(10);
    CHECK(merged.read("s", "k", 10).status == ok && merged.read("s", "k", 10).expires == 900);
    CHECK(swept.merge(record_item("s", "k", "v", 1, 3, 5), 10) == ok);
    swept.sweep(10);  // the record has expired and nothing yet says otherwise
    CHECK(swept.merge(touch_item("s", 900, 4), 10) == ok);
    CHECK(swept.read("s", "k", 10).status == missing);
    CHECK(items(merged).size() == 2 && items(swept).size() == 1);
}

// A record updated to a short expiry and swept stays gone: the sweep leaves a
// tombstone at the update's stamp, so the original with its longer expiry,
// arriving late from a store that lagged, is dropped.
void shortened_update_stays() {
    rs::Store s(cfg()), lagging(cfg());
    CHECK(s.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
    copy(s, lagging);  // version 1, expiry 900
    const std::vector<rs::Item> original = items(lagging);
    CHECK(s.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
    s.sweep(19);
    CHECK(s.read("s", "k", 19).value == "short" && s.tombstone_count() == 0);
    s.sweep(20);
    std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::tombstone && left[0].key == "k");
    CHECK(left[0].stamp == (rs::Stamp{2, 0, 1}) && left[0].keep_until == 120);
    CHECK(s.usage(0).used == rs::tombstone_cost(1, 1) && s.usage(0).records == 0);
    CHECK(s.usage(0).tombstones == 1);
    copy(lagging, s, 20);
    CHECK(s.read("s", "k", 20).status == missing && s.usage(0).records == 0);
    // The tombstone travels like any other and takes the original with it.
    copy(s, lagging, 20);
    CHECK(lagging.read("s", "k", 20).status == missing && snapshot(lagging) == snapshot(s));

    // A store that swept later holds the same tombstone with a later
    // keep_until; the two join by the later one.
    rs::Store late(cfg());
    CHECK(late.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
    CHECK(late.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
    late.sweep(50);
    copy(late, s, 50);
    copy(s, late, 50);
    CHECK(snapshot(late) == snapshot(s) && items(s).size() == 1 && items(s)[0].keep_until == 150);
    s.sweep(149);
    CHECK(s.tombstone_count() == 1);
    s.sweep(150);
    CHECK(items(s).empty() && s.usage(0).used == 0);

    // The tombstone left takes the place of the key's older one and keeps the
    // later keep_until of the two.
    rs::Store r(cfg());
    CHECK(r.apply(op(C, "s", "k", "a", 900, 1), 10) == ok);
    CHECK(r.apply(op(D, "s", "k", "", 0, 2), 10) == ok);  // kept until 905
    CHECK(r.apply(op(C, "s", "k", "b", 900, 3), 10) == ok);
    CHECK(r.apply(op(U, "s", "k", "c", 20, 4), 10) == ok);
    r.sweep(20);
    left = items(r);
    CHECK(left.size() == 1 && left[0].stamp.ms == 4 && left[0].keep_until == 905);
    CHECK(r.usage(0).used == rs::tombstone_cost(1, 1));

    // A create that replaces the expired record before any sweep leaves the
    // same tombstone.
    rs::Store w(cfg());
    CHECK(w.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
    CHECK(w.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
    CHECK(w.apply(op(C, "s", "k", "again", 30, 3), 25) == ok);
    CHECK(w.read("s", "k", 25).value == "again" && w.tombstone_count() == 1);
    CHECK(w.usage(0).used == rs::record_cost(1, 1, 5) + rs::tombstone_cost(1, 1));
    w.sweep(30);  // "again" is version 1 and expired by its own expiry: it leaves nothing
    left = items(w);
    CHECK(left.size() == 1 && left[0].stamp.ms == 2 && left[0].keep_until == 125);
    CHECK(w.merge(original[0], 30) == ok && w.read("s", "k", 30).status == missing);
}

// A context touched to a short expiry and swept stays gone: the sweep leaves a
// context tombstone at the touch's stamp.
void shortened_touch_stays() {
    rs::Store s(cfg()), lagging(cfg());
    CHECK(s.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(s.apply(op(C, "s", "j", "w", 900, 2), 10) == ok);
    copy(s, lagging);
    const std::vector<rs::Item> original = items(lagging);
    CHECK(s.apply(op(T, "s", "", "", 20, 3), 10) == ok);
    s.sweep(19);
    CHECK(s.usage(0).records == 2 && s.tombstone_count() == 0);
    s.sweep(20);
    std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::context_tombstone);
    CHECK(left[0].stamp == (rs::Stamp{3, 0, 1}) && left[0].keep_until == 120);
    CHECK(s.usage(0).used == rs::touch_cost(1) && s.usage(0).records == 0);
    CHECK(s.usage(0).tombstones == 1);
    copy(lagging, s, 20);
    CHECK(s.read("s", "k", 20).status == missing && s.read("s", "j", 20).status == missing);
    CHECK(s.usage(0).records == 0);
    copy(s, lagging, 20);
    CHECK(lagging.read("s", "k", 20).status == missing && snapshot(lagging) == snapshot(s));

    // The expired touch of a context without records leaves it too.
    rs::Store t(cfg());
    CHECK(t.merge(touch_item("s", 15, 3), 10) == ok && t.usage(0).used == rs::touch_cost(1));
    t.sweep(14);
    CHECK(items(t).size() == 1 && items(t)[0].kind == rs::Item::touch);
    t.sweep(15);
    left = items(t);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::context_tombstone);
    CHECK(left[0].stamp.ms == 3 && left[0].keep_until == 115);
    CHECK(t.usage(0).used == rs::touch_cost(1) && t.usage(0).tombstones == 1);
    CHECK(t.merge(record_item("s", "k", "v", 1, 2), 15) == ok && t.read("s", "k", 15).status == missing);

    // A record updated after the touch lives by its own expiry, and a context
    // tombstone at the touch's stamp would cover it, because it was created
    // before the touch. While such a record is held the touch stays, and each
    // record the touch expired leaves a tombstone at the touch's stamp instead.
    rs::Store d(cfg());
    CHECK(d.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(d.apply(op(C, "s", "j", "w", 900, 2), 10) == ok);
    CHECK(d.apply(op(T, "s", "", "", 20, 3), 10) == ok);
    CHECK(d.apply(op(U, "s", "k", "kept", 900, 4), 10) == ok);
    d.sweep(20);
    CHECK(d.read("s", "k", 20).value == "kept");
    left = items(d);
    CHECK(left.size() == 3 && left[0].kind == rs::Item::touch);
    CHECK(left[1].kind == rs::Item::tombstone && left[1].key == "j");
    CHECK(left[1].stamp.ms == 3 && left[1].keep_until == 120);
    CHECK(d.usage(0).used == rs::record_cost(1, 1, 4) + rs::tombstone_cost(1, 1));
    for (const rs::Item& i : original) CHECK(d.merge(i, 20) == ok);
    CHECK(d.read("s", "j", 20).status == missing && d.read("s", "k", 20).value == "kept");
    CHECK(d.usage(0).records == 1);
    // Once nothing is held beneath the touch, the context tombstone is left. It
    // keeps the later keep_until of the tombstones it replaces.
    CHECK(d.apply(op(U, "s", "k", "last", 30, 5), 20) == ok);
    d.sweep(30);
    left = items(d);
    CHECK(left.size() == 2 && left[0].kind == rs::Item::context_tombstone);
    CHECK(left[0].stamp.ms == 3 && left[0].keep_until == 130);
    CHECK(left[1].kind == rs::Item::tombstone && left[1].key == "k");
    CHECK(left[1].stamp.ms == 5 && left[1].keep_until == 130);
    CHECK(d.usage(0).used == rs::touch_cost(1) + rs::tombstone_cost(1, 1));
}

// A record that expires by the expiry it was created with leaves nothing:
// every copy of it carries the same expiry.
void plain_expiry_leaves_nothing() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
    s.sweep(20);
    CHECK(items(s).empty() && s.usage(0).used == 0 && s.tombstone_count() == 0);
    // Nor does one created after the context's touch, which does not apply to it.
    CHECK(s.apply(op(C, "s", "k", "v", 900, 2), 10) == ok);
    CHECK(s.apply(op(T, "s", "", "", 900, 3), 10) == ok);
    CHECK(s.apply(op(C, "s", "j", "w", 20, 4), 10) == ok);
    s.sweep(20);
    CHECK(items(s).size() == 2 && s.tombstone_count() == 0);
    CHECK(s.read("s", "j", 20).status == missing && s.read("s", "k", 20).status == ok);
    CHECK(s.merge(record_item("s", "j", "w", 1, 4, 20), 20) == ok);  // a late copy is expired as well
    CHECK(s.read("s", "j", 20).status == missing);
}

// A touch on a store that lags does not delete what another store wrote. The
// record expired here by the expiry it was created with, and another store
// had lengthened it in time by an update this store has not merged. The touch
// removes this store's expired copy and leaves no tombstone, so the update is
// live on both stores after they exchange, as it is when this store only
// sweeps.
void touch_keeps_unseen_update() {
    for (const bool touch : {false, true}) {
        rs::Store a(cfg()), b(cfg());
        CHECK(a.apply(op(C, "s", "k", "v1", 15, 1), 10) == ok);
        CHECK(a.apply(op(C, "s", "m", "other", 900, 2), 10) == ok);
        copy(a, b);
        CHECK(b.apply(op(U, "s", "k", "v2", 900, 3), 12) == ok);
        CHECK(a.read("s", "k", 20).status == missing);  // expired here, not yet swept
        if (touch) CHECK(a.apply(op(T, "s", "", "", 900, 50), 20) == ok);
        else a.sweep(20);
        CHECK(a.read("s", "k", 20).status == missing && a.tombstone_count() == 0);
        for (int round = 0; round < 2; ++round) {
            copy(a, b, 21);
            copy(b, a, 21);
        }
        for (const rs::Store* x : {&a, &b}) {
            const rs::ReadResult r = x->read("s", "k", 21);
            CHECK(r.status == ok && r.value == "v2" && r.version == 2 && r.expires == 900);
            CHECK(x->tombstone_count() == 0);
        }
        CHECK(snapshot(a) == snapshot(b) && same_usage(a, b));
    }
}

// A local touch applies to the records that are live on the issuing store
// when it is issued. Its own copy of one that has expired and not yet been
// swept is removed first, with or without a sweep before the touch. A record
// whose expiry an update or an earlier touch had set leaves a tombstone, which
// keeps it gone on a store that still holds it; one that expired by the
// expiry it was created with leaves nothing and comes back.
void touch_leaves_expired_records() {
    {
        // Expired by an update that shortened it.
        rs::Store s(cfg()), swept(cfg()), peer(cfg());
        for (rs::Store* x : {&s, &swept}) {
            CHECK(x->apply(op(C, "s", "j", "j1", 900, 1), 10) == ok);
            CHECK(x->apply(op(C, "s", "k", "k1", 900, 2), 10) == ok);
            CHECK(x->apply(op(U, "s", "j", "short", 20, 3), 10) == ok);
        }
        copy(s, peer);  // holds the shortened record and will not sweep
        CHECK(s.read("s", "j", 19).value == "short" && s.read("s", "j", 25).status == missing);
        CHECK(s.check(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.read("s", "j", 25).status == missing && s.read("s", "j", 500).status == missing);
        CHECK(s.read("s", "k", 25).expires == 900);
        const std::vector<rs::Item> left = items(s);
        CHECK(left.size() == 3 && left[0].kind == rs::Item::touch && left[0].stamp.ms == 50);
        CHECK(left[1].kind == rs::Item::tombstone && left[1].key == "j");
        CHECK(left[1].stamp.ms == 3 && left[1].keep_until == 125);
        CHECK(left[2].kind == rs::Item::record && left[2].key == "k");
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 2) + rs::tombstone_cost(1, 1));
        CHECK(s.usage(0).records == 1 && s.usage(0).tombstones == 1);
        // The same as when sweep ran first.
        swept.sweep(25);
        CHECK(swept.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(snapshot(swept) == snapshot(s) && same_usage(swept, s));
        copy(s, peer, 25);
        CHECK(peer.read("s", "j", 25).status == missing && snapshot(peer) == snapshot(s));
    }
    {
        // Expired by an earlier touch, which the new touch replaces. The other
        // record was written after that touch and is live.
        rs::Store s(cfg()), swept(cfg()), peer(cfg());
        for (rs::Store* x : {&s, &swept}) {
            CHECK(x->apply(op(C, "s", "j", "j1", 900, 1), 10) == ok);
            CHECK(x->apply(op(C, "s", "k", "k1", 900, 2), 10) == ok);
            CHECK(x->apply(op(T, "s", "", "", 20, 3), 10) == ok);
            CHECK(x->apply(op(U, "s", "k", "k2", 900, 4), 10) == ok);
        }
        copy(s, peer);
        CHECK(s.read("s", "j", 25).status == missing);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.read("s", "j", 25).status == missing && s.read("s", "k", 25).value == "k2");
        const std::vector<rs::Item> left = items(s);
        CHECK(left.size() == 3 && left[0].kind == rs::Item::touch && left[0].stamp.ms == 50);
        CHECK(left[1].kind == rs::Item::tombstone && left[1].key == "j");
        CHECK(left[1].stamp.ms == 3 && left[1].keep_until == 125);
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 2) + rs::tombstone_cost(1, 1));
        swept.sweep(25);
        CHECK(swept.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(snapshot(swept) == snapshot(s) && same_usage(swept, s));
        copy(s, peer, 25);
        CHECK(peer.read("s", "j", 25).status == missing && snapshot(peer) == snapshot(s));
    }
    {
        // Expired by the expiry it was created with. The touch removes it and
        // leaves nothing, as sweep does, with or without a sweep first.
        //
        // A limit follows, pinned here as it is. Every store reads the record
        // as missing, and one of them has not swept it. merge does not look at
        // expiry, so that store takes the touch for the record and reads it
        // again, and once its copy is merged back the store that issued the
        // touch reads it again too, whether it had swept before the touch or
        // not. Sweeping after every merge does not change that.
        for (const bool sweep_first : {false, true}) {
            rs::Store s(cfg()), peer(cfg());
            CHECK(s.apply(op(C, "s", "j", "j1", 20, 1), 10) == ok);
            CHECK(s.apply(op(C, "s", "k", "k1", 900, 2), 10) == ok);
            copy(s, peer);
            CHECK(s.read("s", "j", 25).status == missing && peer.read("s", "j", 25).status == missing);
            if (sweep_first) s.sweep(25);
            CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
            CHECK(s.read("s", "j", 25).status == missing && s.read("s", "k", 25).expires == 900);
            const std::vector<rs::Item> left = items(s);
            CHECK(left.size() == 2 && left[0].kind == rs::Item::touch && left[1].key == "k");
            CHECK(s.usage(0).used == rs::record_cost(1, 1, 2) && s.tombstone_count() == 0);
            copy(s, peer, 25);
            peer.sweep(25);
            CHECK(peer.read("s", "j", 25).value == "j1" && peer.read("s", "j", 25).expires == 900);
            CHECK(s.read("s", "j", 25).status == missing);
            copy(peer, s, 25);
            s.sweep(25);
            CHECK(s.read("s", "j", 25).value == "j1" && s.read("s", "j", 25).expires == 900);
            CHECK(s.read("s", "j", 899).status == ok && snapshot(s) == snapshot(peer));
        }
    }
    {
        // With no live record the touch stores nothing and changes nothing.
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "s", "j", "j1", 20, 1), 10) == ok);
        const auto held = snapshot(s);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(snapshot(s) == held && s.read("s", "j", 25).status == missing);
    }
}

// A limit, pinned here as it is: a record of a later incarnation that is
// merged over an updated record leaves no tombstone, in either order of
// arrival. Once the later record has expired by the expiry it was created
// with and has been swept, the first version of the earlier incarnation,
// arriving late, is readable again, although the update had shortened it.
// That holds whether the shortened record had expired or was still live when
// it was replaced, so sweeping around every merge does not avoid it. A store
// that swept the shortened record after it expired and before the later
// incarnation arrived, or that put the later incarnation there by a create of
// its own over the expired record, holds a tombstone and is not affected.
void superseded_incarnation_leaves_nothing() {
    const rs::Item v1 = record_item("s", "k", "long", 1, 1, 900);
    const rs::Item v2 = record_item("s", "k", "short", 2, 2, 20);  // incarnation 1, updated at 2
    const rs::Item again = record_item("s", "k", "again", 1, 7, 30);
    const std::vector<rs::Item> orders[] = {{v1, v2, again}, {again, v1, v2}, {v2, again, v1}};
    for (const auto& order : orders) {
        rs::Store s(cfg());
        for (const rs::Item& i : order) CHECK(s.merge(i, 25) == ok);
        CHECK(s.read("s", "k", 25).value == "again");
        CHECK(items(s).size() == 1 && s.tombstone_count() == 0);
        s.sweep(40);
        CHECK(items(s).empty() && s.usage(0).used == 0);
        CHECK(s.merge(v1, 40) == ok);
        CHECK(s.read("s", "k", 40).value == "long" && s.read("s", "k", 40).expires == 900);
    }
    CHECK(every_order({v1, v2, again}, 25).size() == 1);
    {
        // The same on one store as time passes: the shortened record expires,
        // and the later incarnation arrives before any sweep.
        rs::Store s(cfg());
        CHECK(s.merge(v1, 10) == ok && s.merge(v2, 10) == ok);
        CHECK(s.read("s", "k", 25).status == missing);
        CHECK(s.merge(again, 25) == ok);
        s.sweep(40);
        CHECK(s.tombstone_count() == 0);
        CHECK(s.merge(v1, 40) == ok && s.read("s", "k", 40).value == "long");
    }
    {
        // The shortened record is still live when it is replaced, on the store
        // that shortened it, with a sweep before and after every merge and a
        // retention far longer than the whole sequence.
        rs::Config c = cfg();
        c.tombstone_seconds = 100000;
        rs::Store s(c);
        CHECK(s.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
        const std::vector<rs::Item> first = items(s);  // the copy another store is late with
        CHECK(first.size() == 1);
        CHECK(s.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
        s.sweep(15);
        CHECK(s.read("s", "k", 15).value == "short" && s.read("s", "k", 15).expires == 20);
        CHECK(s.merge(again, 15) == ok);  // created on a store that never held the key
        s.sweep(15);
        CHECK(s.read("s", "k", 15).value == "again" && s.tombstone_count() == 0);
        s.sweep(25);
        CHECK(s.read("s", "k", 25).value == "again");
        s.sweep(40);
        CHECK(items(s).empty() && s.usage(0).used == 0);
        CHECK(s.merge(first[0], 40) == ok);
        s.sweep(40);
        CHECK(s.read("s", "k", 40).value == "long" && s.read("s", "k", 40).expires == 900);
    }
    {
        // Swept before the later incarnation arrives.
        rs::Store s(cfg());
        CHECK(s.merge(v1, 10) == ok && s.merge(v2, 10) == ok);
        s.sweep(25);
        CHECK(s.merge(again, 25) == ok && s.read("s", "k", 25).value == "again");
        s.sweep(40);
        CHECK(items(s).size() == 1 && items(s)[0].stamp.ms == 2 && items(s)[0].keep_until == 125);
        CHECK(s.merge(v1, 40) == ok && s.read("s", "k", 40).status == missing);
    }
    {
        // The later incarnation created here, over the expired record.
        rs::Store s(cfg());
        CHECK(s.merge(v1, 10) == ok && s.merge(v2, 10) == ok);
        CHECK(s.apply(op(C, "s", "k", "again", 30, 7), 25) == ok);
        s.sweep(40);
        CHECK(items(s).size() == 1 && items(s)[0].stamp.ms == 2 && items(s)[0].keep_until == 125);
        CHECK(s.merge(v1, 40) == ok && s.read("s", "k", 40).status == missing);
    }
}

// A tombstone or context tombstone still held after its keep_until covers
// nothing, on the local path and the merge path, before any sweep removes it.
void passed_tombstones_cover_nothing() {
    {
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
        CHECK(s.apply(op(D, "s", "k", "", 0, 5), 10) == ok);  // kept until 110
        CHECK(s.check(op(C, "s", "k", "late", 900, 4), 109) == invalid);
        CHECK(s.merge(record_item("s", "k", "old", 1, 3), 109) == ok);
        CHECK(s.read("s", "k", 109).status == missing);
        CHECK(s.check(op(C, "s", "k", "late", 900, 4), 110) == ok);
        CHECK(s.tombstone_count() == 1);  // check changes nothing
        CHECK(s.apply(op(C, "s", "k", "late", 900, 4), 110) == ok);
        CHECK(s.read("s", "k", 110).value == "late" && s.tombstone_count() == 0);
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 4));
    }
    {
        rs::Store s(cfg());
        CHECK(s.merge(tomb_item("s", "k", 5, 110), 10) == ok);
        CHECK(s.merge(record_item("s", "k", "old", 1, 3), 110) == ok);
        CHECK(s.read("s", "k", 110).value == "old" && s.tombstone_count() == 0);
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 3));
    }
    {
        // An older tombstone is not held back by a newer one that has passed.
        rs::Store s(cfg());
        CHECK(s.merge(tomb_item("s", "k", 12, 100), 10) == ok);
        CHECK(s.merge(tomb_item("s", "k", 5, 300), 100) == ok);
        const std::vector<rs::Item> held = items(s);
        CHECK(held.size() == 1 && held[0].stamp.ms == 5 && held[0].keep_until == 300);
        CHECK(s.usage(0).used == rs::tombstone_cost(1, 1) && s.tombstone_count() == 1);
    }
    {
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
        CHECK(s.apply(op(X, "s", "", "", 0, 9), 10) == ok);  // kept until 110
        CHECK(s.check(op(C, "s", "k", "late", 900, 8), 109) == invalid);
        CHECK(s.apply(op(C, "s", "k", "late", 900, 8), 110) == ok);
        CHECK(s.read("s", "k", 110).value == "late" && s.tombstone_count() == 0);
    }
    {
        rs::Store s(cfg());
        const rs::Item touch = touch_item("s", 900, 4), record = record_item("s", "k", "v", 1, 3),
                       tomb = tomb_item("s", "j", 7, 500);
        CHECK(s.merge(context_tomb_item("s", 9, 110), 10) == ok);
        CHECK(s.merge(touch, 109) == ok && s.merge(record, 109) == ok && s.merge(tomb, 109) == ok);
        CHECK(items(s).size() == 1);
        CHECK(s.merge(touch, 110) == ok && s.merge(record, 110) == ok && s.merge(tomb, 110) == ok);
        CHECK(items(s).size() == 3 && s.tombstone_count() == 1);
        CHECK(s.read("s", "k", 110).status == ok && s.read("s", "k", 110).expires == 900);
        rs::Store f(cfg());
        CHECK(f.merge(context_tomb_item("s", 9, 100), 10) == ok);
        CHECK(f.merge(context_tomb_item("s", 5, 300), 100) == ok);
        const std::vector<rs::Item> held = items(f);
        CHECK(held.size() == 1 && held[0].stamp.ms == 5 && held[0].keep_until == 300);
        CHECK(f.usage(0).used == rs::touch_cost(1) && f.tombstone_count() == 1);
    }
}

// Everything a client or another store supplies is bounded.
void bounds() {
    rs::Config c = cfg();
    c.max_lifetime = 1000;  // beside tombstone_seconds 100 and clock_tolerance 5
    rs::Store s(c);
    // A local expiry may lie at most max_lifetime ahead.
    CHECK(s.check(op(C, "l", "k", "v", 1011, 1), 10) == invalid);
    CHECK(s.apply(op(C, "l", "k", "v", 1011, 1), 10) == invalid);
    CHECK(s.apply(op(C, "l", "k", "v", 1010, 1), 10) == ok);
    CHECK(s.apply(op(U, "l", "k", "w", 1011, 2), 10) == invalid);
    CHECK(s.apply(op(T, "l", "", "", 1011, 2), 10) == invalid);
    CHECK(s.apply(op(T, "l", "", "", 1010, 2), 10) == ok);
    CHECK(s.apply(op(U, "l", "k", "w", 1010, 3), 10) == ok);
    CHECK(s.read("l", "k", 10).value == "w" && s.read("l", "k", 10).expires == 1010);
    CHECK(s.merge_invalid() == 0);

    const auto before = snapshot(s);
    uint64_t refused = 0;
    const auto bad = [&](const rs::Item& item) {
        CHECK(s.merge(item, 10) == invalid);
        CHECK(s.merge_invalid() == ++refused && snapshot(s) == before);
    };
    // A merged expiry: the tolerance more.
    bad(record_item("m", "k", "v", 1, 1, 1016));
    bad(touch_item("m", 1016, 1));
    // keep_until: now + tombstone_seconds + max_lifetime + twice the tolerance.
    bad(tomb_item("m", "k", 1, 1121));
    bad(context_tomb_item("m", 1, 1121));
    // A stamp from a second later than now plus the tolerance.
    bad(record_item("m", "k", "v", 1, 16000));
    bad(record_item("m", "k", "v", 2, 16000));  // created at 15999: the value stamp alone is too late
    bad(touch_item("m", 900, 16000));
    bad(tomb_item("m", "k", 16000, 500));
    bad(context_tomb_item("m", 16000, 500));
    // A field the kind does not use.
    const rs::Stamp some{0, 0, 1};
    rs::Item i = record_item("m", "k", "v", 1, 1);
    i.keep_until = 1;
    bad(i);
    for (const rs::Item& clean : {tomb_item("m", "k", 1, 500), context_tomb_item("m", 1, 500)}) {
        i = clean;
        i.value = "v";
        bad(i);
        i = clean;
        i.version = 1;
        bad(i);
        i = clean;
        i.expires = 1;
        bad(i);
        i = clean;
        i.incarnation = some;
        bad(i);
    }
    i = context_tomb_item("m", 1, 500);
    i.key = "k";
    bad(i);
    const rs::Item touch = touch_item("m", 900, 1);
    i = touch;
    i.key = "k";
    bad(i);
    i = touch;
    i.value = "v";
    bad(i);
    i = touch;
    i.version = 1;
    bad(i);
    i = touch;
    i.incarnation = some;
    bad(i);
    i = touch;
    i.keep_until = 1;
    bad(i);
    // A record's version, incarnation and value stamp must fit together.
    i = record_item("m", "k", "v", 1, 5);
    i.incarnation = rs::Stamp{6, 0, 1};  // created after its value was written
    bad(i);
    i = record_item("m", "k", "v", 2, 5);
    i.incarnation = i.stamp;  // a create never leaves a version above 1
    bad(i);
    i = record_item("m", "k", "v", 1, 5);
    i.incarnation = rs::Stamp{4, 0, 1};  // an update never leaves version 1
    bad(i);
    // Each of them at its limit is taken; for a stamp that is the last
    // millisecond of second now plus the tolerance.
    CHECK(s.merge(record_item("m", "a", "v", 1, 15999, 1015), 10) == ok);
    CHECK(s.merge(touch_item("m", 1015, 15999), 10) == ok);
    CHECK(s.merge(tomb_item("m", "b", 15999, 1120), 10) == ok);
    CHECK(s.merge(context_tomb_item("n", 15999, 1120), 10) == ok);
    CHECK(s.merge_invalid() == refused && snapshot(s).size() == before.size() + 4);

    // With no tolerance a store still takes what was written in the second it
    // is in: its own export, and that of a store whose clock agrees. The next
    // second is refused.
    c.clock_tolerance = 0;
    CHECK(rs::Store::validate(c) == ok);
    rs::Store writer(c), reader(c);
    CHECK(writer.apply(op(C, "z", "k", "v", 1060, 1000100), 1000) == ok);
    CHECK(writer.apply(op(U, "z", "k", "w", 1060, 1000200), 1000) == ok);
    CHECK(writer.apply(op(C, "z", "j", "v", 1060, 1000300), 1000) == ok);
    CHECK(writer.apply(op(D, "z", "j", "", 0, 1000400), 1000) == ok);
    CHECK(writer.apply(op(T, "z", "", "", 1050, 1000500), 1000) == ok);
    CHECK(writer.apply(op(C, "y", "k", "v", 1060, 1000500), 1000) == ok);
    CHECK(writer.apply(op(X, "y", "", "", 0, 1000999), 1000) == ok);
    const auto written = snapshot(writer);
    CHECK(written.size() == 4);
    for (const rs::Item& item : items(writer))
        CHECK(writer.merge(item, 1000) == ok && reader.merge(item, 1000) == ok);
    CHECK(snapshot(writer) == written && snapshot(reader) == written);
    CHECK(reader.read("z", "k", 1000).value == "w" && reader.read("z", "k", 1000).expires == 1050);
    CHECK(writer.merge_invalid() == 0 && reader.merge_invalid() == 0);
    CHECK(reader.merge(record_item("z", "n", "v", 1, 1001000, 1060), 1000) == invalid);
    CHECK(reader.merge(record_item("z", "n", "v", 1, 1001000, 1060), 1001) == ok);
    CHECK(reader.merge_invalid() == 1);

    // The limits saturate instead of wrapping.
    rs::Store edge(c);
    constexpr int64_t last = INT64_MAX, first = INT64_MIN;
    CHECK(edge.apply(op(C, "e", "k", "v", last, 1), last) == ok);  // expired already: nothing kept
    CHECK(edge.apply(op(T, "e", "", "", last, 2), last - 1) == ok);
    i = record_item("e", "k", "v", 1, 1, last);
    i.stamp.ms = i.incarnation.ms = UINT64_MAX;
    CHECK(edge.merge(i, last) == ok);
    CHECK(edge.merge(tomb_item("e", "j", UINT64_MAX, last), last - 1) == ok);
    CHECK(items(edge).size() == 2 && edge.merge_invalid() == 0);
    CHECK(edge.merge(record_item("f", "k", "v", 1, 1, first), first) == invalid);  // no stamp is that early
    CHECK(edge.apply(op(C, "f", "k", "v", first, 1), first) == ok);  // expired already
    CHECK(edge.merge_invalid() == 1 && items(edge).size() == 2);
}

// A key operation must be newer than the context's touch as well. A touch or
// context delete must be newer than everything the context ever held, which the
// store keeps as one mark per context.
void newest_stamp_held() {
    rs::Store s(cfg());
    CHECK(s.merge(record_item("c", "k", "v", 1, 3), 10) == ok);
    CHECK(s.merge(touch_item("c", 900, 40), 10) == ok);
    const auto before = snapshot(s);
    for (const uint64_t at : {uint64_t{39}, uint64_t{40}}) {
        CHECK(s.check(op(C, "c", "j", "x", 900, at), 10) == invalid);
        CHECK(s.apply(op(C, "c", "j", "x", 900, at), 10) == invalid);
        CHECK(s.apply(op(U, "c", "k", "x", 900, at), 10) == invalid);
        CHECK(s.apply(op(D, "c", "k", "", 0, at), 10) == invalid);
    }
    CHECK(snapshot(s) == before);
    CHECK(s.apply(op(C, "c", "j", "x", 900, 41), 10) == ok);

    // The mark outlives the item that set it, as long as the context holds anything.
    rs::Store h(cfg());
    CHECK(h.merge(record_item("c", "a", "v", 1, 3), 10) == ok);
    CHECK(h.merge(tomb_item("c", "k", 80, 100), 10) == ok);
    h.sweep(100);
    CHECK(h.tombstone_count() == 0 && h.usage(0).records == 1);
    CHECK(h.check(op(T, "c", "", "", 900, 50), 100) == invalid);
    CHECK(h.check(op(X, "c", "", "", 0, 80), 100) == invalid);
    CHECK(h.check(op(C, "c", "k", "x", 900, 50), 100) == ok);  // nothing is held for the key
    CHECK(h.apply(op(X, "c", "", "", 0, 81), 100) == ok);
    // It goes when the context holds nothing more.
    rs::Store g(cfg());
    CHECK(g.merge(tomb_item("c", "k", 80, 100), 10) == ok);
    CHECK(g.check(op(X, "c", "", "", 0, 50), 10) == invalid);
    g.sweep(100);
    CHECK(g.apply(op(X, "c", "", "", 0, 50), 100) == ok);
    // Local operations raise it too.
    rs::Store l(cfg());
    CHECK(l.apply(op(C, "c", "k", "v", 900, 10), 10) == ok);
    CHECK(l.apply(op(D, "c", "k", "", 0, 20), 10) == ok);
    CHECK(l.apply(op(C, "c", "j", "v", 900, 5), 10) == ok);  // another key
    CHECK(l.apply(op(T, "c", "", "", 900, 20), 10) == invalid);
    CHECK(l.apply(op(X, "c", "", "", 0, 20), 10) == invalid);
    CHECK(l.apply(op(T, "c", "", "", 900, 21), 10) == ok);
}

// Malformed input and a stale stamp are reported as invalid before the state
// of the key is looked at, so they never show as exists, missing or conflict.
void invalid_decided_first() {
    rs::Config c = cfg();
    c.max_lifetime = 1000;
    rs::Store s(c);
    CHECK(s.apply(op(C, "c", "k", "v", 900, 10), 10) == ok);
    CHECK(s.check(op(C, "c", "k", "x", 900, 11), 10) == rs::Status::exists);
    CHECK(s.check(op(C, "c", "k", "x", 900, 10), 10) == invalid);   // a stale stamp
    CHECK(s.check(op(C, "c", "k", "x", 5000, 11), 10) == invalid);  // an expiry too far ahead
    CHECK(s.check(op(U, "c", "none", "x", 900, 11), 10) == missing);
    CHECK(s.check(op(U, "c", "none", "x", 5000, 11), 10) == invalid);
    CHECK(s.check(op(U, "c", std::string(1025, 'k'), "x", 900, 11), 10) == invalid);
    CHECK(s.apply(op(T, "c", "", "", 900, 20), 10) == ok);
    CHECK(s.check(op(U, "c", "none", "x", 900, 20), 10) == invalid);  // not newer than the touch
    CHECK(s.check(op(D, "c", "none", "", 0, 20), 10) == invalid);
    CHECK(s.check(op(D, "c", "none", "", 0, 21), 10) == missing);
    rs::Op u = op(U, "c", "k", "x", 900, 21);
    u.expected_version = 7;
    CHECK(s.check(u, 10) == rs::Status::conflict);
    u.stamp = rs::Stamp{20, 0, 1};
    CHECK(s.check(u, 10) == invalid && s.apply(u, 10) == invalid);
    u.stamp = rs::Stamp{21, 0, 1};
    u.expires = 5000;
    CHECK(s.check(u, 10) == invalid && s.apply(u, 10) == invalid);
    CHECK(s.read("c", "k", 10).value == "v" && s.read("c", "k", 10).version == 1);
}

void shuffle(std::vector<rs::Item>& list, Generator& g) {
    for (size_t i = list.size(); i > 1; --i) std::swap(list[i - 1], list[g.below(i)]);
}

uint64_t failing_seed = 0;
bool failing_sync = false;
#define CONVERGE(expr) \
    do { \
        if (!(expr)) { \
            std::fprintf(stderr, "seed %llu%s\n", static_cast<unsigned long long>(failing_seed), \
                         failing_sync ? " with exchanges" : ""); \
            CHECK(false); \
        } \
    } while (false)

// Three stores take 300 generated operations between them, then every store is
// given every store's items, twice over and shuffled. With sync, one store's
// export is also merged into another every 25 operations.
void convergence(uint64_t seed, bool sync) {
    failing_seed = seed;
    failing_sync = sync;
    constexpr int64_t now = 10;
    Generator g(seed);
    std::vector<std::unique_ptr<rs::Store>> stores;
    for (int i = 0; i < 3; ++i) stores.push_back(std::make_unique<rs::Store>(cfg()));
    rs::Clock clocks[3] = {rs::Clock(1), rs::Clock(2), rs::Clock(3)};
    uint64_t wall[3] = {1000, 1000, 1000};
    std::map<std::pair<std::string, std::string>, std::set<std::string>> written;

    for (int n = 0; n < 300; ++n) {
        const size_t at = g.below(3);
        rs::Store& s = *stores[at];
        wall[at] += g.below(4);  // 0 to 3 ms: stamps collide in ms across nodes
        rs::Op o;
        o.context = "c" + std::to_string(g.below(4));
        const std::string key = "k" + std::to_string(g.below(3));
        const uint64_t pick = g.below(100);
        o.stamp = clocks[at].next(wall[at]);
        if (pick < 40) {
            o.kind = C;
        } else if (pick < 60) {
            o.kind = U;
            if (g.below(2) == 0) o.expected_version = s.read(o.context, key, now).version;
        } else if (pick < 75) {
            o.kind = D;
        } else if (pick < 90) {
            o.kind = T;
            o.expires = 900 + static_cast<int64_t>(g.below(200));
        } else {
            o.kind = X;
        }
        if (o.kind == C || o.kind == U) {
            o.value = "v" + std::to_string(n);
            o.expires = 900 + static_cast<int64_t>(g.below(100));
        }
        if (o.kind == C || o.kind == U || o.kind == D) o.key = key;
        const rs::Status status = s.apply(o, now);
        CONVERGE(status == ok || status == rs::Status::exists || status == missing);
        if (status == ok && (o.kind == C || o.kind == U)) written[{o.context, o.key}].insert(o.value);

        if (sync && n % 25 == 24) {
            const size_t from = g.below(3), to = (from + 1 + g.below(2)) % 3;
            for (const rs::Item& i : items(*stores[from])) {
                CONVERGE(stores[to]->merge(i, now) == ok);
                CONVERGE(clocks[to].observe(i.stamp, wall[to], UINT64_MAX));
                CONVERGE(clocks[to].observe(i.incarnation, wall[to], UINT64_MAX));
            }
        }
    }

    std::vector<rs::Item> all;
    for (const auto& s : stores)
        for (rs::Item& i : items(*s)) all.push_back(std::move(i));
    const std::vector<rs::Item> once = all;
    all.insert(all.end(), once.begin(), once.end());
    for (const auto& s : stores) {
        shuffle(all, g);
        for (const rs::Item& i : all) CONVERGE(s->merge(i, now) == ok);
        CONVERGE(s->merge_refused() == 0 && s->merge_invalid() == 0);
    }
    const auto held = snapshot(*stores[0]);
    for (const auto& s : stores) {
        CONVERGE(snapshot(*s) == held);
        CONVERGE(same_usage(*s, *stores[0]));
        // Every surviving value was written for exactly that context and key.
        for (const rs::Item& i : items(*s)) {
            if (i.kind != rs::Item::record) continue;
            const auto values = written.find({i.context, i.key});
            CONVERGE(values != written.end() && values->second.count(i.value) == 1);
            CONVERGE(s->read(i.context, i.key, now).value == i.value);
        }
        // A store's own export changes nothing in it.
        for (const rs::Item& i : items(*s)) CONVERGE(s->merge(i, now) == ok);
        CONVERGE(snapshot(*s) == held && same_usage(*s, *stores[0]));
    }
}

// The same three stores and operations, but about half of the expiries are
// short. Time then moves once, past all the short ones: every store sweeps,
// every store is given every store's items, and every store sweeps again. The
// stores must agree on every read, and no value may be read whose record one
// of them had seen expire after an update or under a touch: its expiry was set
// on purpose, and neither a store that never heard of that nor a copy arriving
// late may bring the value back. Returns how many such values there were.
size_t convergence_with_expiry(uint64_t seed, bool sync) {
    failing_seed = seed;
    failing_sync = sync;
    constexpr int64_t now = 10, later = 80;
    Generator g(seed);
    std::vector<std::unique_ptr<rs::Store>> stores;
    for (int i = 0; i < 3; ++i) stores.push_back(std::make_unique<rs::Store>(cfg()));
    rs::Clock clocks[3] = {rs::Clock(1), rs::Clock(2), rs::Clock(3)};
    uint64_t wall[3] = {1000, 1000, 1000};
    std::map<std::pair<std::string, std::string>, std::set<std::string>> written;
    // After now and not after later, or well after later.
    const auto expiry = [&] {
        return static_cast<int64_t>(g.below(2) == 0 ? 11 + g.below(70) : 900 + g.below(100));
    };

    for (int n = 0; n < 300; ++n) {
        const size_t at = g.below(3);
        rs::Store& s = *stores[at];
        wall[at] += g.below(4);
        rs::Op o;
        o.context = "c" + std::to_string(g.below(4));
        const std::string key = "k" + std::to_string(g.below(3));
        const uint64_t pick = g.below(100);
        o.stamp = clocks[at].next(wall[at]);
        if (pick < 40) {
            o.kind = C;
        } else if (pick < 60) {
            o.kind = U;
            if (g.below(2) == 0) o.expected_version = s.read(o.context, key, now).version;
        } else if (pick < 75) {
            o.kind = D;
        } else if (pick < 90) {
            o.kind = T;
        } else {
            o.kind = X;
        }
        if (o.kind == C || o.kind == U) o.value = "v" + std::to_string(n);
        if (o.kind == C || o.kind == U || o.kind == T) o.expires = expiry();
        if (o.kind == C || o.kind == U || o.kind == D) o.key = key;
        const rs::Status status = s.apply(o, now);
        CONVERGE(status == ok || status == rs::Status::exists || status == missing);
        if (status == ok && (o.kind == C || o.kind == U)) written[{o.context, o.key}].insert(o.value);

        if (sync && n % 25 == 24) {
            const size_t from = g.below(3), to = (from + 1 + g.below(2)) % 3;
            for (const rs::Item& i : items(*stores[from])) {
                CONVERGE(stores[to]->merge(i, now) == ok);
                CONVERGE(clocks[to].observe(i.stamp, wall[to], UINT64_MAX));
                CONVERGE(clocks[to].observe(i.incarnation, wall[to], UINT64_MAX));
            }
        }
    }

    // What every store holds when time moves, and the values that must not be
    // read again: those of the records a store holds expired at later, either
    // updated (the value stamp is after the incarnation) or under a touch.
    std::vector<rs::Item> before;
    std::set<std::pair<std::pair<std::string, std::string>, std::string>> gone;
    for (const auto& s : stores) {
        const std::vector<rs::Item> held = items(*s);
        std::map<std::string, rs::Item> touches;
        for (const rs::Item& i : held)
            if (i.kind == rs::Item::touch) touches[i.context] = i;
        for (const rs::Item& i : held) {
            before.push_back(i);
            if (i.kind != rs::Item::record) continue;
            const auto touch = touches.find(i.context);
            const bool touched = touch != touches.end() && i.stamp < touch->second.stamp;
            const int64_t expires = touched ? touch->second.expires : i.expires;
            CONVERGE(s->read(i.context, i.key, now).expires == expires);
            if (expires <= later && (touched || i.incarnation < i.stamp)) gone.insert({{i.context, i.key}, i.value});
        }
    }

    const auto agree = [&] {
        const auto held = snapshot(*stores[0]);
        for (const auto& s : stores) {
            CONVERGE(snapshot(*s) == held && same_usage(*s, *stores[0]));
            CONVERGE(s->merge_refused() == 0 && s->merge_invalid() == 0);
        }
        for (int c = 0; c < 4; ++c) {
            for (int k = 0; k < 3; ++k) {
                const std::string context = "c" + std::to_string(c), key = "k" + std::to_string(k);
                const rs::ReadResult first = stores[0]->read(context, key, later);
                CONVERGE(first.status == ok || first.status == missing);
                for (const auto& s : stores) {
                    const rs::ReadResult r = s->read(context, key, later);
                    CONVERGE(r.status == first.status && r.value == first.value);
                    CONVERGE(r.version == first.version && r.expires == first.expires);
                }
                if (first.status != ok) continue;
                CONVERGE(gone.count({{context, key}, first.value}) == 0);
                const auto values = written.find({context, key});
                CONVERGE(values != written.end() && values->second.count(first.value) == 1);
            }
        }
    };

    for (const auto& s : stores) s->sweep(later);
    std::vector<rs::Item> all;
    for (const auto& s : stores)
        for (rs::Item& i : items(*s)) all.push_back(std::move(i));
    for (const auto& s : stores) {
        shuffle(all, g);
        for (const rs::Item& i : all) CONVERGE(s->merge(i, later) == ok);
    }
    for (const auto& s : stores) s->sweep(later);
    agree();
    // Every item as it was before time moved now arrives again, late.
    for (const auto& s : stores) {
        shuffle(before, g);
        for (const rs::Item& i : before) CONVERGE(s->merge(i, later) == ok);
    }
    agree();
    for (const auto& s : stores) s->sweep(later);
    agree();
    return gone.size();
}

}  // namespace

// Runs every test, or only the one named by the first argument.
int main(int argc, char** argv) {
    const std::string only = argc > 1 ? argv[1] : "";
    const std::pair<const char*, void (*)()> directed[] = {
        {"delete_beats_later_update", delete_beats_later_update},
        {"equal_versions", equal_versions},
        {"version_ceiling", version_ceiling},
        {"touch_before_record", touch_before_record},
        {"incarnations_around_context_tombstone", incarnations_around_context_tombstone},
        {"versions_of_one_incarnation", versions_of_one_incarnation},
        {"touch_below_context_tombstone", touch_below_context_tombstone},
        {"tombstones_around_context_tombstone", tombstones_around_context_tombstone},
        {"deleted_record_stays_deleted", deleted_record_stays_deleted},
        {"stale_stamps", stale_stamps},
        {"strict_comparisons", strict_comparisons},
        {"expired_items", expired_items},
        {"invalid_items", invalid_items},
        {"space", space},
        {"sweep_between_deliveries", sweep_between_deliveries},
        {"shortened_update_stays", shortened_update_stays},
        {"shortened_touch_stays", shortened_touch_stays},
        {"plain_expiry_leaves_nothing", plain_expiry_leaves_nothing},
        {"touch_keeps_unseen_update", touch_keeps_unseen_update},
        {"touch_leaves_expired_records", touch_leaves_expired_records},
        {"superseded_incarnation_leaves_nothing", superseded_incarnation_leaves_nothing},
        {"passed_tombstones_cover_nothing", passed_tombstones_cover_nothing},
        {"bounds", bounds},
        {"newest_stamp_held", newest_stamp_held},
        {"invalid_decided_first", invalid_decided_first},
    };
    for (const auto& test : directed)
        if (only.empty() || only == test.first) test.second();
    const bool plain = only.empty() || only == "convergence";
    const bool expiring = only.empty() || only == "convergence_with_expiry";
    size_t gone = 0, seeds_with_gone = 0;
    for (uint64_t seed = 1; seed <= 200; ++seed) {
        if (plain) {
            convergence(seed, false);
            convergence(seed, true);
        }
        if (expiring) {
            const size_t alone = convergence_with_expiry(seed, false);
            const size_t exchanging = convergence_with_expiry(seed, true);
            gone += alone + exchanging;
            if (alone != 0 && exchanging != 0) ++seeds_with_gone;
        }
    }
    if (expiring) {
        // The rule about values that must not return was put to the test.
        CHECK(seeds_with_gone >= 150);
        std::printf("values that had to stay gone: %zu\n", gone);
    }
    return 0;
}
