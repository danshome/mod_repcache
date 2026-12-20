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

// A record whose incarnation is its stamp.
rs::Item record_item(std::string context, std::string key, std::string value, int32_t version,
                     uint64_t stamp_ms, int64_t expires = 900) {
    rs::Item i;
    i.kind = rs::Item::record;
    i.context = std::move(context);
    i.key = std::move(key);
    i.value = std::move(value);
    i.version = version;
    i.expires = expires;
    i.incarnation = i.stamp = rs::Stamp{stamp_ms, 0, 1};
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

void copy(const rs::Store& from, rs::Store& to) {
    for (const rs::Item& i : items(from)) CHECK(to.merge(i, 10) == ok);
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

// A delete beats a later update (design section 7, Delete row).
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

// Review Focus 4: a merged record at the version ceiling cannot be updated.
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
        // A kept touch is charged, released by an arriving record, charged again
        // when the record goes, and dropped by sweep once expired.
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

}  // namespace

int main() {
    delete_beats_later_update();
    equal_versions();
    version_ceiling();
    touch_before_record();
    incarnations_around_context_tombstone();
    versions_of_one_incarnation();
    touch_below_context_tombstone();
    tombstones_around_context_tombstone();
    deleted_record_stays_deleted();
    stale_stamps();
    strict_comparisons();
    expired_items();
    invalid_items();
    space();
    sweep_between_deliveries();
    for (uint64_t seed = 1; seed <= 200; ++seed) {
        convergence(seed, false);
        convergence(seed, true);
    }
    return 0;
}
