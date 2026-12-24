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

// A roomy budget.
rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.budget = 2u << 20;
    c.max_value = 1024;
    c.tombstone_seconds = 100;
    c.clock_tolerance = 5;
    c.sweep_grace = 0;  // sweep removes a record in the second it expires
    return c;
}

// A budget of exactly this many bytes.
rs::Config tight(uint64_t bytes) {
    rs::Config c = cfg();
    c.budget = bytes;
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

// What is left of the record that record_item makes for the same version and
// stamp once it has expired.
rs::Item husk_item(std::string context, std::string key, int32_t version, uint64_t stamp_ms,
                   int64_t keep_until) {
    rs::Item i;
    i.kind = rs::Item::husk;
    i.context = std::move(context);
    i.key = std::move(key);
    i.version = version;
    i.stamp = rs::Stamp{stamp_ms, 0, 1};
    i.incarnation = rs::Stamp{version == 1 ? stamp_ms : stamp_ms - 1, 0, 1};
    i.keep_until = keep_until;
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
    const rs::Usage x = a.usage(), y = b.usage();
    return x.used == y.used && x.records == y.records && x.tombstones == y.tombstones;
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
    rs::Op keep = op(U, "m", "k", "", 950, 32);  // an update that keeps the value keeps the version too
    keep.keep_value = true;
    CHECK(S.apply(keep, 10) == ok && S.read("m", "k", 10).version == INT32_MAX && S.read("m", "k", 10).expires == 950);
}

// A touch applies to a record whichever arrives first, and is not copied into it.
void touch_before_record() {
    rs::Store J(cfg()), K(cfg());
    CHECK(J.merge(touch_item("s9", 950, 40), 10) == ok);
    CHECK(J.usage().used == rs::touch_cost(2));  // kept for a context with no records
    CHECK(J.merge(record_item("s9", "k", "v", 1, 35, /*expires*/ 500), 10) == ok);
    CHECK(J.read("s9", "k", 10).expires == 950);
    CHECK(J.usage().used == rs::record_cost(2, 1, 1));  // free beside a record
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
    CHECK(s.usage().used == rs::record_cost(1, 1, 3) + rs::touch_cost(1));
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
    CHECK(same_usage(merged, local) && local.usage().used == rs::touch_cost(1));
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
    CHECK(s.usage().used == rs::touch_cost(1) + rs::tombstone_overhead + 2);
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
    CHECK(s.usage().used == rs::record_cost(1, 1, 6) + rs::tombstone_overhead + 2);
    s.sweep(60);  // the later record leaves a husk beside the tombstone
    CHECK(s.read("s", "k", 60).status == missing && s.tombstone_count() == 2);
    CHECK(s.merge(first[0], 60) == ok);
    CHECK(s.read("s", "k", 60).status == missing && s.usage().records == 0);
    // The same through merge alone.
    rs::Store m(cfg());
    CHECK(m.merge(record_item("s", "k", "first", 1, 3), 10) == ok);
    CHECK(m.merge(tomb_item("s", "k", 5, 905), 10) == ok);
    CHECK(m.read("s", "k", 10).status == missing);
    CHECK(m.merge(record_item("s", "k", "second", 1, 7, 50), 10) == ok);
    CHECK(m.read("s", "k", 10).value == "second" && m.tombstone_count() == 1);
    m.sweep(60);
    CHECK(m.merge(record_item("s", "k", "first", 1, 3), 60) == ok);
    CHECK(m.read("s", "k", 60).status == missing && m.usage().records == 0);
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
        const rs::Usage used = s.usage();
        CHECK(s.check(o, 10) == invalid && s.apply(o, 10) == invalid);
        CHECK(snapshot(s) == before && s.usage().used == used.used && s.usage().refused == used.refused);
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
    CHECK(items(t).size() == 1 && t.usage().used == rs::touch_cost(1));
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
    CHECK(items(c).size() == 1 && items(c)[0].keep_until == 400 && c.usage().used == rs::touch_cost(1));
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
        CHECK(s.merge(record_item("t", "k", "v", 1, 3), 10) == ok);  // the budget is full
        CHECK(s.merge(record_item("t", "j", "v", 1, 4), 10) == no_room);
        CHECK(s.merge_refused() == 1 && s.merge_refused_tombstones() == 0 && s.usage().refused == 1);
        CHECK(s.merge(record_item("t", "k", "longer", 2, 5), 10) == no_room);  // a replacement that grows
        CHECK(s.read("t", "k", 10).value == "v" && s.merge_refused() == 2);
        CHECK(s.merge(touch_item("u", 900, 6), 10) == no_room);  // a context with no records
        CHECK(s.merge_refused() == 3 && s.merge_refused_tombstones() == 0);
        CHECK(s.merge(tomb_item("t", "j", 7, 500), 10) == no_room);  // covers nothing held
        CHECK(s.merge(context_tomb_item("u", 7, 500), 10) == no_room);
        CHECK(s.merge(husk_item("t", "j", 1, 7, 500), 10) == no_room);  // a husk of a record not held
        CHECK(s.merge_refused() == 6 && s.merge_refused_tombstones() == 3 && s.usage().refused == 6);
        CHECK(items(s).size() == 1 && s.usage().used == s.usage().limit);
        CHECK(s.merge(touch_item("t", 900, 8), 10) == ok);  // free beside a record
        // A tombstone for the held record always fits; the touch it leaves is charged.
        CHECK(s.merge(tomb_item("t", "k", 9, 500), 10) == ok);
        CHECK(s.usage().records == 0 && s.usage().tombstones == 1);
        CHECK(s.usage().used == rs::tombstone_overhead + 2 + rs::touch_cost(1));
        CHECK(s.merge_refused() == 6);
    }
    {
        // A husk that takes the place of a held record always fits, and so
        // does the touch that is charged once the context holds no record. A
        // later record takes the husk's place when the budget has the room.
        rs::Store s(tight(rs::record_cost(1, 1, 1)));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3), 10) == ok);
        CHECK(s.merge(touch_item("t", 900, 8), 10) == ok);
        CHECK(s.merge(husk_item("t", "k", 1, 3, 500), 10) == ok);
        CHECK(s.usage().records == 0 && s.usage().tombstones == 1);
        CHECK(s.usage().used == rs::tombstone_cost(1, 1) + rs::touch_cost(1));
        CHECK(s.merge(record_item("t", "k", "toolong", 1, 9), 10) == no_room);
        CHECK(s.read("t", "k", 10).status == missing && s.merge_refused() == 1);
        CHECK(s.merge_refused_tombstones() == 0);
        CHECK(s.merge(record_item("t", "k", "w", 1, 9), 10) == ok);
        CHECK(s.read("t", "k", 10).value == "w" && s.usage().used == s.usage().limit);
        CHECK(s.usage().records == 1 && s.usage().tombstones == 0);
    }
    {
        // A context tombstone frees every record it covers before it is charged.
        rs::Store s(tight(rs::record_cost(1, 1, 1)));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3), 10) == ok);
        CHECK(s.merge(context_tomb_item("t", 4, 500), 10) == ok);
        CHECK(s.usage().used == rs::touch_cost(1) && s.usage().records == 0);
        CHECK(s.merge(context_tomb_item("t", 6, 500), 10) == ok);  // a replacement costs nothing more
        CHECK(s.usage().used == rs::touch_cost(1) && s.tombstone_count() == 1);
    }
    {
        // A kept touch is charged and released by an arriving record. Once it
        // has expired its records, sweep leaves their husks and drops it.
        rs::Store s(cfg());
        CHECK(s.merge(touch_item("t", 300, 9), 10) == ok);
        CHECK(s.usage().used == rs::touch_cost(1));
        CHECK(s.merge(touch_item("t", 400, 10), 10) == ok);  // replaced, charged once
        CHECK(s.usage().used == rs::touch_cost(1));
        CHECK(s.merge(record_item("t", "k", "v", 1, 3, 200), 10) == ok);
        CHECK(s.usage().used == rs::record_cost(1, 1, 1));
        s.sweep(399);
        CHECK(s.usage().records == 1);  // lives by the touch
        s.sweep(400);
        CHECK(s.usage().used == rs::tombstone_cost(1, 1) && s.usage().records == 0);
        CHECK(items(s).size() == 1 && items(s)[0].kind == rs::Item::husk);
        CHECK(items(s)[0].stamp.ms == 3 && items(s)[0].keep_until == 500);
        s.sweep(500);
        CHECK(s.usage().used == 0 && items(s).empty());
    }
}

// The limit of the guarantee: a sweep between two deliveries changes the
// result. A record with expiry 5 and a touch that lifts it to 900, at now 10.
// A store that applies both and then sweeps reads the record. A store that
// swept in between holds the record's husk, so the record stays missing
// there, and on the first store too once it is given the husk: the touch is
// lost with the record. The layer above applies a whole exchange and then
// sweeps, and the sweep grace covers a touch that is a little late.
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
    CHECK(items(merged).size() == 2 && items(swept).size() == 2);
    CHECK(items(swept)[1].kind == rs::Item::husk && items(swept)[1].keep_until == 110);
    copy(swept, merged);
    CHECK(merged.read("s", "k", 10).status == missing && snapshot(merged) == snapshot(swept));
    CHECK(same_usage(merged, swept));
}

// A husk takes the place of its key's record in the order: it is greater than
// the record it is of, so that record and everything older lose to it, and a
// later version or incarnation takes its place and is readable. Each list
// gives the same store in every order of arrival.
void husk_order() {
    const rs::Stamp created{10, 0, 1};
    rs::Item v1 = record_item("s", "k", "one", 1, 10);
    rs::Item v2 = record_item("s", "k", "two", 2, 20), v3 = record_item("s", "k", "three", 3, 30);
    rs::Item gone2 = husk_item("s", "k", 2, 20, 500);
    v2.incarnation = v3.incarnation = gone2.incarnation = created;
    const auto held_by = [](const std::vector<rs::Item>& list) {
        auto s = std::make_unique<rs::Store>(cfg());
        for (const rs::Item& i : list) CHECK(s->merge(i, 10) == ok);
        return s;
    };
    {
        // The record the husk is of, and an earlier version, are dropped.
        const std::vector<rs::Item> list = {v1, v2, gone2};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        const rs::Item left = items(*s)[0];
        CHECK(left.kind == rs::Item::husk && left.key == "k" && left.version == 2);
        CHECK(left.incarnation == created && left.stamp == v2.stamp && left.keep_until == 500);
        CHECK(left.value.empty() && left.expires == 0);
        CHECK(s->read("s", "k", 10).status == missing);
        CHECK(s->usage().used == rs::tombstone_cost(1, 1));
        CHECK(s->usage().records == 0 && s->usage().tombstones == 1 && s->tombstone_count() == 1);
    }
    {
        // A later version of the same incarnation takes the husk's place.
        const std::vector<rs::Item> list = {v2, gone2, v3};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        CHECK(s->read("s", "k", 10).value == "three" && s->read("s", "k", 10).version == 3);
        CHECK(s->usage().used == rs::record_cost(1, 1, 5) && s->tombstone_count() == 0);
    }
    {
        // So does a later incarnation.
        const std::vector<rs::Item> list = {husk_item("s", "k", 1, 1, 500), record_item("s", "k", "new", 1, 7)};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        CHECK(s->read("s", "k", 10).value == "new" && s->tombstone_count() == 0);
    }
    {
        // An earlier incarnation is dropped.
        const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 500), record_item("s", "k", "old", 1, 1)};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        CHECK(s->read("s", "k", 10).status == missing && s->usage().records == 0);
        CHECK(items(*s)[0].kind == rs::Item::husk && items(*s)[0].stamp.ms == 7);
    }
    {
        // A tombstone covers a husk as it covers a record: the husk is dropped
        // unless its incarnation is strictly greater.
        for (const uint64_t at : {uint64_t{7}, uint64_t{9}}) {
            const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 500), tomb_item("s", "k", at, 300)};
            const auto s = held_by(list);
            CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
            CHECK(items(*s)[0].kind == rs::Item::tombstone && items(*s)[0].keep_until == 300);
            CHECK(s->usage().used == rs::tombstone_cost(1, 1));
        }
        const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 500), tomb_item("s", "k", 5, 300)};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 2 && s->tombstone_count() == 2);
        CHECK(s->usage().used == 2 * rs::tombstone_cost(1, 1));
    }
    {
        // And so does a context tombstone.
        for (const uint64_t at : {uint64_t{7}, uint64_t{9}}) {
            const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 500), context_tomb_item("s", at, 300)};
            const auto s = held_by(list);
            CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
            CHECK(items(*s)[0].kind == rs::Item::context_tombstone);
            CHECK(s->usage().used == rs::touch_cost(1));
        }
        const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 500), context_tomb_item("s", 5, 300)};
        CHECK(every_order(list).size() == 2);
    }
    {
        // Two husks of one identity join by the later keep_until.
        const std::vector<rs::Item> list = {husk_item("s", "k", 1, 7, 300), husk_item("s", "k", 1, 7, 500),
                                            husk_item("s", "k", 1, 7, 400)};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        CHECK(items(*s)[0].keep_until == 500 && s->usage().used == rs::tombstone_cost(1, 1));
    }
    {
        // Of two husks of different versions the later stays, and nothing of
        // the earlier is carried over.
        rs::Item gone3 = husk_item("s", "k", 3, 30, 300);
        gone3.incarnation = created;
        const std::vector<rs::Item> list = {gone2, gone3, v1};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 1);
        CHECK(items(*s)[0].version == 3 && items(*s)[0].keep_until == 300);
    }
    {
        // A husk and a touch do not affect each other, and the touch is charged
        // while the context holds no record.
        const std::vector<rs::Item> list = {v2, gone2, touch_item("s", 900, 40)};
        const auto s = held_by(list);
        CHECK(every_order(list) == snapshot(*s) && items(*s).size() == 2);
        CHECK(s->read("s", "k", 10).status == missing);
        CHECK(s->usage().used == rs::tombstone_cost(1, 1) + rs::touch_cost(1));
    }
}

// A husk whose keep_until has passed has no effect at all, arriving or held.
void passed_husks_cover_nothing() {
    rs::Store s(cfg());
    CHECK(s.merge(record_item("s", "k", "v", 1, 3), 10) == ok);
    CHECK(s.merge(husk_item("s", "k", 1, 3, 10), 10) == ok);  // passed at exactly now
    CHECK(s.read("s", "k", 10).status == ok && s.tombstone_count() == 0);
    CHECK(s.merge(husk_item("s", "k", 1, 3, 110), 10) == ok);
    CHECK(s.read("s", "k", 10).status == missing && s.tombstone_count() == 1);
    CHECK(s.merge(husk_item("s", "k", 1, 3, 109), 109) == ok);  // passed: not joined
    CHECK(items(s)[0].keep_until == 110);
    // While it is held and in force, an older record stays out and a local
    // operation must carry a newer stamp.
    CHECK(s.merge(record_item("s", "k", "v", 1, 3), 109) == ok);
    CHECK(s.read("s", "k", 109).status == missing);
    CHECK(s.check(op(C, "s", "k", "late", 900, 3), 109) == invalid);
    // Held past its time, before any sweep: it counts as not held.
    CHECK(s.check(op(C, "s", "k", "late", 900, 3), 110) == ok);
    CHECK(s.tombstone_count() == 1);  // check changes nothing
    CHECK(s.merge(record_item("s", "k", "v", 1, 3), 110) == ok);
    CHECK(s.read("s", "k", 110).value == "v" && s.tombstone_count() == 0);
    CHECK(s.usage().used == rs::record_cost(1, 1, 1));
    // An older husk is not held back by a newer one that has passed.
    rs::Store h(cfg());
    CHECK(h.merge(husk_item("s", "k", 1, 12, 100), 10) == ok);
    CHECK(h.merge(husk_item("s", "k", 1, 5, 300), 100) == ok);
    CHECK(items(h).size() == 1 && items(h)[0].stamp.ms == 5 && items(h)[0].keep_until == 300);
    CHECK(h.usage().used == rs::tombstone_cost(1, 1) && h.tombstone_count() == 1);
    // sweep frees it.
    h.sweep(299);
    CHECK(h.tombstone_count() == 1);
    h.sweep(300);
    CHECK(items(h).empty() && h.usage().used == 0);
    // A local create takes the place of a passed husk as of one in force.
    rs::Store l(cfg());
    CHECK(l.merge(husk_item("s", "k", 1, 5, 100), 10) == ok);
    CHECK(l.apply(op(C, "s", "k", "late", 900, 4), 100) == ok);
    CHECK(l.read("s", "k", 100).value == "late" && l.tombstone_count() == 0);
    CHECK(l.usage().used == rs::record_cost(1, 1, 4));
}

// Local operations on a key that holds a husk.
void husk_and_local_operations() {
    rs::Store s(cfg());
    CHECK(s.merge(husk_item("s", "k", 2, 20, 500), 10) == ok);  // created at 19, written at 20
    const auto before = snapshot(s);
    // The stamp must be newer than the husk's.
    for (const rs::Op::Kind kind : {C, U, D}) {
        CHECK(s.check(op(kind, "s", "k", "x", 900, 20), 10) == invalid);
        CHECK(s.apply(op(kind, "s", "k", "x", 900, 20), 10) == invalid);
    }
    // There is no record to update or delete.
    CHECK(s.apply(op(U, "s", "k", "x", 900, 21), 10) == missing);
    CHECK(s.apply(op(D, "s", "k", "", 0, 22), 10) == missing);
    CHECK(snapshot(s) == before);
    // A create that had already expired stores nothing and the husk stays.
    CHECK(s.apply(op(C, "s", "k", "x", 10, 23), 10) == ok && snapshot(s) == before);
    // A create is a later incarnation and takes the husk's place.
    int32_t version = 0;
    CHECK(s.check(op(C, "s", "k", "x", 900, 24), 10) == ok);
    CHECK(s.apply(op(C, "s", "k", "x", 900, 24), 10, &version) == ok && version == 1);
    CHECK(s.read("s", "k", 10).value == "x" && s.tombstone_count() == 0);
    CHECK(s.usage().used == rs::record_cost(1, 1, 1) && s.usage().records == 1);
    // A store that merges the result holds the same.
    rs::Store m(cfg());
    CHECK(m.merge(husk_item("s", "k", 2, 20, 500), 10) == ok);
    copy(s, m);
    CHECK(snapshot(m) == snapshot(s) && same_usage(m, s));

    // A context delete replaces husks with everything else, and its tombstone
    // is kept at least as long as they were.
    rs::Store x(cfg());
    CHECK(x.merge(husk_item("s", "k", 1, 7, 700), 10) == ok);
    CHECK(x.merge(record_item("s", "j", "v", 1, 8, 20), 10) == ok);
    CHECK(x.apply(op(X, "s", "", "", 0, 8), 10) == invalid);  // not newer than what is held
    CHECK(x.apply(op(X, "s", "", "", 0, 9), 10) == ok);
    CHECK(items(x).size() == 1 && items(x)[0].kind == rs::Item::context_tombstone);
    CHECK(items(x)[0].keep_until == 700 && x.usage().used == rs::touch_cost(1));
    CHECK(x.usage().tombstones == 1);

    // The husk gives its bytes to the record created in its place: a budget
    // that holds exactly one record takes the create. With a second husk in
    // the budget it does not fit, and nothing changes.
    rs::Store t(tight(rs::record_cost(1, 1, 1)));
    CHECK(t.merge(husk_item("t", "k", 1, 3, 500), 10) == ok);
    CHECK(t.merge(husk_item("t", "j", 1, 3, 500), 10) == ok);
    const auto full = snapshot(t);
    CHECK(t.check(op(C, "t", "k", "v", 900, 5), 10) == no_room);
    CHECK(t.apply(op(C, "t", "k", "v", 900, 5), 10) == no_room && t.usage().refused == 1);
    CHECK(snapshot(t) == full && t.usage().used == 2 * rs::tombstone_cost(1, 1));
    rs::Store one(tight(rs::record_cost(1, 1, 1)));
    CHECK(one.merge(husk_item("t", "k", 1, 3, 500), 10) == ok);
    CHECK(one.check(op(C, "t", "k", "v", 900, 5), 10) == ok);
    CHECK(one.apply(op(C, "t", "k", "v", 900, 5), 10) == ok);
    CHECK(one.usage().used == one.usage().limit && one.usage().refused == 0);
}

// A record that was updated to a short expiry and swept stays gone, also
// after a later incarnation of its key has come, expired and been swept: the
// first version, arriving late with its long expiry, is dropped.
void shortened_update_stays() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
    const std::vector<rs::Item> first = items(s);  // the copy another store is late with
    CHECK(first.size() == 1);
    CHECK(s.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
    s.sweep(19);
    CHECK(s.read("s", "k", 19).value == "short" && s.tombstone_count() == 0);
    s.sweep(20);
    std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].key == "k");
    CHECK(left[0].version == 2 && left[0].incarnation == (rs::Stamp{1, 0, 1}));
    CHECK(left[0].stamp == (rs::Stamp{2, 0, 1}) && left[0].keep_until == 120);
    CHECK(s.usage().used == rs::tombstone_cost(1, 1) && s.usage().records == 0);
    CHECK(s.usage().tombstones == 1);
    CHECK(s.merge(first[0], 20) == ok && s.read("s", "k", 20).status == missing);
    // A later incarnation, created on a store that never held the key.
    CHECK(s.merge(record_item("s", "k", "again", 1, 7, 30), 20) == ok);
    CHECK(s.read("s", "k", 20).value == "again" && s.tombstone_count() == 0);
    CHECK(s.merge(first[0], 20) == ok && s.read("s", "k", 20).value == "again");
    s.sweep(30);
    left = items(s);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].version == 1);
    CHECK(left[0].stamp.ms == 7 && left[0].keep_until == 130);
    CHECK(s.merge(first[0], 30) == ok);
    CHECK(s.read("s", "k", 30).status == missing && s.usage().records == 0);
    s.sweep(30);
    CHECK(s.read("s", "k", 30).status == missing && snapshot(s).size() == 1);

    // The same when the shortened record is still live when the later
    // incarnation takes its place, and when all three arrive by merge in any
    // order before the sweep.
    const rs::Item v1 = record_item("s", "k", "long", 1, 1, 900);
    const rs::Item v2 = record_item("s", "k", "short", 2, 2, 20);  // created at 1, updated at 2
    const rs::Item again = record_item("s", "k", "again", 1, 7, 30);
    CHECK(every_order({v1, v2, again}, 15).size() == 1);
    const std::vector<rs::Item> orders[] = {{v1, v2, again}, {again, v1, v2}, {v2, again, v1}};
    for (const auto& order : orders) {
        rs::Store m(cfg());
        for (const rs::Item& i : order) CHECK(m.merge(i, 15) == ok);
        CHECK(m.read("s", "k", 15).value == "again");
        m.sweep(40);
        CHECK(m.merge(v1, 40) == ok && m.merge(v2, 40) == ok);
        CHECK(m.read("s", "k", 40).status == missing && m.usage().records == 0);
    }

    // Two stores that swept at different times hold the same husk with
    // different keep_until; the two join by the later one.
    rs::Store early(cfg()), late(cfg());
    for (rs::Store* x : {&early, &late}) CHECK(x->merge(v1, 10) == ok && x->merge(v2, 10) == ok);
    early.sweep(20);
    late.sweep(50);
    copy(late, early, 50);
    copy(early, late, 50);
    CHECK(snapshot(late) == snapshot(early) && items(early).size() == 1);
    CHECK(items(early)[0].keep_until == 150);
    early.sweep(149);
    CHECK(early.tombstone_count() == 1);
    early.sweep(150);
    CHECK(items(early).empty() && early.usage().used == 0);
}

// A context touched to a short expiry and swept stays gone: every record the
// touch expired leaves its husk, and the touch is dropped in the same sweep.
void shortened_touch_stays() {
    rs::Store s(cfg()), lagging(cfg());
    CHECK(s.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(s.apply(op(C, "s", "j", "w", 900, 2), 10) == ok);
    copy(s, lagging);
    const std::vector<rs::Item> original = items(lagging);
    CHECK(s.apply(op(T, "s", "", "", 20, 3), 10) == ok);
    s.sweep(19);
    CHECK(s.usage().records == 2 && s.tombstone_count() == 0);
    s.sweep(20);
    const std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 2 && left[0].kind == rs::Item::husk && left[1].kind == rs::Item::husk);
    CHECK(left[0].key == "j" && left[0].stamp.ms == 2 && left[0].keep_until == 120);
    CHECK(left[1].key == "k" && left[1].stamp.ms == 1 && left[1].keep_until == 120);
    CHECK(s.usage().used == 2 * rs::tombstone_cost(1, 1) && s.usage().records == 0);
    CHECK(s.usage().tombstones == 2);
    const auto held = snapshot(s);
    copy(lagging, s, 20);
    CHECK(s.read("s", "k", 20).status == missing && s.read("s", "j", 20).status == missing);
    CHECK(s.usage().records == 0 && snapshot(s) == held);
    // The husks travel like any other item and end the records elsewhere.
    copy(s, lagging, 20);
    CHECK(lagging.read("s", "k", 20).status == missing && lagging.read("s", "j", 20).status == missing);
    CHECK(snapshot(lagging) == held && same_usage(lagging, s));

    // A record written after the touch lives by its own expiry and keeps the
    // touch held; the record the touch expired leaves its husk all the same.
    rs::Store d(cfg());
    CHECK(d.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(d.apply(op(C, "s", "j", "w", 900, 2), 10) == ok);
    CHECK(d.apply(op(T, "s", "", "", 20, 3), 10) == ok);
    CHECK(d.apply(op(U, "s", "k", "kept", 900, 4), 10) == ok);
    d.sweep(20);
    CHECK(d.read("s", "k", 20).value == "kept");
    const std::vector<rs::Item> beside = items(d);
    CHECK(beside.size() == 3 && beside[0].kind == rs::Item::touch);
    CHECK(beside[1].kind == rs::Item::husk && beside[1].key == "j" && beside[1].keep_until == 120);
    CHECK(d.usage().used == rs::record_cost(1, 1, 4) + rs::tombstone_cost(1, 1));
    for (const rs::Item& i : original) CHECK(d.merge(i, 20) == ok);
    CHECK(d.read("s", "j", 20).status == missing && d.read("s", "k", 20).value == "kept");
    CHECK(d.usage().records == 1);

    // The expired touch of a context without records is dropped and leaves
    // nothing; one that has not expired stays and is charged.
    rs::Store t(cfg());
    CHECK(t.merge(touch_item("s", 15, 3), 10) == ok && t.usage().used == rs::touch_cost(1));
    t.sweep(14);
    CHECK(items(t).size() == 1 && items(t)[0].kind == rs::Item::touch);
    t.sweep(15);
    CHECK(items(t).empty() && t.usage().used == 0);
    CHECK(t.merge(touch_item("s", 900, 3), 15) == ok);
    CHECK(t.merge(record_item("s", "k", "v", 1, 2, 20), 15) == ok);
    CHECK(t.merge(record_item("s", "j", "v", 1, 4, 20), 15) == ok);  // written after the touch
    t.sweep(20);
    CHECK(items(t).size() == 3 && items(t)[0].kind == rs::Item::touch && items(t)[1].key == "j");
    CHECK(t.read("s", "k", 20).expires == 900);
    CHECK(t.merge(tomb_item("s", "k", 5, 500), 20) == ok);
    CHECK(t.usage().used == 2 * rs::tombstone_cost(1, 1) + rs::touch_cost(1));
}

// What dropping a touch in a sweep gives up. A touch shortens a context on
// one store while another store holds a record of another key, or a later
// version of a shared key, that was written before the touch and that the
// first store has not received. When the stores exchange before the first
// one sweeps, the touch reaches that record and it expires everywhere. When
// the first store sweeps before the exchange, the touch is dropped with the
// last record it held, no store holds it any more, and the record keeps the
// expiry it carries on both stores, through every later exchange and sweep.
void swept_touch_misses_unseen() {
    for (const bool later_version : {false, true}) {
        for (const bool sweep_first : {false, true}) {
            rs::Store a(cfg()), b(cfg());
            CHECK(a.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
            copy(a, b);
            // Written on b before the touch, and not yet received by a.
            const std::string key = later_version ? "k" : "j";
            if (later_version) CHECK(b.apply(op(U, "s", "k", "unseen", 900, 3), 10) == ok);
            else CHECK(b.apply(op(C, "s", "j", "unseen", 900, 3), 10) == ok);
            CHECK(a.apply(op(T, "s", "", "", 20, 5), 10) == ok);
            if (sweep_first) {
                a.sweep(20);
                const std::vector<rs::Item> left = items(a);  // the husk of k, and no touch
                CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].stamp.ms == 1);
            }
            for (int round = 0; round < 3; ++round) {
                copy(a, b, 20);
                copy(b, a, 20);
                a.sweep(20);
                b.sweep(20);
            }
            CHECK(snapshot(a) == snapshot(b) && same_usage(a, b));
            for (const rs::Store* s : {&a, &b}) {
                const rs::ReadResult got = s->read("s", key, 20);
                if (sweep_first) {
                    CHECK(got.status == ok && got.value == "unseen" && got.expires == 900);
                    CHECK(got.version == (later_version ? 2 : 1));
                } else {
                    CHECK(got.status == missing);
                }
                // The record the issuing store held is gone in either order.
                if (!later_version) CHECK(s->read("s", "k", 20).status == missing);
                for (const rs::Item& i : items(*s)) CHECK(i.kind != rs::Item::touch);
                CHECK(s->usage().records == (sweep_first ? 1u : 0u));
            }
        }
    }
}

// A record that expired by the expiry it was created with leaves a husk like
// any other. A local touch first turns this store's expired records into
// husks, so it does not lift their expiry here, and neither on a store that
// still holds one of them unswept once it has merged what this store holds.
void touch_leaves_expired_records() {
    for (const bool sweep_first : {false, true}) {
        rs::Store s(cfg()), peer(cfg());
        CHECK(s.apply(op(C, "s", "j", "j1", 20, 1), 10) == ok);
        CHECK(s.apply(op(C, "s", "k", "k1", 900, 2), 10) == ok);
        copy(s, peer);  // holds the expired record and will not sweep
        CHECK(s.read("s", "j", 25).status == missing && peer.read("s", "j", 25).status == missing);
        if (sweep_first) s.sweep(25);
        CHECK(s.check(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.read("s", "j", 25).status == missing && s.read("s", "j", 124).status == missing);
        CHECK(s.read("s", "k", 25).expires == 900);
        const std::vector<rs::Item> left = items(s);
        CHECK(left.size() == 3 && left[0].kind == rs::Item::touch && left[0].stamp.ms == 50);
        CHECK(left[1].kind == rs::Item::husk && left[1].key == "j" && left[1].version == 1);
        CHECK(left[1].stamp.ms == 1 && left[1].keep_until == 125);
        CHECK(left[2].kind == rs::Item::record && left[2].key == "k");
        CHECK(s.usage().used == rs::record_cost(1, 1, 2) + rs::tombstone_cost(1, 1));
        CHECK(s.usage().records == 1 && s.usage().tombstones == 1);
        // The records as the peer holds them, the husk and the touch, in
        // every order: the husk comes before the touch or after it.
        std::vector<rs::Item> all = items(peer);
        all.push_back(left[0]);
        all.push_back(left[1]);
        CHECK(all.size() == 4 && every_order(all, 25) == snapshot(s));
        copy(s, peer, 25);
        CHECK(peer.read("s", "j", 25).status == missing && peer.read("s", "k", 25).expires == 900);
        CHECK(snapshot(peer) == snapshot(s) && same_usage(peer, s));
        copy(peer, s, 25);
        s.sweep(25);
        CHECK(s.read("s", "j", 25).status == missing && snapshot(peer) == snapshot(s));
    }
    {
        // Expired by an earlier touch, which the new touch replaces.
        rs::Store s(cfg()), peer(cfg());
        CHECK(s.apply(op(C, "s", "j", "j1", 900, 1), 10) == ok);
        CHECK(s.apply(op(C, "s", "k", "k1", 900, 2), 10) == ok);
        CHECK(s.apply(op(T, "s", "", "", 20, 3), 10) == ok);
        CHECK(s.apply(op(U, "s", "k", "k2", 900, 4), 10) == ok);
        copy(s, peer);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(s.read("s", "j", 25).status == missing && s.read("s", "k", 25).value == "k2");
        CHECK(items(s).size() == 3 && items(s)[1].kind == rs::Item::husk && items(s)[1].key == "j");
        copy(s, peer, 25);
        CHECK(peer.read("s", "j", 25).status == missing && snapshot(peer) == snapshot(s));
    }
    {
        // With no live record the touch stores nothing and changes nothing.
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "s", "j", "j1", 20, 1), 10) == ok);
        const auto held = snapshot(s);
        CHECK(s.apply(op(T, "s", "", "", 900, 50), 25) == ok);
        CHECK(snapshot(s) == held && s.read("s", "j", 25).status == missing);
        CHECK(s.tombstone_count() == 0);
    }
}

// An update and a create on a key whose record has expired and not yet been
// swept, and a delete, which changes nothing.
void expired_record_and_local_operations() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
    CHECK(s.apply(op(C, "s", "m", "other", 900, 2), 10) == ok);
    auto held = snapshot(s);
    CHECK(s.apply(op(D, "s", "k", "", 0, 3), 25) == missing && snapshot(s) == held);
    // The update finds nothing to update and leaves the husk.
    CHECK(s.check(op(U, "s", "k", "w", 900, 4), 25) == missing && snapshot(s) == held);
    CHECK(s.apply(op(U, "s", "k", "w", 900, 4), 25) == missing);
    std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 2 && left[0].kind == rs::Item::husk && left[0].key == "k");
    CHECK(left[0].version == 1 && left[0].stamp.ms == 1 && left[0].keep_until == 125);
    CHECK(s.usage().used == rs::record_cost(1, 1, 5) + rs::tombstone_cost(1, 1));
    CHECK(s.usage().records == 1 && s.usage().tombstones == 1);
    held = snapshot(s);
    CHECK(s.apply(op(U, "s", "k", "w", 900, 5), 25) == missing && snapshot(s) == held);
    // The same after a sweep, so the result does not depend on which came first.
    rs::Store swept(cfg());
    CHECK(swept.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
    CHECK(swept.apply(op(C, "s", "m", "other", 900, 2), 10) == ok);
    swept.sweep(25);
    CHECK(swept.apply(op(U, "s", "k", "w", 900, 4), 25) == missing && snapshot(swept) == held);

    // The last record of a context: the touch stays and is charged.
    rs::Store last(cfg());
    CHECK(last.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(last.apply(op(T, "s", "", "", 20, 2), 10) == ok);
    CHECK(last.apply(op(U, "s", "k", "w", 900, 3), 25) == missing);
    CHECK(items(last).size() == 2 && items(last)[0].kind == rs::Item::touch);
    CHECK(last.usage().used == rs::tombstone_cost(1, 1) + rs::touch_cost(1));

    // A create over the expired record is a later incarnation and takes its
    // place: nothing else is left.
    rs::Store c(cfg());
    CHECK(c.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
    CHECK(c.apply(op(C, "s", "k", "again", 900, 3), 25) == ok);
    CHECK(items(c).size() == 1 && c.read("s", "k", 25).value == "again");
    CHECK(c.usage().used == rs::record_cost(1, 1, 5) && c.tombstone_count() == 0);
    // A create that had itself already expired stores nothing and leaves the
    // husk of the record it found.
    rs::Store e(cfg());
    CHECK(e.apply(op(C, "s", "k", "v", 20, 1), 10) == ok);
    CHECK(e.apply(op(C, "s", "k", "again", 25, 3), 25) == ok);
    left = items(e);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].stamp.ms == 1);
    CHECK(left[0].keep_until == 125 && e.usage().used == rs::tombstone_cost(1, 1));
    // One that is refused changes nothing.
    rs::Store f(tight(rs::record_cost(1, 1, 1)));
    CHECK(f.apply(op(C, "t", "k", "v", 20, 1), 10) == ok);
    held = snapshot(f);
    CHECK(f.apply(op(C, "t", "k", "longer", 900, 3), 25) == no_room);
    CHECK(f.apply(op(C, "t", "k", std::string(1025, 'x'), 900, 3), 25) == rs::Status::too_large);
    CHECK(snapshot(f) == held && f.usage().used == f.usage().limit && f.usage().refused == 1);
}

// A lengthening update written on another store and not yet merged here
// survives a sweep and a local touch here: the husk this store leaves is of
// the earlier version, and the later one takes its place on both stores.
void unseen_update_survives() {
    for (const bool touch : {false, true}) {
        rs::Store a(cfg()), b(cfg());
        CHECK(a.apply(op(C, "s", "k", "v1", 15, 1), 10) == ok);
        CHECK(a.apply(op(C, "s", "m", "other", 900, 2), 10) == ok);
        copy(a, b);
        CHECK(b.apply(op(U, "s", "k", "v2", 900, 3), 12) == ok);
        CHECK(a.read("s", "k", 20).status == missing);  // expired here, not yet swept
        if (touch) CHECK(a.apply(op(T, "s", "", "", 900, 50), 20) == ok);
        else a.sweep(20);
        CHECK(a.read("s", "k", 20).status == missing && a.tombstone_count() == 1);
        for (int round = 0; round < 2; ++round) {
            copy(a, b, 21);
            copy(b, a, 21);
            a.sweep(21);
            b.sweep(21);
        }
        for (const rs::Store* x : {&a, &b}) {
            const rs::ReadResult r = x->read("s", "k", 21);
            CHECK(r.status == ok && r.value == "v2" && r.version == 2 && r.expires == 900);
            CHECK(x->tombstone_count() == 0);
        }
        CHECK(snapshot(a) == snapshot(b) && same_usage(a, b));
    }
    // The same for a later incarnation written elsewhere.
    rs::Store a(cfg()), b(cfg());
    CHECK(a.apply(op(C, "s", "k", "v1", 15, 1), 10) == ok);
    CHECK(b.merge(record_item("s", "k", "new", 1, 7), 12) == ok);
    a.sweep(20);
    copy(a, b, 21);
    copy(b, a, 21);
    CHECK(a.read("s", "k", 21).value == "new" && b.read("s", "k", 21).value == "new");
    CHECK(snapshot(a) == snapshot(b) && a.tombstone_count() == 0);
}

// sweep removes a record only once it has been expired for the grace, so a
// touch that lengthened it on another store and arrives a little late still
// finds it. read reports missing from the moment of expiry all the same, and
// the local operations do not wait for the grace.
void sweep_grace() {
    rs::Config c = cfg();
    c.tombstone_seconds = 200;
    c.sweep_grace = 60;
    CHECK(rs::Store::validate(c) == ok);
    rs::Store touched(c), alone(c), local(c);
    for (rs::Store* s : {&touched, &alone, &local}) {
        CHECK(s->merge(record_item("s", "k", "v", 1, 3, 20), 10) == ok);
        CHECK(s->read("s", "k", 19).status == ok && s->read("s", "k", 20).status == missing);
        s->sweep(30);
        CHECK(s->usage().records == 1 && s->tombstone_count() == 0);
        CHECK(s->read("s", "k", 30).status == missing);
    }
    CHECK(touched.merge(touch_item("s", 900, 4), 40) == ok);
    CHECK(touched.read("s", "k", 40).status == ok && touched.read("s", "k", 40).expires == 900);
    touched.sweep(50);
    touched.sweep(90);
    CHECK(touched.read("s", "k", 90).value == "v" && touched.tombstone_count() == 0);
    // No touch arrives.
    alone.sweep(50);
    alone.sweep(79);
    CHECK(alone.usage().records == 1 && alone.tombstone_count() == 0);
    alone.sweep(90);
    const std::vector<rs::Item> left = items(alone);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].keep_until == 290);
    CHECK(alone.usage().records == 0 && alone.usage().used == rs::tombstone_cost(1, 1));
    CHECK(alone.merge(touch_item("s", 900, 4), 90) == ok);  // too late: lost with the record
    CHECK(alone.read("s", "k", 90).status == missing);
    // The grace ends in the second it is over.
    rs::Store edge(c);
    CHECK(edge.merge(record_item("s", "k", "v", 1, 3, 20), 10) == ok);
    edge.sweep(80);
    CHECK(edge.usage().records == 0 && items(edge)[0].keep_until == 280);
    // A local update does not wait.
    CHECK(local.apply(op(U, "s", "k", "w", 900, 5), 30) == missing);
    CHECK(local.usage().records == 0 && items(local)[0].kind == rs::Item::husk);
    CHECK(items(local)[0].keep_until == 230);
    // A touch that has expired stays while its context holds a record, even
    // one that is only waiting out the grace, and goes with it.
    rs::Store both(c);
    CHECK(both.merge(record_item("s", "k", "v", 1, 3, 900), 10) == ok);
    CHECK(both.merge(touch_item("s", 20, 4), 10) == ok);
    both.sweep(79);
    CHECK(items(both).size() == 2 && both.usage().records == 1);
    both.sweep(80);
    CHECK(items(both).size() == 1 && items(both)[0].kind == rs::Item::husk);
}

// A store that has lost contact with a peer sweeps with peers_current false.
// A record that expires as it was created then leaves nothing, so that the
// same record, kept alive on the other side by a touch, is readable again
// when contact returns. A record that was updated still leaves its husk.
void sweep_out_of_reach() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "s", "plain", "v", 20, 1), 10) == ok);
    CHECK(s.apply(op(C, "s", "updated", "v", 900, 2), 10) == ok);
    CHECK(s.apply(op(U, "s", "updated", "w", 20, 3), 10) == ok);
    s.sweep(19, false);
    CHECK(s.usage().records == 2);
    s.sweep(20, false);
    const std::vector<rs::Item> left = items(s);
    CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].key == "updated");
    CHECK(left[0].version == 2 && left[0].keep_until == 120);
    CHECK(s.usage().used == rs::tombstone_cost(1, 7) && s.usage().records == 0);
    // The other side kept the plain record alive with a touch.
    CHECK(s.merge(touch_item("s", 900, 9), 20) == ok);
    CHECK(s.merge(record_item("s", "plain", "v", 1, 1, 20), 20) == ok);
    CHECK(s.read("s", "plain", 20).status == ok && s.read("s", "plain", 20).expires == 900);
    rs::Item first = record_item("s", "updated", "v", 1, 2, 900);
    CHECK(s.merge(first, 20) == ok && s.read("s", "updated", 20).status == missing);

    // The cost: a plain record that a touch had shortened, and that expired
    // while the store was cut off, leaves nothing either and returns with a
    // copy from before the touch.
    rs::Store t(cfg());
    CHECK(t.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    const std::vector<rs::Item> original = items(t);
    CHECK(t.apply(op(T, "s", "", "", 20, 2), 10) == ok);
    t.sweep(20, false);
    CHECK(items(t).empty() && t.usage().used == 0);
    CHECK(t.merge(original[0], 20) == ok && t.read("s", "k", 20).expires == 900);
    // With the peers in reach the same sweep leaves the husk.
    rs::Store u(cfg());
    CHECK(u.apply(op(C, "s", "k", "v", 900, 1), 10) == ok);
    CHECK(u.apply(op(T, "s", "", "", 20, 2), 10) == ok);
    u.sweep(20, true);
    CHECK(items(u).size() == 1 && u.merge(original[0], 20) == ok);
    CHECK(u.read("s", "k", 20).status == missing);

    // The grace applies as well, and tombstones are swept as always.
    rs::Config c = cfg();
    c.tombstone_seconds = 200;
    c.sweep_grace = 60;
    rs::Store g(c);
    CHECK(g.merge(record_item("s", "k", "v", 1, 3, 20), 10) == ok);
    CHECK(g.merge(tomb_item("s", "j", 4, 79), 10) == ok);
    g.sweep(79, false);
    CHECK(g.usage().records == 1 && g.tombstone_count() == 0);
    g.sweep(80, false);
    CHECK(items(g).empty());
}

// What a sweep with peers_current false gives up, with no touch involved. A
// record that expires as it was created leaves nothing, so every earlier
// incarnation of its key loses its cover: a copy of one that arrives
// afterwards is stored and read with its own expiry. The same sweep with
// peers_current true leaves the husk and the copy is dropped.
void out_of_reach_ends_cover() {
    for (const bool current : {false, true}) {
        // A record updated to a short expiry leaves its husk even when the
        // store is cut off. A later incarnation takes the husk's place and
        // expires as created.
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "s", "k", "long", 900, 1), 10) == ok);
        const std::vector<rs::Item> first = items(s);  // the copy another store is late with
        CHECK(first.size() == 1);
        CHECK(s.apply(op(U, "s", "k", "short", 20, 2), 10) == ok);
        s.sweep(20, current);
        std::vector<rs::Item> left = items(s);
        CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].version == 2);
        CHECK(s.merge(first[0], 20) == ok && s.read("s", "k", 20).status == missing);
        CHECK(s.merge(record_item("s", "k", "again", 1, 7, 30), 20) == ok);
        CHECK(s.read("s", "k", 20).value == "again" && s.tombstone_count() == 0);
        s.sweep(30, current);
        left = items(s);
        if (current) {
            CHECK(left.size() == 1 && left[0].kind == rs::Item::husk && left[0].stamp.ms == 7);
            CHECK(s.merge(first[0], 30) == ok && s.read("s", "k", 30).status == missing);
            CHECK(s.usage().records == 0);
        } else {
            // Nothing is held for the key, and the shortened record is back
            // as it was before the update.
            CHECK(left.empty() && s.usage().used == 0 && s.tombstone_count() == 0);
            CHECK(s.merge(first[0], 30) == ok);
            const rs::ReadResult back = s.read("s", "k", 30);
            CHECK(back.status == ok && back.value == "long" && back.version == 1 && back.expires == 900);
        }

        // The same without any husk: an earlier incarnation that the later
        // one replaced while it was live.
        rs::Store m(cfg());
        const rs::Item early = record_item("s", "k", "early", 1, 3, 900);
        CHECK(m.merge(early, 10) == ok && m.merge(record_item("s", "k", "later", 1, 7, 30), 10) == ok);
        CHECK(m.read("s", "k", 10).value == "later");
        m.sweep(30, current);
        CHECK(items(m).size() == (current ? 1u : 0u));
        CHECK(m.merge(early, 30) == ok);
        CHECK(m.read("s", "k", 30).status == (current ? missing : ok));

        // A delete keeps its cover either way: the tombstone stays beside
        // the record that follows it.
        rs::Store d(cfg());
        CHECK(d.apply(op(C, "s", "k", "long", 900, 3), 10) == ok);
        const std::vector<rs::Item> deleted = items(d);
        CHECK(d.apply(op(D, "s", "k", "", 0, 5), 10) == ok);
        CHECK(d.merge(record_item("s", "k", "again", 1, 7, 30), 10) == ok);
        d.sweep(30, current);
        left = items(d);
        CHECK(left.size() == (current ? 2u : 1u) && left[0].kind == rs::Item::tombstone);
        CHECK(d.merge(deleted[0], 30) == ok && d.read("s", "k", 30).status == missing);
        CHECK(d.usage().records == 0);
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
        CHECK(s.usage().used == rs::record_cost(1, 1, 4));
    }
    {
        rs::Store s(cfg());
        CHECK(s.merge(tomb_item("s", "k", 5, 110), 10) == ok);
        CHECK(s.merge(record_item("s", "k", "old", 1, 3), 110) == ok);
        CHECK(s.read("s", "k", 110).value == "old" && s.tombstone_count() == 0);
        CHECK(s.usage().used == rs::record_cost(1, 1, 3));
    }
    {
        // An older tombstone is not held back by a newer one that has passed.
        rs::Store s(cfg());
        CHECK(s.merge(tomb_item("s", "k", 12, 100), 10) == ok);
        CHECK(s.merge(tomb_item("s", "k", 5, 300), 100) == ok);
        const std::vector<rs::Item> held = items(s);
        CHECK(held.size() == 1 && held[0].stamp.ms == 5 && held[0].keep_until == 300);
        CHECK(s.usage().used == rs::tombstone_cost(1, 1) && s.tombstone_count() == 1);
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
        CHECK(f.usage().used == rs::touch_cost(1) && f.tombstone_count() == 1);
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
    bad(husk_item("m", "k", 1, 1, 1121));
    // A stamp from a second later than now plus the tolerance.
    bad(record_item("m", "k", "v", 1, 16000));
    bad(record_item("m", "k", "v", 2, 16000));  // created at 15999: the value stamp alone is too late
    bad(touch_item("m", 900, 16000));
    bad(tomb_item("m", "k", 16000, 500));
    bad(context_tomb_item("m", 16000, 500));
    bad(husk_item("m", "k", 1, 16000, 500));
    bad(husk_item("m", "k", 2, 16000, 500));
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
    i.incarnation = rs::Stamp{4, 0, 1};  // an update that kept the value leaves version 1
    rs::Store kept(c);
    CHECK(kept.merge(i, 10) == ok && kept.read("m", "k", 10).version == 1 && kept.merge_invalid() == 0);
    // A husk is held to what holds for the record it is of, without a value
    // or an expiry.
    const rs::Item husk = husk_item("m", "k", 2, 5, 500);
    i = husk;
    i.value = "v";
    bad(i);
    i = husk;
    i.expires = 1;
    bad(i);
    i = husk;
    i.key.clear();
    bad(i);
    i = husk;
    i.key.assign(1025, 'k');
    bad(i);
    i = husk;
    i.version = 0;
    bad(i);
    i = husk;
    i.incarnation = rs::Stamp{6, 0, 1};
    bad(i);
    i = husk;
    i.incarnation = i.stamp;
    bad(i);
    i = husk;
    i.version = 1;  // the husk of a record an update kept the value of
    CHECK(kept.merge(i, 10) == ok && kept.merge_invalid() == 0 && kept.read("m", "k", 10).status == missing);
    // Each of them at its limit is taken; for a stamp that is the last
    // millisecond of second now plus the tolerance.
    CHECK(s.merge(record_item("m", "a", "v", 1, 15999, 1015), 10) == ok);
    CHECK(s.merge(touch_item("m", 1015, 15999), 10) == ok);
    CHECK(s.merge(tomb_item("m", "b", 15999, 1120), 10) == ok);
    CHECK(s.merge(context_tomb_item("n", 15999, 1120), 10) == ok);
    CHECK(s.merge(husk_item("m", "c", 2, 15999, 1120), 10) == ok);
    CHECK(s.merge_invalid() == refused && snapshot(s).size() == before.size() + 5);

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
    CHECK(h.tombstone_count() == 0 && h.usage().records == 1);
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
// of them held expired when it swept: that store left a husk, and neither a
// store that still held the record live under a touch of its own nor a copy
// arriving late may bring the value back. Then every item any store exported
// at any point of the run is delivered again to every store: nothing that was
// missing may be read, and the stores must still agree. Returns how many
// values had to stay gone.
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
    std::vector<rs::Item> ever;  // every item any store exported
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
                ever.push_back(i);
            }
        }
    }

    // What every store holds when time moves, and the values that must not be
    // read again: those of the records a store holds expired at later, by
    // their own expiry or under that store's touch.
    std::vector<rs::Item> before;
    std::set<std::pair<std::pair<std::string, std::string>, std::string>> gone;
    for (const auto& s : stores) {
        const std::vector<rs::Item> held = items(*s);
        std::map<std::string, rs::Item> touches;
        for (const rs::Item& i : held)
            if (i.kind == rs::Item::touch) touches[i.context] = i;
        for (const rs::Item& i : held) {
            before.push_back(i);
            CONVERGE(i.kind != rs::Item::husk);  // nothing has been swept yet
            if (i.kind != rs::Item::record) continue;
            const auto touch = touches.find(i.context);
            const bool touched = touch != touches.end() && i.stamp < touch->second.stamp;
            const int64_t expires = touched ? touch->second.expires : i.expires;
            CONVERGE(s->read(i.context, i.key, now).expires == expires);
            if (expires <= later) gone.insert({{i.context, i.key}, i.value});
        }
    }
    ever.insert(ever.end(), before.begin(), before.end());

    const auto read_all = [&] {
        std::vector<rs::ReadResult> out;
        for (int c = 0; c < 4; ++c)
            for (int k = 0; k < 3; ++k)
                out.push_back(stores[0]->read("c" + std::to_string(c), "k" + std::to_string(k), later));
        return out;
    };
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
    size_t husks = 0;
    for (const auto& s : stores)
        for (rs::Item& i : items(*s)) {
            if (i.kind == rs::Item::husk) ++husks;
            all.push_back(std::move(i));
        }
    CONVERGE(husks >= gone.size());  // every one of those records left a husk on the store that held it
    ever.insert(ever.end(), all.begin(), all.end());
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

    // Everything any store ever exported arrives once more, in any order. A
    // key that read as missing stays missing, and a key that is read holds
    // what it held: a touch that arrives again may only end a record.
    for (const auto& s : stores)
        for (rs::Item& i : items(*s)) ever.push_back(std::move(i));
    const std::vector<rs::ReadResult> settled = read_all();
    for (int round = 0; round < 2; ++round) {
        for (const auto& s : stores) {
            shuffle(ever, g);
            for (const rs::Item& i : ever) CONVERGE(s->merge(i, later) == ok);
        }
        if (round == 1)
            for (const auto& s : stores) s->sweep(later);
        agree();
        const std::vector<rs::ReadResult> after = read_all();
        for (size_t i = 0; i < after.size(); ++i) {
            if (after[i].status != ok) continue;
            CONVERGE(settled[i].status == ok && settled[i].value == after[i].value);
            CONVERGE(settled[i].version == after[i].version);
        }
    }
    return gone.size();
}

// What the store's budget must be charged for what the store exports, and no
// key may hold a record and a husk at once.
void exact_accounting(const rs::Store& s) {
    uint64_t used = 0, records = 0, tombstones = 0;
    std::set<std::string> with_records, touched;
    std::set<std::pair<std::string, std::string>> held;
    for (const rs::Item& i : items(s)) {
        if (i.kind == rs::Item::record) {
            used += rs::record_cost(i.context.size(), i.key.size(), i.value.size());
            ++records;
            with_records.insert(i.context);
            CONVERGE(held.insert({i.context, i.key}).second);
        } else if (i.kind == rs::Item::husk) {
            used += rs::tombstone_cost(i.context.size(), i.key.size());
            ++tombstones;
            CONVERGE(held.insert({i.context, i.key}).second);
        } else if (i.kind == rs::Item::tombstone) {
            used += rs::tombstone_cost(i.context.size(), i.key.size());
            ++tombstones;
        } else if (i.kind == rs::Item::context_tombstone) {
            used += rs::touch_cost(i.context.size());
            ++tombstones;
        } else {
            touched.insert(i.context);
        }
    }
    for (const std::string& context : touched)
        if (with_records.count(context) == 0) used += rs::touch_cost(context.size());
    const rs::Usage u = s.usage();
    CONVERGE(u.used == used && u.used <= u.limit && u.records == records && u.tombstones == tombstones);
    CONVERGE(s.tombstone_count() == tombstones);
}

// Three stores while time moves: operations on records that have expired and
// not been swept, sweeps with and without the peers in reach, single items
// that arrive late and whole copies, in a roomy budget or a tight one and with
// or without a sweep grace. After every step the store's accounting is exact,
// check had given the verdict of apply, no operation but a create made a
// missing key readable, and what the store exports, given to a fresh store,
// is the same store. After a last exchange and sweep the stores agree.
void moving_time(uint64_t seed) {
    failing_seed = seed;
    failing_sync = false;
    Generator g(seed);
    const bool roomy = seed % 3 != 0;
    rs::Config c = tight(roomy ? 1u << 20 : 1500);
    c.sweep_grace = seed % 2 == 0 ? 0 : 10;
    std::vector<std::unique_ptr<rs::Store>> stores;
    for (int i = 0; i < 3; ++i) stores.push_back(std::make_unique<rs::Store>(c));
    rs::Clock clocks[3] = {rs::Clock(1), rs::Clock(2), rs::Clock(3)};
    int64_t now = 1000;
    uint64_t issued = 0;
    const auto wall = [&] { return static_cast<uint64_t>(now) * 1000 + issued++ % 900; };
    const auto take = [&](size_t to, const rs::Item& i) {
        const rs::Status status = stores[to]->merge(i, now);
        CONVERGE(status == ok || (!roomy && status == no_room));
        CONVERGE(clocks[to].observe(i.stamp, wall(), UINT64_MAX));
        CONVERGE(clocks[to].observe(i.incarnation, wall(), UINT64_MAX));
    };

    for (int n = 0; n < 300; ++n) {
        if (g.below(4) == 0) now += static_cast<int64_t>(g.below(8));
        const size_t at = g.below(3), other = (at + 1 + g.below(2)) % 3;
        rs::Store& s = *stores[at];
        const uint64_t pick = g.below(100);
        if (pick < 70) {
            rs::Op o;
            o.context = "c" + std::to_string(g.below(3));
            const std::string key = "k" + std::to_string(g.below(3));
            o.stamp = clocks[at].next(wall());
            o.kind = pick < 25 ? C : pick < 40 ? U : pick < 50 ? D : pick < 64 ? T : X;
            if (o.kind == C || o.kind == U) o.value = "v" + std::to_string(n);
            if (o.kind == C || o.kind == U || o.kind == T)
                o.expires = now + (g.below(3) == 0 ? 200 : static_cast<int64_t>(g.below(30)));
            if (o.kind == C || o.kind == U || o.kind == D) o.key = key;
            const bool was_read = s.read(o.context, key, now).status == ok;
            const rs::Status expected = s.check(o, now), status = s.apply(o, now);
            CONVERGE(status == expected && status != invalid && status != rs::Status::too_large);
            if (o.kind == U || o.kind == D) CONVERGE((status == missing) == !was_read);
            if (o.kind == C) CONVERGE((status == rs::Status::exists) == was_read);
            const bool is_read = s.read(o.context, key, now).status == ok;
            if (!was_read) CONVERGE(is_read == (o.kind == C && status == ok && o.expires > now));
        } else if (pick < 82) {
            s.sweep(now, g.below(10) != 0);
        } else if (pick < 92) {
            const std::vector<rs::Item> theirs = items(*stores[other]);
            if (!theirs.empty()) take(at, theirs[g.below(theirs.size())]);
        } else {
            for (const rs::Item& i : items(*stores[other])) take(at, i);
            if (g.below(2) == 0) s.sweep(now);
        }
        exact_accounting(s);
        if (n % 7 != 0) continue;
        // Only what has passed and is waiting for a sweep is not taken.
        rs::Store fresh(tight(1u << 20));
        std::vector<std::string> in_force;
        for (const rs::Item& i : items(s)) {
            CONVERGE(fresh.merge(i, now) == ok);
            const bool kept = i.kind == rs::Item::record || i.kind == rs::Item::touch || i.keep_until > now;
            if (!kept) continue;
            in_force.emplace_back();
            rs::encode("b1", i, in_force.back());
        }
        std::sort(in_force.begin(), in_force.end());
        CONVERGE(snapshot(fresh) == in_force);
    }

    std::vector<rs::Item> all;
    for (const auto& s : stores)
        for (rs::Item& i : items(*s)) all.push_back(std::move(i));
    for (size_t to = 0; to < 3; ++to)
        for (const rs::Item& i : all) take(to, i);
    for (const auto& s : stores) {
        s->sweep(now);
        exact_accounting(*s);
        if (!roomy) continue;  // a refused item leaves a tight store behind the others
        CONVERGE(snapshot(*s) == snapshot(*stores[0]) && same_usage(*s, *stores[0]));
        CONVERGE(s->merge_refused() == 0 && s->merge_invalid() == 0);
    }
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
        {"husk_order", husk_order},
        {"passed_husks_cover_nothing", passed_husks_cover_nothing},
        {"husk_and_local_operations", husk_and_local_operations},
        {"shortened_update_stays", shortened_update_stays},
        {"shortened_touch_stays", shortened_touch_stays},
        {"touch_leaves_expired_records", touch_leaves_expired_records},
        {"expired_record_and_local_operations", expired_record_and_local_operations},
        {"unseen_update_survives", unseen_update_survives},
        {"swept_touch_misses_unseen", swept_touch_misses_unseen},
        {"sweep_grace", sweep_grace},
        {"sweep_out_of_reach", sweep_out_of_reach},
        {"out_of_reach_ends_cover", out_of_reach_ends_cover},
        {"passed_tombstones_cover_nothing", passed_tombstones_cover_nothing},
        {"bounds", bounds},
        {"newest_stamp_held", newest_stamp_held},
        {"invalid_decided_first", invalid_decided_first},
    };
    for (const auto& test : directed)
        if (only.empty() || only == test.first) test.second();
    const bool plain = only.empty() || only == "convergence";
    const bool expiring = only.empty() || only == "convergence_with_expiry";
    const bool moving = only.empty() || only == "moving_time";
    size_t gone = 0, seeds_with_gone = 0;
    for (uint64_t seed = 1; seed <= 200; ++seed) {
        if (moving) moving_time(seed);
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
