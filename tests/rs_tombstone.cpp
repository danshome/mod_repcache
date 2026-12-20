// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
#include <string>

#include "rs_check.hpp"
#include "rs_store.hpp"

namespace {

constexpr auto C = rs::Op::create;
constexpr auto U = rs::Op::update;
constexpr auto D = rs::Op::remove;
constexpr auto X = rs::Op::remove_context;

// Class 0 is roomy; class 1 holds exactly four records of the size the fill
// loop writes, so it can be filled to its last byte.
rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.classes = {{"a", 4096, 1024}, {"b", 4 * rs::record_cost(1, 2, 64), 1024}};
    c.contexts = {{"B", 1}};
    c.tombstone_seconds = 100;
    c.clock_tolerance = 5;
    c.sweep_grace = 0;  // sweep removes a record in the second it expires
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

// What a tombstone holds in its class: the reserve its record made at create.
constexpr uint64_t reserve(uint64_t ctx, uint64_t key) { return rs::tombstone_overhead + ctx + key; }

void record_tombstone() {
    rs::Store s(cfg());
    s.apply(op(C, "n", "u", "1", 1000, 1), 10);
    CHECK(s.apply(op(D, "n", "u", "", 0, 2), 10) == rs::Status::ok && s.tombstone_count() == 1);
    CHECK(s.apply(op(D, "n", "u", "", 0, 3), 10) == rs::Status::missing && s.tombstone_count() == 1);
    CHECK(s.read("n", "u", 10).status == rs::Status::missing);
    // Only the reserve stays charged.
    CHECK(s.usage(0).used == reserve(1, 1) && s.usage(0).records == 0 && s.usage(0).tombstones == 1);
    int32_t v = 0;
    CHECK(s.apply(op(C, "n", "u", "2", 1000, 4), 10, &v) == rs::Status::ok && v == 1);  // re-create
    CHECK(s.read("n", "u", 10).value == "2");
    s.sweep(999);
    CHECK(s.tombstone_count() == 1 && s.usage(0).records == 1);
    // The re-created record expired at 1000 and leaves its husk, kept until
    // 1104, beside the tombstone, which is kept until 1000 + 5.
    s.sweep(1004);
    CHECK(s.tombstone_count() == 2 && s.usage(0).records == 0);
    CHECK(s.usage(0).used == 2 * reserve(1, 1));
    s.sweep(1005);
    CHECK(s.tombstone_count() == 1 && s.usage(0).used == reserve(1, 1));
    CHECK(s.read("n", "u", 1005).status == rs::Status::missing);
    s.sweep(1103);
    CHECK(s.tombstone_count() == 1);
    s.sweep(1104);
    CHECK(s.usage(0).tombstones == 0 && s.usage(0).used == 0);  // nothing is left
}

void remove_of_nothing() {
    rs::Store s(cfg());
    CHECK(s.apply(op(D, "n", "u", "", 0, 1), 10) == rs::Status::missing && s.tombstone_count() == 0);
    s.apply(op(C, "n", "u", "1", 50, 2), 10);
    // An expired record is not live: nothing to delete, nothing left behind.
    CHECK(s.apply(op(D, "n", "u", "", 0, 3), 60) == rs::Status::missing && s.tombstone_count() == 0);
    CHECK(s.apply(op(D, "", "u", "", 0, 3), 10) == rs::Status::invalid);
    CHECK(s.apply(op(D, "n", "", "", 0, 3), 10) == rs::Status::invalid);
}

void retention() {
    // keep_until is the later of now + tombstone_seconds and expiry + tolerance.
    {
        rs::Store s(cfg());
        s.apply(op(C, "n", "u", "1", 20, 1), 10);
        s.apply(op(D, "n", "u", "", 0, 2), 10);  // 20 + 5 < 10 + 100: kept until 110
        s.sweep(109);
        CHECK(s.tombstone_count() == 1);
        s.sweep(110);
        CHECK(s.tombstone_count() == 0 && s.usage(0).used == 0);
    }
    {
        // A touch that raised the record's expiry lengthens the tombstone's life.
        rs::Store s(cfg());
        s.apply(op(C, "n", "u", "1", 20, 1), 10);
        rs::Op t = op(rs::Op::touch, "n", "", "", 500, 2);
        s.apply(t, 10);
        s.apply(op(D, "n", "u", "", 0, 3), 10);
        s.sweep(499);
        CHECK(s.tombstone_count() == 1);
        CHECK(s.usage(0).used == reserve(1, 1) + rs::touch_cost(1));  // the touch is kept and charged
        // At 500 the touch expires with no records left in its context and is
        // dropped. It leaves nothing; the record's tombstone stays.
        s.sweep(500);
        CHECK(s.tombstone_count() == 1 && s.usage(0).used == reserve(1, 1));
        s.sweep(504);
        CHECK(s.tombstone_count() == 1);
        s.sweep(505);
        CHECK(s.tombstone_count() == 0 && s.usage(0).used == 0);
    }
}

void create_against_tombstone() {
    rs::Store s(cfg());
    s.apply(op(C, "n", "u", "1", 1000, 10), 10);
    s.apply(op(D, "n", "u", "", 0, 20), 10);
    CHECK(s.apply(op(C, "n", "u", "old", 1000, 19), 10) == rs::Status::invalid);
    CHECK(s.check(op(C, "n", "u", "old", 1000, 19), 10) == rs::Status::invalid);
    CHECK(s.read("n", "u", 10).status == rs::Status::missing);
    int32_t v = 0;
    CHECK(s.apply(op(C, "n", "u", "new", 1000, 21), 10, &v) == rs::Status::ok && v == 1);
    // Another key in the same context is not covered by a record tombstone.
    CHECK(s.apply(op(C, "n", "w", "x", 1000, 5), 10) == rs::Status::ok);
    // Delete again: the new tombstone replaces the old one rather than adding.
    CHECK(s.apply(op(D, "n", "u", "", 0, 30), 10) == rs::Status::ok);
    CHECK(s.tombstone_count() == 1 && s.usage(0).tombstones == 1);
    CHECK(s.apply(op(C, "n", "u", "old", 1000, 25), 10) == rs::Status::invalid);
}

void context_tombstone() {
    rs::Store s(cfg());
    s.apply(op(C, "n", "a", "1", 1000, 1), 10);
    s.apply(op(C, "n", "b", "2", 600, 2), 10);
    s.apply(op(D, "n", "b", "", 0, 3), 10);  // a record tombstone, replaced below
    CHECK(s.tombstone_count() == 1);
    CHECK(s.apply(op(X, "n", "", "", 0, 4), 10) == rs::Status::ok);
    CHECK(s.tombstone_count() == 1 && s.usage(0).records == 0);
    CHECK(s.read("n", "a", 10).status == rs::Status::missing);
    // Charged one tombstone's cost, whatever it replaced.
    CHECK(s.usage(0).used == rs::touch_cost(1));
    CHECK(s.apply(op(C, "n", "a", "late", 1000, 3), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, "n", "b", "late", 1000, 3), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, "n", "c", "ok", 1000, 5), 10) == rs::Status::ok);  // higher stamp
    CHECK(s.read("n", "c", 10).value == "ok");
    // Another context is not covered.
    CHECK(s.apply(op(C, "m", "a", "1", 1000, 3), 10) == rs::Status::ok);
    // Latest expiry covered was 1000: kept until 1005. The record tombstone had 605.
    s.sweep(999);
    CHECK(s.tombstone_count() == 1);
    // The two records created since expire at 1000 and leave their husks.
    s.sweep(1004);
    CHECK(s.tombstone_count() == 3 && s.usage(0).records == 0);
    s.sweep(1005);
    CHECK(s.tombstone_count() == 2);
    CHECK(s.apply(op(C, "n", "a", "late", 2000, 3), 1005) == rs::Status::ok);
}

void context_tombstone_empty_context() {
    rs::Store s(cfg());
    CHECK(s.apply(op(X, "n", "", "", 0, 4), 10) == rs::Status::ok && s.tombstone_count() == 1);
    CHECK(s.usage(0).used == rs::touch_cost(1));  // the floor: one tombstone's cost
    CHECK(s.apply(op(C, "n", "a", "late", 1000, 3), 10) == rs::Status::invalid);
    // A second delete does not charge again, and a newer stamp moves the tombstone.
    CHECK(s.apply(op(X, "n", "", "", 0, 6), 10) == rs::Status::ok && s.tombstone_count() == 1);
    CHECK(s.usage(0).used == rs::touch_cost(1));
    CHECK(s.apply(op(C, "n", "a", "late", 1000, 5), 10) == rs::Status::invalid);
    s.sweep(109);
    CHECK(s.tombstone_count() == 1);
    s.sweep(110);
    CHECK(s.tombstone_count() == 0 && s.usage(0).used == 0);
    CHECK(s.apply(op(X, "", "", "", 0, 7), 10) == rs::Status::invalid);
    CHECK(s.apply(op(X, std::string(256, 'x'), "", "", 0, 7), 10) == rs::Status::invalid);
}

// The context tombstone of a context that holds nothing is the only tombstone
// that may not fit. The delete is then refused and counted, never lost unseen.
void floor_refused() {
    rs::Config c = cfg();
    c.classes = {{"a", rs::record_cost(1, 1, 1), 1024}};
    c.contexts.clear();
    rs::Store s(c);
    CHECK(s.apply(op(C, "t", "k", "v", 500, 1), 10) == rs::Status::ok);  // class is full
    CHECK(s.usage(0).used == s.usage(0).limit);
    CHECK(s.check(op(X, "u", "", "", 0, 2), 10) == rs::Status::no_room);
    CHECK(s.usage(0).refused == 0);  // check counts nothing
    CHECK(s.apply(op(X, "u", "", "", 0, 2), 10) == rs::Status::no_room);  // empty context, no room
    CHECK(s.tombstone_count() == 0 && s.usage(0).used == s.usage(0).limit);
    CHECK(s.usage(0).refused == 1);
    CHECK(s.apply(op(C, "u", "k", "v", 500, 1), 10) == rs::Status::no_room);  // nothing covers it
    CHECK(s.usage(0).refused == 2);
    // A delete of the full context still succeeds and leaves its tombstone.
    CHECK(s.apply(op(X, "t", "", "", 0, 3), 10) == rs::Status::ok && s.tombstone_count() == 1);
    CHECK(s.usage(0).used <= s.usage(0).limit && s.usage(0).records == 0);
}

// A class filled to its last byte still takes a delete: the tombstone uses the
// reserve its record made.
void full_class_delete() {
    rs::Store f(cfg());
    int n = 0;
    while (f.apply(op(C, "B", "k" + std::to_string(n), std::string(64, 'v'), 500, 10 + n), 10) ==
           rs::Status::ok)
        ++n;
    CHECK(n == 4 && f.usage(1).used == f.usage(1).limit);
    CHECK(f.apply(op(D, "B", "k0", "", 0, 900), 10) == rs::Status::ok && f.tombstone_count() == 1);
    CHECK(f.usage(1).used < f.usage(1).limit);
    CHECK(f.apply(op(X, "B", "", "", 0, 901), 10) == rs::Status::ok && f.usage(1).records == 0);
    CHECK(f.usage(1).used <= f.usage(1).limit);
    CHECK(f.tombstone_count() == 1);
    CHECK(f.apply(op(C, "B", "k0", "late", 500, 800), 10) == rs::Status::invalid);  // older than the tombstone
    // Every record of a full class can be deleted one by one.
    rs::Store g(cfg());
    for (int i = 0; i < 4; ++i)
        CHECK(g.apply(op(C, "B", "k" + std::to_string(i), std::string(64, 'v'), 500, 10 + i), 10) ==
              rs::Status::ok);
    for (int i = 0; i < 4; ++i)
        CHECK(g.apply(op(D, "B", "k" + std::to_string(i), "", 0, 100 + i), 10) == rs::Status::ok);
    CHECK(g.tombstone_count() == 4 && g.usage(1).used == 4 * reserve(1, 2));
}

void update_keeps_working() {
    rs::Store s(cfg());
    s.apply(op(C, "n", "u", "1", 1000, 1), 10);
    s.apply(op(D, "n", "u", "", 0, 2), 10);
    CHECK(s.apply(op(U, "n", "u", "2", 1000, 3), 10) == rs::Status::missing);
}

}  // namespace

int main() {
    record_tombstone();
    remove_of_nothing();
    retention();
    create_against_tombstone();
    context_tombstone();
    context_tombstone_empty_context();
    floor_refused();
    full_class_delete();
    update_keeps_working();
    return 0;
}
