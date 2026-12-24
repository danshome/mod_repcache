// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
#include <string>

#include "rs_check.hpp"
#include "rs_store.hpp"

namespace {

constexpr auto C = rs::Op::create;
constexpr auto U = rs::Op::update;
constexpr auto R = rs::Op::remove;

rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.budget = 4096;
    c.max_value = 1024;
    c.tombstone_seconds = 100;
    c.sweep_grace = 0;
    return c;
}

// A budget a few records fill.
rs::Config small() {
    rs::Config c = cfg();
    c.budget = 600;
    c.max_value = 64;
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

// Merges every item of one store into another, as a peer would be given them.
void for_each_into(const rs::Store& from, rs::Store& to) {
    from.for_each_item([&to](const rs::Item& item) { CHECK(to.merge(item, 0) == rs::Status::ok); });
}

void validation() {
    CHECK(rs::Store::validate(cfg()) == rs::Status::ok);
    auto bad = cfg();
    bad.binding = "";
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.binding = std::string(256, 'x');
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.binding = std::string(255, 'x');
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    {   // a budget or a value limit of 0 is refused
        rs::Config c = cfg(); c.budget = 0; CHECK(rs::Store::validate(c) == rs::Status::invalid);
        c = cfg(); c.max_value = 0; CHECK(rs::Store::validate(c) == rs::Status::invalid);
    }
    bad = cfg();
    bad.tombstone_seconds = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.tombstone_seconds = -1;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    // The retention is at least two seconds, so that half of it is a whole one.
    bad = cfg();
    bad.tombstone_seconds = 1;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad.tombstone_seconds = 2;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    // The sweep grace stays below half of the retention.
    bad = cfg();
    bad.sweep_grace = 50;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad.sweep_grace = 49;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    bad.tombstone_seconds = 99;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    bad.tombstone_seconds = 98;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.sweep_grace = UINT32_MAX;
    bad.tombstone_seconds = INT64_MAX;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    bad.tombstone_seconds = 2 * int64_t{UINT32_MAX};
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    // The default grace is 60 seconds, which a retention of two minutes does not leave room for.
    rs::Config plain;
    CHECK(plain.sweep_grace == 60);
    bad = cfg();
    bad.sweep_grace = plain.sweep_grace;
    bad.tombstone_seconds = 120;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad.tombstone_seconds = 121;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    bad = cfg();
    bad.max_lifetime = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.clock_tolerance = -1;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.clock_tolerance = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::ok);
    // Limits must stay inside the widths the encoder uses.
    bad = cfg();
    bad.max_context = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.max_key = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.max_context = 65536;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.max_key = 65536;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.max_value = UINT32_MAX;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
}

void basics() {
    rs::Store s(cfg());
    int32_t v = 0;
    CHECK(s.apply(op(C, "s1", "k", "one", 500, 1), 10, &v) == rs::Status::ok && v == 1);
    CHECK(s.apply(op(C, "s1", "k", "dup", 500, 2), 10) == rs::Status::exists);
    auto r = s.read("s1", "k", 10);
    CHECK(r.status == rs::Status::ok && r.value == "one" && r.version == 1 && r.expires == 500);
    CHECK(s.read("s1", "k", 500).status == rs::Status::missing);  // expired at its expiry second
    auto u = op(U, "s1", "k", "two", 600, 3);
    u.expected_version = 2;
    CHECK(s.apply(u, 10) == rs::Status::conflict);
    u.expected_version = 1;
    CHECK(s.apply(u, 10, &v) == rs::Status::ok && v == 2);
    r = s.read("s1", "k", 10);
    CHECK(r.value == "two" && r.version == 2 && r.expires == 600);
    u.expected_version = 0;  // unconditional
    CHECK(s.apply(u, 10) == rs::Status::invalid);  // its stamp is the held value's: stale
    u.stamp = rs::Stamp{4, 0, 1};
    CHECK(s.apply(u, 10, &v) == rs::Status::ok && v == 3);
    CHECK(s.apply(op(U, "s1", "nope", "x", 600, 4), 10) == rs::Status::missing);
    CHECK(s.apply(op(R, "s1", "nope", "", 0, 5), 10) == rs::Status::missing);
    CHECK(s.apply(op(R, "s1", "k", "", 0, 6), 10) == rs::Status::ok);
    CHECK(s.read("s1", "k", 10).status == rs::Status::missing);
    // Only the reserve stays charged, as the tombstone.
    CHECK(s.usage().used == rs::tombstone_overhead + 3 && s.usage().records == 0);
    CHECK(s.apply(op(R, "s1", "k", "", 0, 7), 10) == rs::Status::missing);
    CHECK(s.corrupt_count() == 0);
}

void exact_bytes() {
    rs::Store s(cfg());
    std::string k1("a\0b", 3), k2("a\0c", 3);
    CHECK(s.apply(op(C, "s2", k1, "x", 500, 4), 10) == rs::Status::ok);
    CHECK(s.read("s2", k2, 10).status == rs::Status::missing);
    CHECK(s.read("s2", k1, 10).value == "x");
    std::string high("\xff\x80", 2);
    CHECK(s.apply(op(C, high, high, "h", 500, 4), 10) == rs::Status::ok);
    CHECK(s.read(high, high, 10).value == "h");
    CHECK(s.apply(op(C, "", "k", "x", 500, 5), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, "s", "", "x", 500, 5), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, std::string(256, 'c'), "k", "x", 500, 5), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, std::string(255, 'c'), "k", "x", 500, 5), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "s", std::string(1025, 'k'), "x", 500, 5), 10) == rs::Status::invalid);
    CHECK(s.apply(op(C, "s", std::string(1024, 'k'), "x", 500, 5), 10) == rs::Status::ok);
    CHECK(s.apply(op(U, std::string(256, 'c'), "k", "x", 500, 5), 10) == rs::Status::invalid);
    CHECK(s.apply(op(R, "", "k", "", 0, 5), 10) == rs::Status::invalid);
    CHECK(s.read(std::string(256, 'c'), "k", 10).status == rs::Status::missing);
    CHECK(s.read("", "k", 10).status == rs::Status::missing);
    CHECK(s.read("s", "", 10).status == rs::Status::missing);
    // Concatenation-equal pairs are distinct records.
    CHECK(s.apply(op(C, "ab", "c", "1", 500, 6), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "a", "bc", "2", 500, 7), 10) == rs::Status::ok);
    CHECK(s.read("ab", "c", 10).value == "1" && s.read("a", "bc", 10).value == "2");
}

void budget() {
    {   // one budget: writes fill it and are then refused, nothing is evicted
        rs::Config c = cfg(); c.budget = 4096; c.max_value = 100;
        rs::Store s(c); int ok = 0;
        for (int i = 0; i < 200; ++i) if (s.apply(op(C, "c", "k" + std::to_string(i), std::string(100, 'v'), 500, 1 + i), 10) == rs::Status::ok) ++ok;
        CHECK(ok > 0 && ok < 200 && s.usage().used <= s.usage().limit && s.usage().limit == 4096 && s.usage().refused == uint64_t(200 - ok));
        CHECK(s.apply(op(C, "c", "big", std::string(101, 'v'), 500, 300), 10) == rs::Status::too_large);
        for (int i = 0; i < ok; ++i) CHECK(s.read("c", "k" + std::to_string(i), 10).status == rs::Status::ok);
    }
    rs::Store s(small());
    CHECK(s.apply(op(C, "B", "k", std::string(65, 'v'), 500, 8), 10) == rs::Status::too_large);
    CHECK(s.usage().refused == 0);  // too_large is not no_room
    int made = 0;
    while (s.apply(op(C, "B", "k" + std::to_string(made), std::string(64, 'v'), 500, 9 + made), 10) ==
           rs::Status::ok)
        ++made;
    CHECK(made >= 1 && s.usage().used <= 600 && s.usage().refused == 1);
    CHECK(s.usage().records == static_cast<uint64_t>(made));
    CHECK(s.usage().limit == 600);
    CHECK(s.read("B", "k0", 10).status == rs::Status::ok);  // the first one is still there
    // Every context draws on the same budget.
    CHECK(s.apply(op(C, "s3", "k", "x", 500, 900), 10) == rs::Status::no_room);
    CHECK(s.check(op(C, "B", "k0", "x", 500, 901), 10) == rs::Status::exists);  // check agrees with apply
    CHECK(s.check(op(C, "B", "zz", "x", 500, 901), 10) == rs::Status::no_room);
    CHECK(s.usage().refused == 2);  // check changes nothing, refusals included
    CHECK(s.read("s1", "k", 10).status == rs::Status::missing);
    CHECK(s.apply(op(C, "s4", "k", "x", 10, 902), 10) == rs::Status::ok);  // already expired
    CHECK(s.read("s4", "k", 9).status == rs::Status::missing);
    CHECK(s.usage().records == static_cast<uint64_t>(made));
    // Removing frees the budget, for any context.
    CHECK(s.apply(op(R, "B", "k0", "", 0, 950), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "s3", "k", "x", 500, 951), 10) == rs::Status::ok);
}

// Update without a value, or without an expiry, as the reference back-end has it.
void keep_value_or_expiry() {
    {   // update without a value keeps value and version; without an expiry keeps the expiry; both win the merge
        rs::Store a(cfg()), b(cfg()), c(cfg());
        CHECK(a.apply(op(C, "c", "k", "v", 600, 1000), 0) == rs::Status::ok);
        rs::Op o = op(U, "c", "k", "", 900, 2000); o.keep_value = true;
        CHECK(a.apply(o, 0) == rs::Status::ok && a.read("c", "k", 0).value == "v" && a.read("c", "k", 0).version == 1 && a.read("c", "k", 0).expires == 900);
        for_each_into(a, c); CHECK(c.read("c", "k", 0).value == "v" && c.read("c", "k", 0).version == 1 && c.read("c", "k", 0).expires == 900);
        rs::Op o2 = op(U, "c", "k", "w", 0, 3000); o2.keep_expiry = true;
        CHECK(a.apply(o2, 0) == rs::Status::ok && a.read("c", "k", 0).value == "w" && a.read("c", "k", 0).expires == 900);
        for_each_into(a, b); CHECK(b.read("c", "k", 0).value == "w" && b.read("c", "k", 0).expires == 900);
        for_each_into(a, c); CHECK(c.read("c", "k", 0).value == "w" && c.read("c", "k", 0).version == 2);
        rs::Op both = op(U, "c", "k", "", 0, 4000); both.keep_value = both.keep_expiry = true; CHECK(a.check(both, 0) == rs::Status::invalid);
    }
    {   // what each may be set with
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "c", "k", "v", 600, 1000), 0) == rs::Status::ok);
        rs::Op o = op(U, "c", "k", "x", 900, 2000); o.keep_value = true;
        CHECK(s.check(o, 0) == rs::Status::invalid);  // a value with keep_value
        o = op(U, "c", "k", "x", 900, 2000); o.keep_expiry = true;
        CHECK(s.check(o, 0) == rs::Status::invalid);  // an expiry with keep_expiry
        o = op(C, "c", "n", "", 900, 2000); o.keep_value = true;
        CHECK(s.check(o, 0) == rs::Status::invalid);  // update only
        o = op(R, "c", "k", "", 0, 2000); o.keep_expiry = true;
        CHECK(s.check(o, 0) == rs::Status::invalid);
        o = op(U, "c", "k", "", 900, 2000); o.keep_value = true; o.expected_version = 2;
        CHECK(s.apply(o, 0) == rs::Status::conflict);  // the version check as before
        o.expected_version = 1;
        CHECK(s.apply(o, 0) == rs::Status::ok && s.read("c", "k", 0).version == 1);
        o = op(U, "c", "nope", "", 900, 2100); o.keep_value = true;
        CHECK(s.apply(o, 0) == rs::Status::missing);
    }
    {   // prepared without a value, the item is accepted where the record it follows is held
        rs::Store a(cfg()), b(cfg());
        for (rs::Store* s : {&a, &b}) CHECK(s->apply(op(C, "c", "k", "v", 600, 1000), 0) == rs::Status::ok);
        rs::Op o = op(U, "c", "k", "", 900, 2000); o.keep_value = true;
        rs::Prepared p = a.prepare(o, 0);
        CHECK(p.status == rs::Status::ok && p.items.size() == 1 && p.version == 1);
        CHECK(p.items[0].value == "v" && p.items[0].version == 1 && p.items[0].expires == 900);
        rs::Hold h;
        CHECK(b.accept(U, p.items[0], 0, h) == rs::Status::ok && b.commit(p.items[0], h, 0) == rs::Status::ok);
        CHECK(a.commit(p.items[0], p.hold, 0) == rs::Status::ok);
        for (rs::Store* s : {&a, &b})
            CHECK(s->read("c", "k", 0).value == "v" && s->read("c", "k", 0).version == 1 && s->read("c", "k", 0).expires == 900);
        CHECK(b.accept(U, p.items[0], 0, h) == rs::Status::conflict);  // the record held is no longer before it
    }
    {   // keep_expiry keeps the effective expiry, which a touch may have set
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "c", "k", "v", 600, 1000), 0) == rs::Status::ok);
        CHECK(s.apply(op(rs::Op::touch, "c", "", "", 700, 2000), 0) == rs::Status::ok);
        rs::Op o = op(U, "c", "k", "w", 0, 3000); o.keep_expiry = true;
        CHECK(s.apply(o, 0) == rs::Status::ok && s.read("c", "k", 0).expires == 700 && s.read("c", "k", 0).version == 2);
    }
}

void past_expiry() {
    {   // an expiry already past: a create is ok and stores nothing
        rs::Store s(cfg()); CHECK(s.apply(op(C, "c", "k", "v", -1, 1), 0) == rs::Status::ok && s.read("c", "k", 0).status == rs::Status::missing);
    }
    {   // and an update to one leaves a record that reads missing
        rs::Store s(cfg());
        CHECK(s.apply(op(C, "c", "k", "v", 600, 1), 0) == rs::Status::ok);
        CHECK(s.apply(op(U, "c", "k", "w", 0, 2), 0) == rs::Status::ok && s.read("c", "k", 0).status == rs::Status::missing);
    }
}

void cost_and_updates() {
    CHECK(rs::record_cost(2, 3, 5) == 128 + 2 + 3 + 5 + 64 + 2 + 3);
    rs::Store s(small());
    CHECK(s.apply(op(C, "B", "k", "small", 500, 1), 10) == rs::Status::ok);
    const auto before = s.usage().used;
    CHECK(before == rs::record_cost(1, 1, 5));
    // A larger value that does not fit leaves the record unchanged.
    auto big = op(U, "B", "k", std::string(64, 'x'), 500, 2);
    CHECK(s.apply(op(C, "B", "k2", std::string(64, 'y'), 500, 3), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "B", "k3", std::string(64, 'y'), 500, 4), 10) == rs::Status::no_room);
    CHECK(s.check(big, 10) == rs::Status::ok);  // 59 more bytes still fit
    CHECK(s.apply(op(C, "B", "k4", std::string(20, 'y'), 500, 5), 10) == rs::Status::no_room);
    const auto refused = s.usage().refused;
    CHECK(refused == 2);
    big.value = std::string(65, 'x');
    CHECK(s.apply(big, 10) == rs::Status::too_large);
    CHECK(s.read("B", "k", 10).value == "small");
    // Shrinking always fits and releases bytes.
    auto shrink = op(U, "B", "k2", "s", 500, 7);
    CHECK(s.apply(shrink, 10) == rs::Status::ok);
    CHECK(s.usage().used == before + rs::record_cost(1, 2, 1));
    CHECK(s.usage().refused == refused);  // too_large and ok results are not refusals
    // Growing past the budget leaves the record unchanged and counts a refusal.
    rs::Store t(small());
    CHECK(t.apply(op(C, "B", "a", "1", 500, 1), 10) == rs::Status::ok);
    CHECK(t.apply(op(C, "B", "b", "1", 500, 2), 10) == rs::Status::ok);
    CHECK(t.apply(op(C, "B", "c", "1", 500, 3), 10) == rs::Status::ok);  // 3 x 197 = 591 of 600
    CHECK(t.apply(op(C, "B", "d", "1", 500, 3), 10) == rs::Status::no_room);
    const auto r0 = t.usage().refused;
    CHECK(t.apply(op(U, "B", "b", std::string(64, 'x'), 500, 4), 10) == rs::Status::no_room);
    CHECK(t.usage().refused == r0 + 1);
    CHECK(t.read("B", "b", 10).value == "1" && t.read("B", "b", 10).version == 1);
    // An update that does not change the value size always fits.
    CHECK(t.apply(op(U, "B", "b", "2", 500, 5), 10) == rs::Status::ok);
}

void expiry() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "e", "k", "old", 20, 1), 10) == rs::Status::ok);
    CHECK(s.apply(op(U, "e", "k", "x", 30, 2), 20) == rs::Status::missing);  // expired: not updatable
    // The update left the expired record's husk: its identity without the value.
    CHECK(s.usage().records == 0 && s.usage().tombstones == 1);
    CHECK(s.usage().used == rs::tombstone_cost(1, 1));
    CHECK(s.apply(op(C, "e", "k", "new", 90, 3), 20) == rs::Status::ok);     // takes the husk's place
    CHECK(s.usage().tombstones == 0);
    auto r = s.read("e", "k", 21);
    CHECK(r.value == "new" && r.version == 1);
    CHECK(s.usage().records == 1 && s.usage().used == rs::record_cost(1, 1, 3));
}

}  // namespace

int main() {
    validation();
    basics();
    exact_bytes();
    budget();
    keep_value_or_expiry();
    past_expiry();
    cost_and_updates();
    expiry();
    return 0;
}
