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
    c.classes = {{"a", 4096, 1024}, {"b", 600, 64}};
    c.contexts = {{"B", 1}};
    c.tombstone_seconds = 100;
    c.sweep_grace = 0;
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
    bad = cfg();
    bad.classes.clear();
    bad.contexts.clear();
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.classes[1].bytes = 0;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.contexts = {{"B", 2}};
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.contexts = {{"B", 1}, {"B", 0}};
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
    bad = cfg();
    bad.default_class = 2;
    CHECK(rs::Store::validate(bad) == rs::Status::invalid);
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
    bad.classes[0].max_value = UINT32_MAX;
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
    CHECK(s.usage(0).used == rs::tombstone_overhead + 3 && s.usage(0).records == 0);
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

void classes() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "B", "k", std::string(65, 'v'), 500, 8), 10) == rs::Status::too_large);
    CHECK(s.usage(1).refused == 0);  // too_large is not no_room
    int made = 0;
    while (s.apply(op(C, "B", "k" + std::to_string(made), std::string(64, 'v'), 500, 9 + made), 10) ==
           rs::Status::ok)
        ++made;
    CHECK(made >= 1 && s.usage(1).used <= 600 && s.usage(1).refused == 1);
    CHECK(s.usage(1).records == static_cast<uint64_t>(made));
    CHECK(s.usage(1).limit == 600);
    CHECK(s.read("B", "k0", 10).status == rs::Status::ok);  // the first one is still there
    CHECK(s.apply(op(C, "s3", "k", "x", 500, 900), 10) == rs::Status::ok);  // class 0 unaffected
    CHECK(s.usage(0).records == 1 && s.usage(0).used == rs::record_cost(2, 1, 1));
    CHECK(s.check(op(C, "s1", "k", "x", 500, 901), 10) == rs::Status::ok);
    CHECK(s.check(op(C, "s3", "k", "x", 500, 901), 10) == rs::Status::exists);  // check agrees with apply
    CHECK(s.check(op(C, "B", "zz", "x", 500, 901), 10) == rs::Status::no_room);
    CHECK(s.usage(1).refused == 1);  // check changes nothing, refusals included
    CHECK(s.read("s1", "k", 10).status == rs::Status::missing);
    CHECK(s.apply(op(C, "s4", "k", "x", 10, 902), 10) == rs::Status::ok);  // already expired
    CHECK(s.read("s4", "k", 9).status == rs::Status::missing);
    CHECK(s.usage(0).records == 1);
    // Removing frees the budget.
    CHECK(s.apply(op(R, "B", "k0", "", 0, 950), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "B", "kz", std::string(64, 'v'), 500, 951), 10) == rs::Status::ok);
}

void cost_and_updates() {
    CHECK(rs::record_cost(2, 3, 5) == 128 + 2 + 3 + 5 + 64 + 2 + 3);
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "B", "k", "small", 500, 1), 10) == rs::Status::ok);
    const auto before = s.usage(1).used;
    CHECK(before == rs::record_cost(1, 1, 5));
    // A larger value that does not fit leaves the record unchanged.
    auto big = op(U, "B", "k", std::string(64, 'x'), 500, 2);
    CHECK(s.apply(op(C, "B", "k2", std::string(64, 'y'), 500, 3), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "B", "k3", std::string(64, 'y'), 500, 4), 10) == rs::Status::no_room);
    CHECK(s.check(big, 10) == rs::Status::ok);  // 59 more bytes still fit
    CHECK(s.apply(op(C, "B", "k4", std::string(20, 'y'), 500, 5), 10) == rs::Status::no_room);
    const auto refused = s.usage(1).refused;
    CHECK(refused == 2);
    big.value = std::string(65, 'x');
    CHECK(s.apply(big, 10) == rs::Status::too_large);
    CHECK(s.read("B", "k", 10).value == "small");
    // Shrinking always fits and releases bytes.
    auto shrink = op(U, "B", "k2", "s", 500, 7);
    CHECK(s.apply(shrink, 10) == rs::Status::ok);
    CHECK(s.usage(1).used == before + rs::record_cost(1, 2, 1));
    CHECK(s.usage(1).refused == refused);  // too_large and ok results are not refusals
    // Growing past the class leaves the record unchanged and counts a refusal.
    rs::Store t(cfg());
    CHECK(t.apply(op(C, "B", "a", "1", 500, 1), 10) == rs::Status::ok);
    CHECK(t.apply(op(C, "B", "b", "1", 500, 2), 10) == rs::Status::ok);
    CHECK(t.apply(op(C, "B", "c", "1", 500, 3), 10) == rs::Status::ok);  // 3 x 197 = 591 of 600
    CHECK(t.apply(op(C, "B", "d", "1", 500, 3), 10) == rs::Status::no_room);
    const auto r0 = t.usage(1).refused;
    CHECK(t.apply(op(U, "B", "b", std::string(64, 'x'), 500, 4), 10) == rs::Status::no_room);
    CHECK(t.usage(1).refused == r0 + 1);
    CHECK(t.read("B", "b", 10).value == "1" && t.read("B", "b", 10).version == 1);
    // An update that does not change the value size always fits.
    CHECK(t.apply(op(U, "B", "b", "2", 500, 5), 10) == rs::Status::ok);
}

void expiry() {
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "e", "k", "old", 20, 1), 10) == rs::Status::ok);
    CHECK(s.apply(op(U, "e", "k", "x", 30, 2), 20) == rs::Status::missing);  // expired: not updatable
    // The update left the expired record's husk: its identity without the value.
    CHECK(s.usage(0).records == 0 && s.usage(0).tombstones == 1);
    CHECK(s.usage(0).used == rs::tombstone_cost(1, 1));
    CHECK(s.apply(op(C, "e", "k", "new", 90, 3), 20) == rs::Status::ok);     // takes the husk's place
    CHECK(s.usage(0).tombstones == 0);
    auto r = s.read("e", "k", 21);
    CHECK(r.value == "new" && r.version == 1);
    CHECK(s.usage(0).records == 1 && s.usage(0).used == rs::record_cost(1, 1, 3));
}

}  // namespace

int main() {
    validation();
    basics();
    exact_bytes();
    classes();
    cost_and_updates();
    expiry();
    return 0;
}
