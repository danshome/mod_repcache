// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
#include <string>

#include "rs_check.hpp"
#include "rs_store.hpp"

namespace {

constexpr auto C = rs::Op::create;
constexpr auto U = rs::Op::update;
constexpr auto X = rs::Op::remove_context;
constexpr auto T = rs::Op::touch;

rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.classes = {{"a", 4096, 1024}};
    c.tombstone_seconds = 100;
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

void touch_and_sweep() {
    rs::Store s(cfg());
    s.apply(op(C, "s1", "a", "1", 500, 1), 10);
    s.apply(op(C, "s1", "b", "2", 700, 2), 10);
    CHECK(s.apply(op(T, "s1", "", "", 900, 3), 10) == rs::Status::ok);
    CHECK(s.read("s1", "a", 10).expires == 900 && s.read("s1", "b", 10).expires == 900);
    CHECK(s.apply(op(T, "s1", "", "", 800, 2), 10) == rs::Status::ok);  // older touch ignored
    CHECK(s.read("s1", "a", 10).expires == 900);
    CHECK(s.apply(op(T, "s1", "", "", 600, 4), 10) == rs::Status::ok);  // a newer touch may lower it
    CHECK(s.read("s1", "a", 10).expires == 600 && s.read("s1", "a", 10).version == 1);
    s.apply(op(C, "s1", "c", "3", 950, 5), 10);  // created after the touch
    CHECK(s.read("s1", "c", 10).expires == 950);
    CHECK(s.apply(op(T, "none", "", "", 900, 6), 10) == rs::Status::ok &&
          s.read("none", "x", 10).status == rs::Status::missing);
    auto before = s.usage(0).used;
    s.sweep(600);
    CHECK(s.read("s1", "a", 600).status == rs::Status::missing &&
          s.read("s1", "c", 600).status == rs::Status::ok);
    CHECK(s.usage(0).used < before);
    CHECK(s.apply(op(X, "s1", "", "", 0, 7), 10) == rs::Status::ok &&
          s.read("s1", "c", 10).status == rs::Status::missing);
    CHECK(s.apply(op(X, "never", "", "", 0, 8), 10) == rs::Status::ok);
    CHECK(s.usage(0).used == 0 && s.usage(0).records == 0);
}

void touch_rules() {
    rs::Store s(cfg());
    // A touch never creates a record and stores nothing on an empty context.
    CHECK(s.apply(op(T, "t", "", "", 900, 1), 10) == rs::Status::ok);
    CHECK(s.apply(op(C, "t", "k", "v", 500, 2), 10) == rs::Status::ok);
    CHECK(s.read("t", "k", 10).expires == 500);  // the earlier touch left no trace
    // An update after a touch carries its own expiry again.
    CHECK(s.apply(op(T, "t", "", "", 900, 3), 10) == rs::Status::ok);
    CHECK(s.read("t", "k", 10).expires == 900);
    CHECK(s.apply(op(U, "t", "k", "w", 400, 4), 10) == rs::Status::ok);
    CHECK(s.read("t", "k", 10).expires == 400 && s.read("t", "k", 10).version == 2);
    // A touch whose expiry is not in the future leaves the covered record expired.
    CHECK(s.apply(op(T, "t", "", "", 10, 5), 10) == rs::Status::ok);
    CHECK(s.read("t", "k", 10).status == rs::Status::missing);
    // An empty or oversized context is invalid for a touch.
    CHECK(s.apply(op(T, "", "", "", 900, 6), 10) == rs::Status::invalid);
    CHECK(s.apply(op(T, std::string(256, 'x'), "", "", 900, 6), 10) == rs::Status::invalid);
    CHECK(s.check(op(T, "t", "", "", 900, 7), 10) == rs::Status::ok);
}

void touch_entry_lifetime() {
    rs::Store s(cfg());
    s.apply(op(C, "t", "k", "v", 500, 1), 10);
    s.apply(op(T, "t", "", "", 800, 2), 10);
    // The record is swept at 900 along with its touch: a record created later
    // with an older stamp is no longer covered.
    s.sweep(900);
    CHECK(s.usage(0).records == 0 && s.usage(0).used == 0);
    s.apply(op(C, "t", "k", "v", 2000, 1), 900);
    CHECK(s.read("t", "k", 900).expires == 2000);
    // A touch survives a sweep while it has not expired and still covers records.
    s.apply(op(T, "t", "", "", 3000, 5), 900);
    s.sweep(1000);
    CHECK(s.read("t", "k", 1000).expires == 3000);
}

// A touch must not outlive the records it covers, whatever expiry it carries,
// or create/touch/remove_context cycles would leave uncharged entries behind.
void touch_does_not_outlive_records() {
    const int64_t far = INT64_MAX;
    {
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", far, 5), 10);
        s.apply(op(X, "t", "", "", 0, 6), 10);
        // A record with an older stamp would be covered if the touch were kept.
        s.apply(op(C, "t", "k", "v", 100, 2), 10);
        CHECK(s.read("t", "k", 10).expires == 100);
    }
    {
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", far, 5), 10);
        s.apply(op(rs::Op::remove, "t", "k", "", 0, 6), 10);  // last record removed
        s.apply(op(C, "t", "k", "v", 100, 2), 10);
        CHECK(s.read("t", "k", 10).expires == 100);
    }
    {
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", far, 5), 10);
        s.sweep(600);  // not covered by the touch: it is the touch that keeps it alive
        CHECK(s.read("t", "k", 600).expires == far);
        s.apply(op(T, "t", "", "", 600, 6), 10);  // lowered: record now expired
        s.sweep(600);
        s.apply(op(C, "t", "k", "v", 2000, 2), 600);
        CHECK(s.read("t", "k", 600).expires == 2000);
    }
    {
        // Replacing the only record keeps the touch (the context still has records).
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        CHECK(s.apply(op(U, "t", "k", "w", 400, 6), 10) == rs::Status::ok);
        CHECK(s.read("t", "k", 10).expires == 400);
        s.apply(op(C, "t", "j", "v", 300, 2), 10);
        CHECK(s.read("t", "j", 10).expires == 900);  // older than the touch, so covered
    }
}

}  // namespace

int main() {
    touch_does_not_outlive_records();
    touch_and_sweep();
    touch_rules();
    touch_entry_lifetime();
    return 0;
}
