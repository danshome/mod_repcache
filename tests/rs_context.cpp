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

// What a kept touch entry charges while its context holds no records: one
// tombstone's cost for a context name of n bytes.
constexpr uint64_t kept(uint64_t n) { return rs::tombstone_overhead + n; }

// A record created at this stamp, as it arrives from another store. A local
// create must carry a stamp newer than the context's touch; a record that was
// created elsewhere before the touch can only arrive this way.
rs::Item arriving(std::string ctx, std::string key, std::string value, int64_t expires, uint64_t stamp_ms) {
    rs::Item i;
    i.kind = rs::Item::record;
    i.context = std::move(ctx);
    i.key = std::move(key);
    i.value = std::move(value);
    i.version = 1;
    i.expires = expires;
    i.incarnation = i.stamp = rs::Stamp{stamp_ms, 0, 1};
    return i;
}

void touch_and_sweep() {
    rs::Store s(cfg());
    s.apply(op(C, "s1", "a", "1", 500, 1), 10);
    s.apply(op(C, "s1", "b", "2", 700, 2), 10);
    CHECK(s.apply(op(T, "s1", "", "", 900, 3), 10) == rs::Status::ok);
    CHECK(s.read("s1", "a", 10).expires == 900 && s.read("s1", "b", 10).expires == 900);
    CHECK(s.apply(op(T, "s1", "", "", 800, 2), 10) == rs::Status::invalid);  // stale touch refused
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
    // Charged: one tombstone's cost for the context tombstone of "s1" and one
    // for the tombstone left on the empty context "never". The delete replaced
    // everything "s1" held: the touch, the record created after it and the
    // husks of the two records that expired with the touch at 600.
    CHECK(s.usage(0).used == rs::touch_cost(2) + rs::touch_cost(5) && s.usage(0).records == 0);
    CHECK(s.tombstone_count() == 2);
    s.sweep(600);
    CHECK(s.usage(0).used == rs::touch_cost(2));  // the tombstone of "never" lasted until 110
    s.sweep(955);                                 // the record expired at 950, plus the tolerance
    CHECK(s.usage(0).used == 0);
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
    // At 900 the record is swept because the touch expired at 800. The touch
    // goes too, and the record's husk stays until 1000, so the expiry the
    // touch set stays in force: the same record cannot be created or arrive
    // in that time.
    s.sweep(900);
    CHECK(s.usage(0).records == 0 && s.usage(0).used == rs::tombstone_cost(1, 1));
    CHECK(s.tombstone_count() == 1);
    CHECK(s.apply(op(C, "t", "k", "v", 2000, 1), 900) == rs::Status::invalid);
    CHECK(s.merge(arriving("t", "k", "v", 2000, 1), 900) == rs::Status::ok);
    CHECK(s.read("t", "k", 900).status == rs::Status::missing);
    // Once the husk has passed, a record with that stamp is no longer covered.
    CHECK(s.apply(op(C, "t", "k", "v", 2000, 1), 1000) == rs::Status::ok);
    CHECK(s.read("t", "k", 1000).expires == 2000 && s.tombstone_count() == 0);
    // A touch survives a sweep while it has not expired and still covers records.
    s.apply(op(T, "t", "", "", 3000, 5), 1000);
    s.sweep(1100);
    CHECK(s.read("t", "k", 1100).expires == 3000);
}

// A touch entry is dropped by a later context delete, which covers it, and
// otherwise by sweep once the touch has itself expired and its context holds
// no record. Until then it still covers a record that arrives later carrying
// an older stamp, whatever happened to the records in between, so stores that
// saw the operations in a different order agree. The records it expired leave
// their husks, which keep those records out for the retention.
void touch_retention() {
    {
        // A context delete drops the older touch along with the records.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        CHECK(s.apply(op(X, "t", "", "", 0, 6), 10) == rs::Status::ok);
        // Only the context tombstone is charged.
        CHECK(s.usage(0).used == rs::touch_cost(1) && s.usage(0).records == 0);
        // The context tombstone refuses a create older than the delete.
        CHECK(s.apply(op(C, "t", "k", "v", 100, 2), 10) == rs::Status::invalid);
        s.apply(op(C, "t", "n", "v", 100, 7), 10);  // newer than the touch: its own expiry
        CHECK(s.read("t", "n", 10).expires == 100);
    }
    {
        // An unexpired touch survives the removal of the context's last record.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        CHECK(s.apply(op(rs::Op::remove, "t", "k", "", 0, 6), 10) == rs::Status::ok);
        CHECK(s.usage(0).used == kept(1) + rs::tombstone_overhead + 2);  // the touch is still kept
        // The record tombstone refuses the older create.
        CHECK(s.apply(op(C, "t", "k", "v", 100, 2), 10) == rs::Status::invalid);
        // Another key: a local create must be newer than the touch, and a
        // record that arrives with an older stamp is covered by it.
        CHECK(s.apply(op(C, "t", "j", "v", 100, 3), 10) == rs::Status::invalid);
        CHECK(s.merge(arriving("t", "j", "v", 100, 3), 10) == rs::Status::ok);
        CHECK(s.read("t", "j", 10).expires == 900);
    }
    {
        // sweep keeps the touch of a context it has just emptied until the touch
        // itself expires, and then drops it.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 800, 5), 10);
        s.apply(op(U, "t", "k", "w", 300, 6), 10);  // newer than the touch: expires at 300
        s.sweep(400);
        // The record left its husk, kept until 500, and the touch is charged.
        CHECK(s.usage(0).records == 0 && s.usage(0).used == kept(1) + rs::tombstone_cost(1, 1));
        CHECK(s.merge(arriving("t", "j", "v", 2000, 2), 400) == rs::Status::ok);  // older than the kept touch
        CHECK(s.read("t", "j", 400).expires == 800);
        s.sweep(799);  // neither the record nor the touch has expired
        CHECK(s.read("t", "j", 799).expires == 800 && s.tombstone_count() == 0);
        s.sweep(800);  // both expire together: the record leaves its husk and the touch goes
        CHECK(s.usage(0).records == 0 && s.usage(0).used == rs::tombstone_cost(1, 1));
        CHECK(s.tombstone_count() == 1);
        CHECK(s.apply(op(C, "t", "j", "v", 2000, 2), 800) == rs::Status::invalid);  // not newer than the husk
        CHECK(s.merge(arriving("t", "j", "v", 2000, 2), 800) == rs::Status::ok);
        CHECK(s.read("t", "j", 800).status == rs::Status::missing);
        s.sweep(900);  // the husk was kept for the retention
        CHECK(s.usage(0).used == 0);
        s.apply(op(C, "t", "j", "v", 2000, 3), 900);
        CHECK(s.read("t", "j", 900).expires == 2000);
    }
    {
        // A context delete drops the touch at once, expired or not.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 50, 5), 10);
        s.apply(op(X, "t", "", "", 0, 6), 10);
        CHECK(s.usage(0).used == rs::touch_cost(1));
        // Refused by the context tombstone, which lasts until 110.
        CHECK(s.apply(op(C, "t", "k", "v", 2000, 2), 60) == rs::Status::invalid);
        CHECK(s.read("t", "k", 60).status == rs::Status::missing);
        s.sweep(60);  // the tombstone stays
        CHECK(s.usage(0).records == 0 && s.usage(0).used == rs::touch_cost(1));
        s.sweep(110);
        CHECK(s.usage(0).used == 0);
        s.apply(op(C, "t", "k", "v", 2000, 2), 110);
        CHECK(s.read("t", "k", 110).expires == 2000);
    }
    {
        // A touch on a context with no live records stores nothing.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        s.apply(op(X, "t", "", "", 0, 6), 10);
        CHECK(s.apply(op(T, "t", "", "", 700, 8), 10) == rs::Status::ok);
        CHECK(s.apply(op(C, "t", "k", "v", 100, 2), 10) == rs::Status::invalid);  // the tombstone
        CHECK(s.usage(0).used == rs::touch_cost(1));  // the context tombstone alone
        s.apply(op(C, "t", "j", "v", 100, 7), 10);    // older than the touch that stored nothing
        CHECK(s.read("t", "j", 10).expires == 100);
    }
    {
        // Replacing the only record keeps the touch.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        CHECK(s.apply(op(U, "t", "k", "w", 400, 6), 10) == rs::Status::ok);
        CHECK(s.read("t", "k", 10).expires == 400);
        CHECK(s.merge(arriving("t", "j", "v", 300, 2), 10) == rs::Status::ok);
        CHECK(s.read("t", "j", 10).expires == 900);  // older than the touch, so covered
    }
}

// A touch entry whose context holds no records is charged to the context's
// class, so entries left behind by deleted contexts cannot grow past the budget.
void touch_budget() {
    {
        // The charge follows the context's records: none while it holds some,
        // one tombstone's cost once it holds none.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 1));  // free beside a record
        // The tombstones keep the reserves of the records they replaced, which
        // stay charged until the tombstones are swept; the touch is counted apart.
        const uint64_t reserve = rs::tombstone_overhead + 2;
        s.apply(op(rs::Op::remove, "t", "k", "", 0, 6), 10);
        CHECK(s.usage(0).used == kept(1) + reserve && s.usage(0).records == 0);
        s.apply(op(C, "t", "k", "v", 500, 7), 10);
        // released by the new record; the old tombstone is still held
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 1) + reserve);
        s.apply(op(U, "t", "k", "ww", 500, 8), 10);  // replacing the only record
        CHECK(s.usage(0).used == rs::record_cost(1, 1, 2) + reserve);
        // The context tombstone replaces the record, the record tombstone and the
        // touch, all older than it, and is charged one tombstone's cost.
        s.apply(op(X, "t", "", "", 0, 9), 10);
        CHECK(s.usage(0).used == rs::touch_cost(1));
        s.apply(op(X, "t", "", "", 0, 10), 10);  // again, on the empty context: charged once
        CHECK(s.usage(0).used == rs::touch_cost(1));
        s.sweep(904);  // the record tombstone it replaced covered an expiry of 900
        CHECK(s.usage(0).used == rs::touch_cost(1));
        s.sweep(905);
        CHECK(s.usage(0).used == 0);
    }
    {
        // A sweep that empties a context charges the touch it keeps.
        rs::Store s(cfg());
        s.apply(op(C, "t", "k", "v", 500, 1), 10);
        s.apply(op(C, "t", "j", "v", 500, 2), 10);
        s.apply(op(T, "t", "", "", 800, 5), 10);
        s.apply(op(U, "t", "k", "v", 300, 6), 10);
        s.apply(op(U, "t", "j", "v", 300, 7), 10);
        s.sweep(300);
        // Each record left its husk, kept until 400.
        CHECK(s.usage(0).records == 0 && s.usage(0).used == kept(1) + 2 * rs::tombstone_cost(1, 1));
        CHECK(s.tombstone_count() == 2);
        s.sweep(400);
        CHECK(s.usage(0).used == kept(1) && s.tombstone_count() == 0);
        s.sweep(799);
        CHECK(s.usage(0).used == kept(1));
        s.sweep(800);  // the expired touch of a context without records is dropped
        CHECK(s.usage(0).used == 0 && s.tombstone_count() == 0);
    }
    {
        // Create, touch far ahead and delete on ever new contexts: the context
        // tombstones left behind fill the class and further creates are refused,
        // however many contexts are tried. Once they are swept the room comes back.
        // A delete of a context that holds nothing is refused once its
        // tombstone no longer fits.
        rs::Store s(cfg());
        constexpr int64_t far = 10 + 86400;  // the furthest expiry a touch may set at 10
        int stored = 0, refused = 0, deleted = 0;
        for (int i = 0; i < 1000; ++i) {
            const std::string ctx = "c" + std::to_string(i);
            const uint64_t at = 10 + 3 * static_cast<uint64_t>(i);
            const rs::Status made = s.apply(op(C, ctx, "k", "v", 500, at), 10);
            CHECK(made == rs::Status::ok || made == rs::Status::no_room);
            if (made == rs::Status::ok) ++stored; else ++refused;
            CHECK(s.apply(op(T, ctx, "", "", far + 1, at + 1), 10) == rs::Status::invalid);
            CHECK(s.apply(op(T, ctx, "", "", far, at + 1), 10) == rs::Status::ok);
            const rs::Status gone = s.apply(op(X, ctx, "", "", 0, at + 2), 10);
            // Deleting a stored record always fits.
            CHECK(gone == rs::Status::ok || (gone == rs::Status::no_room && made == rs::Status::no_room));
            if (gone == rs::Status::ok) ++deleted; else ++refused;
            CHECK(s.usage(0).used <= s.usage(0).limit && s.usage(0).records == 0);
        }
        CHECK(stored > 0 && stored < 1000 && deleted < 1000);
        CHECK(static_cast<uint64_t>(deleted) <= 4096 / kept(2));
        CHECK(s.usage(0).refused == static_cast<uint64_t>(refused));
        CHECK(s.tombstone_count() == static_cast<uint64_t>(deleted));
        CHECK(s.usage(0).used > 0);
        s.sweep(far - 1);
        CHECK(s.usage(0).used > 0);
        s.sweep(far);  // the context tombstones last a tolerance past the touched expiry
        CHECK(s.usage(0).used > 0);
        s.sweep(far + 5);
        CHECK(s.usage(0).used == 0);
        CHECK(s.apply(op(C, "c0", "k", "v", far + 100, 9000), far) == rs::Status::ok);
    }
    {
        // A record that fits only once the kept touch's charge is released is stored.
        rs::Config c = cfg();
        // The class holds the record and the tombstone its key keeps.
        const uint64_t reserve = rs::tombstone_overhead + 2;
        c.classes = {{"a", rs::record_cost(1, 1, 1) + reserve, 1024}};
        rs::Store s(c);
        CHECK(s.apply(op(C, "t", "k", "v", 500, 1), 10) == rs::Status::ok);
        s.apply(op(T, "t", "", "", 900, 5), 10);
        s.apply(op(rs::Op::remove, "t", "k", "", 0, 6), 10);
        CHECK(s.usage(0).used == kept(1) + reserve);
        CHECK(s.check(op(C, "t", "k", "v", 500, 7), 10) == rs::Status::ok);
        CHECK(s.apply(op(C, "t", "k", "v", 500, 7), 10) == rs::Status::ok);
        CHECK(s.usage(0).used == s.usage(0).limit && s.usage(0).refused == 0);
        // The charge of another context's kept touch is not released.
        s.apply(op(rs::Op::remove, "t", "k", "", 0, 8), 10);
        CHECK(s.apply(op(C, "u", "k", "v", 500, 9), 10) == rs::Status::no_room);
        CHECK(s.usage(0).used == kept(1) + reserve && s.usage(0).refused == 1);
    }
}

}  // namespace

int main() {
    touch_budget();
    touch_and_sweep();
    touch_rules();
    touch_entry_lifetime();
    touch_retention();
    return 0;
}
