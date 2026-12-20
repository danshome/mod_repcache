// SPDX-License-Identifier: Apache-2.0
// What the store offers a replicating caller: a write prepared on one store
// and judged on another before either stores it, the bytes held for it in the
// meantime, and the export of what a store holds in bounded pieces.
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <map>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "rs_check.hpp"
#include "rs_store.hpp"
#include "rs_wire.hpp"

namespace rs {

// The store's declared test hook. accept takes a hold only for an item that
// passed its verdict; this takes the same hold for any item, so that the
// bytes of a hold can be checked for everything merge can be given.
struct StoreTestAccess {
    static Status hold(Store& s, const Item& item, int64_t now, Hold& hold) {
        auto& stripe = s.stripe_of(item.context);
        std::shared_lock lock(stripe.mutex);
        const auto entry = stripe.contexts.find(item.context);
        return s.hold_for(entry == stripe.contexts.end() ? nullptr : &entry->second, item, now, hold);
    }
};

}  // namespace rs

namespace {

constexpr auto C = rs::Op::create;
constexpr auto U = rs::Op::update;
constexpr auto D = rs::Op::remove;
constexpr auto X = rs::Op::remove_context;
constexpr auto T = rs::Op::touch;
constexpr auto ok = rs::Status::ok;
constexpr auto invalid = rs::Status::invalid;
constexpr auto missing = rs::Status::missing;
constexpr auto conflict = rs::Status::conflict;
constexpr auto no_room = rs::Status::no_room;

// A class of 4096 bytes for every context but "B", which has 600.
rs::Config cfg() {
    rs::Config c;
    c.binding = "b1";
    c.classes = {{"a", 4096, 1024}, {"b", 600, 64}};
    c.contexts = {{"B", 1}};
    c.tombstone_seconds = 100;
    c.sweep_grace = 0;
    return c;
}

// The same with room for everything a test writes.
rs::Config roomy() {
    rs::Config c = cfg();
    c.classes[0].bytes = 1u << 20;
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

std::vector<rs::Item> items(const rs::Store& s) {
    std::vector<rs::Item> out;
    s.for_each_item([&](const rs::Item& i) { out.push_back(i); });
    return out;
}

std::string encoded(const rs::Item& i) {
    std::string out;
    rs::encode("b1", i, out);
    return out;
}

// The store's items as sorted encodings: equal exactly when two stores hold
// the same items.
std::vector<std::string> sorted(const rs::Store& s) {
    std::vector<std::string> out;
    for (const rs::Item& i : items(s)) out.push_back(encoded(i));
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> sorted(std::vector<std::string> list) {
    std::sort(list.begin(), list.end());
    return list;
}

rs::Item decoded(const std::string& bytes) {
    rs::Item item;
    size_t used = 0;
    CHECK(rs::decode("b1", reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), item, used) ==
          ok);
    CHECK(used == bytes.size());
    return item;
}

// Splits an export at its length prefixes.
std::vector<std::string> split(const std::string& packed) {
    std::vector<std::string> out;
    size_t at = 0;
    while (at < packed.size()) {
        CHECK(packed.size() - at >= 4);
        size_t length = 0;
        for (int i = 0; i < 4; ++i) length = (length << 8) | static_cast<unsigned char>(packed[at + i]);
        at += 4;
        CHECK(length <= packed.size() - at);
        out.emplace_back(packed, at, length);
        at += length;
    }
    return out;
}

void holds() {
    rs::Store a(cfg()), b(cfg()), c(cfg());
    auto p = a.prepare(op(C, "s", "k", "v1", 900, 5), 10);
    CHECK(p.status == rs::Status::ok && p.items.size() == 1 && p.version == 1);
    CHECK(p.items[0].kind == rs::Item::record && p.items[0].version == 1 && p.items[0].incarnation == p.items[0].stamp);
    CHECK(a.read("s", "k", 10).status == rs::Status::missing);              // nothing readable before commit
    CHECK(p.hold.bytes == rs::record_cost(1, 1, 2) && a.usage(0).held == p.hold.bytes);
    rs::Hold hb;
    CHECK(b.accept(rs::Op::create, p.items[0], 10, hb) == rs::Status::ok && b.usage(0).held == hb.bytes);
    CHECK(a.commit(p.items[0], p.hold, 10) == rs::Status::ok && b.commit(p.items[0], hb, 10) == rs::Status::ok);
    CHECK(a.usage(0).held == 0 && b.usage(0).held == 0);
    c.apply(op(C, "s", "k", "v1", 900, 5), 10);
    CHECK(sorted(a) == sorted(c) && sorted(b) == sorted(c) && a.usage(0).used == c.usage(0).used);
    // update, remove and remove_context give what apply gives
    auto u = a.prepare(op(U, "s", "k", "v2", 800, 7), 10);
    CHECK(u.status == rs::Status::ok && u.version == 2 && u.items[0].incarnation == p.items[0].incarnation);
    rs::Hold hu; CHECK(b.accept(rs::Op::update, u.items[0], 10, hu) == rs::Status::ok);
    rs::Item wrong = u.items[0]; wrong.version = 5; rs::Hold hw;
    CHECK(b.accept(rs::Op::update, wrong, 10, hw) == rs::Status::conflict && hw.bytes == 0);
    a.release(u.hold); b.release(hu);
    CHECK(a.read("s", "k", 10).value == "v1" && a.usage(0).used == c.usage(0).used);   // an abort leaves no trace
    // a touch on the peer newer than the proposal does not refuse it
    b.apply(op(T, "s", "", "", 700, 50), 10);
    auto n = a.prepare(op(C, "s", "k2", "x", 900, 20), 10); rs::Hold hn;
    CHECK(b.accept(rs::Op::create, n.items[0], 10, hn) == rs::Status::ok);
    CHECK(b.commit(n.items[0], hn, 10) == rs::Status::ok && b.read("s", "k2", 10).expires == 700);
    // verdicts
    rs::Hold h;
    CHECK(b.accept(rs::Op::create, p.items[0], 10, h) == rs::Status::exists);
    CHECK(a.prepare(op(D, "s", "nokey", "", 0, 30), 10).status == rs::Status::missing);
    // a hold keeps other writers out of the bytes, and a delete in a full class still fits
    rs::Store f(cfg()); int made = 0;
    while (f.apply(op(C, "B", "k" + std::to_string(made), std::string(64, 'v'), 500, 100 + made), 10) == rs::Status::ok) ++made;
    auto d = f.prepare(op(D, "B", "k0", "", 0, 900), 10);
    CHECK(d.status == rs::Status::ok && d.hold.bytes == 0 && f.commit(d.items[0], d.hold, 10) == rs::Status::ok);
    auto big = f.prepare(op(C, "B", "new", std::string(64, 'v'), 500, 901), 10);
    CHECK(big.status == rs::Status::ok);
    CHECK(f.apply(op(C, "B", "other", std::string(64, 'v'), 500, 902), 10) == rs::Status::no_room);   // the hold has the bytes
    f.release(big.hold);
    CHECK(f.apply(op(C, "B", "other", std::string(64, 'v'), 500, 903), 10) == rs::Status::ok);
    // a held write commits when the class has no room beyond its hold, on the origin and on a peer
    rs::Store g(cfg()), g2(cfg()); const std::string last = "k" + std::to_string(made - 1);
    for (int i = 0; i + 1 < made; ++i) for (rs::Store* s : {&g, &g2})
        CHECK(s->apply(op(C, "B", "k" + std::to_string(i), std::string(64, 'v'), 500, 100 + i), 10) == rs::Status::ok);
    auto fin = g.prepare(op(C, "B", last, std::string(64, 'v'), 500, 950), 10); rs::Hold hf;
    CHECK(fin.status == rs::Status::ok && fin.hold.bytes > 0);                           // takes the last room
    CHECK(g.apply(op(C, "B", "other", std::string(64, 'v'), 500, 951), 10) == rs::Status::no_room);
    CHECK(g2.accept(rs::Op::create, fin.items[0], 10, hf) == rs::Status::ok);
    CHECK(g.commit(fin.items[0], fin.hold, 10) == rs::Status::ok && g2.commit(fin.items[0], hf, 10) == rs::Status::ok);
    for (rs::Store* s : {&g, &g2})
        CHECK(s->usage(1).used <= s->usage(1).limit && s->usage(1).held == 0 && s->read("B", last, 10).status == rs::Status::ok);
    // touch: stored or not
    bool stored = true;
    CHECK(a.apply(op(T, "none", "", "", 900, 60), 10, nullptr, &stored) == rs::Status::ok && !stored && !a.touch_of("none"));
    CHECK(a.apply(op(T, "s", "", "", 600, 61), 10, nullptr, &stored) == rs::Status::ok && stored);
    CHECK(a.touch_of("s") && a.touch_of("s")->expires == 600 && a.touch_of("s")->kind == rs::Item::touch);
}

// What prepare returns for each kind is the item apply would store.
void prepared_items() {
    rs::Store a(roomy()), c(roomy());
    for (rs::Store* s : {&a, &c}) {
        CHECK(s->apply(op(C, "s", "k", "v1", 900, 5), 10) == ok);
        CHECK(s->apply(op(C, "s", "j", "w", 950, 6), 10) == ok);
        CHECK(s->apply(op(C, "t", "k", "v", 900, 7), 10) == ok);
    }
    // remove: a tombstone kept past the expiry it covers
    auto d = a.prepare(op(D, "s", "j", "", 0, 20), 10);
    CHECK(d.status == ok && d.items.size() == 1 && d.version == 0 && d.hold.bytes == 0);
    CHECK(d.items[0].kind == rs::Item::tombstone && d.items[0].keep_until == 955);
    CHECK(a.read("s", "j", 10).status == ok);  // still there until the commit
    CHECK(a.commit(d.items[0], d.hold, 10) == ok && c.apply(op(D, "s", "j", "", 0, 20), 10) == ok);
    CHECK(sorted(a) == sorted(c) && a.usage(0).used == c.usage(0).used);
    // update: the next version of the same incarnation
    auto u = a.prepare(op(U, "s", "k", "longer value", 800, 21), 10);
    CHECK(u.status == ok && u.items[0].kind == rs::Item::record && u.items[0].version == 2);
    CHECK(u.hold.bytes == 10 && a.usage(0).held == 10);  // only what the value grows by
    CHECK(a.commit(u.items[0], u.hold, 10) == ok && c.apply(op(U, "s", "k", "longer value", 800, 21), 10) == ok);
    CHECK(sorted(a) == sorted(c) && a.usage(0).used == c.usage(0).used && a.usage(0).held == 0);
    // an update that names the wrong version is refused as apply refuses it
    rs::Op versioned = op(U, "s", "k", "x", 800, 22);
    versioned.expected_version = 1;
    CHECK(a.prepare(versioned, 10).status == conflict && a.usage(0).held == 0);
    // remove_context: one context tombstone kept past everything it covers
    auto x = a.prepare(op(X, "s", "", "", 0, 30), 10);
    CHECK(x.status == ok && x.items.size() == 1 && x.items[0].kind == rs::Item::context_tombstone);
    CHECK(x.items[0].keep_until == 955 && x.hold.bytes == 0);  // the tombstone of "j" was kept until then
    CHECK(a.commit(x.items[0], x.hold, 10) == ok && c.apply(op(X, "s", "", "", 0, 30), 10) == ok);
    CHECK(sorted(a) == sorted(c) && a.usage(0).used == c.usage(0).used);
    // on a context that holds nothing the tombstone is new bytes
    auto e = a.prepare(op(X, "empty", "", "", 0, 31), 10);
    CHECK(e.status == ok && e.hold.bytes == rs::touch_cost(5) && e.items[0].keep_until == 110);
    CHECK(a.commit(e.items[0], e.hold, 10) == ok && c.apply(op(X, "empty", "", "", 0, 31), 10) == ok);
    CHECK(sorted(a) == sorted(c) && a.usage(0).used == c.usage(0).used && a.usage(0).held == 0);
    // a create that has already expired stores nothing and holds nothing
    auto gone = a.prepare(op(C, "t", "new", "v", 10, 32), 10);
    CHECK(gone.status == ok && gone.items.empty() && gone.hold.bytes == 0 && gone.version == 0);
    // a stale stamp, a touch and malformed input are invalid, and nothing is held
    rs::Store fresh(roomy());
    CHECK(fresh.apply(op(C, "t", "k", "v", 900, 7), 10) == ok);
    CHECK(fresh.prepare(op(U, "t", "k", "v", 900, 7), 10).status == invalid);
    CHECK(fresh.prepare(op(T, "t", "", "", 900, 8), 10).status == invalid);
    CHECK(fresh.prepare(op(C, "", "k", "v", 900, 8), 10).status == invalid);
    CHECK(fresh.prepare(op(C, "t", "big", std::string(2000, 'v'), 900, 8), 10).status == rs::Status::too_large);
    CHECK(fresh.prepare(op(C, "t", "k", "v", 900, 8), 10).status == rs::Status::exists);
    CHECK(fresh.usage(0).held == 0 && fresh.usage(0).used == rs::record_cost(1, 1, 1));
    // prepare leaves no husk where apply would
    rs::Store h(roomy());
    CHECK(h.apply(op(C, "s", "k", "v", 20, 5), 10) == ok);
    const auto before = sorted(h);
    CHECK(h.prepare(op(U, "s", "k", "w", 900, 6), 30).status == missing && sorted(h) == before);
    CHECK(h.prepare(op(C, "s", "k", "w", 25, 6), 30).status == ok && sorted(h) == before);
}

void verdicts() {
    rs::Store a(roomy()), b(roomy());
    rs::Hold h;
    auto p = a.prepare(op(C, "s", "k", "v", 900, 5), 10);
    CHECK(p.status == ok);
    // the item's kind must be the one the operation stores
    CHECK(b.accept(D, p.items[0], 10, h) == invalid && b.accept(X, p.items[0], 10, h) == invalid);
    CHECK(b.accept(T, p.items[0], 10, h) == invalid);
    CHECK(b.accept(static_cast<rs::Op::Kind>(9), p.items[0], 10, h) == invalid && h.bytes == 0);
    // and it must be an item merge would take: a stamp past the tolerance is not
    rs::Item late = p.items[0];
    late.stamp = late.incarnation = rs::Stamp{16000, 0, 1};
    CHECK(b.accept(C, late, 10, h) == invalid && b.usage(0).held == 0);
    late.stamp = late.incarnation = rs::Stamp{15999, 0, 1};
    CHECK(b.accept(C, late, 10, h) == ok && h.bytes == rs::record_cost(1, 1, 1));
    // a hold handed in is given back before the new one is taken
    CHECK(b.accept(C, late, 10, h) == ok && b.usage(0).held == h.bytes && b.usage(0).used == h.bytes);
    b.release(h);
    b.release(h);  // nothing left to give back
    CHECK(b.usage(0).held == 0 && b.usage(0).used == 0 && b.merge_invalid() == 0);
    a.release(p.hold);

    // create against a tombstone, a context tombstone, a husk and an expired record
    CHECK(b.apply(op(C, "s", "k", "old", 900, 40), 10) == ok && b.apply(op(D, "s", "k", "", 0, 50), 10) == ok);
    CHECK(b.apply(op(C, "x", "k", "old", 900, 40), 10) == ok && b.apply(op(X, "x", "", "", 0, 50), 10) == ok);
    const auto create = [&](const char* context, uint64_t stamp_ms, int64_t now) {
        rs::Store origin(roomy());
        auto made = origin.prepare(op(C, context, "k", "new", 900, stamp_ms), now);
        CHECK(made.status == ok);
        origin.release(made.hold);
        return made.items[0];
    };
    CHECK(b.accept(C, create("s", 45, 10), 10, h) == conflict && b.accept(C, create("s", 50, 10), 10, h) == conflict);
    CHECK(b.accept(C, create("x", 45, 10), 10, h) == conflict && b.accept(C, create("x", 50, 10), 10, h) == conflict);
    CHECK(h.bytes == 0 && b.usage(0).held == 0);
    CHECK(b.accept(C, create("s", 51, 10), 10, h) == ok && b.commit(create("s", 51, 10), h, 10) == ok);
    CHECK(b.accept(C, create("x", 51, 10), 10, h) == ok && b.commit(create("x", 51, 10), h, 10) == ok);
    CHECK(b.read("s", "k", 10).value == "new" && b.read("x", "k", 10).value == "new");
    // an expired record that is still held, and then its husk
    CHECK(b.apply(op(C, "e", "k", "old", 20, 60), 10) == ok);
    CHECK(b.accept(C, create("e", 61, 10), 10, h) == rs::Status::exists);
    CHECK(b.accept(C, create("e", 59, 25), 25, h) == conflict && b.accept(C, create("e", 60, 25), 25, h) == conflict);
    CHECK(b.accept(C, create("e", 61, 25), 25, h) == ok && h.bytes == 0);  // the same size: it takes the old one's bytes
    b.release(h);
    b.sweep(25);
    CHECK(b.accept(C, create("e", 59, 25), 25, h) == conflict && b.accept(C, create("e", 60, 25), 25, h) == conflict);
    CHECK(b.accept(C, create("e", 61, 25), 25, h) == ok);
    CHECK(h.bytes == rs::record_cost(1, 1, 3) - rs::tombstone_cost(1, 1));  // the husk gives its place
    CHECK(b.commit(create("e", 61, 25), h, 25) == ok && b.read("e", "k", 25).value == "new");
    // once the husk's keep_until has passed it covers nothing
    CHECK(b.apply(op(C, "p", "k", "old", 20, 70), 10) == ok);
    b.sweep(25);
    CHECK(b.accept(C, create("p", 69, 125), 125, h) == ok);
    b.release(h);

    // update: the held record must be the version before, of the same incarnation
    rs::Store o(roomy()), q(roomy());
    for (rs::Store* s : {&o, &q}) CHECK(s->apply(op(C, "s", "k", "v1", 900, 5), 10) == ok);
    CHECK(o.apply(op(C, "s", "only", "v1", 900, 6), 10) == ok);
    auto absent = o.prepare(op(U, "s", "only", "v2", 900, 8), 10);
    CHECK(absent.status == ok && q.accept(U, absent.items[0], 10, h) == missing && h.bytes == 0);
    o.release(absent.hold);
    auto next = o.prepare(op(U, "s", "k", "v2", 900, 9), 10);
    CHECK(next.status == ok && q.accept(C, next.items[0], 10, h) == rs::Status::exists);
    CHECK(q.accept(U, next.items[0], 10, h) == ok);
    q.release(h);
    CHECK(q.apply(op(U, "s", "k", "other", 900, 10), 10) == ok);  // the peer moved on first
    CHECK(q.accept(U, next.items[0], 10, h) == conflict);
    rs::Store r(roomy());
    CHECK(r.apply(op(C, "s", "k", "v1", 900, 4), 10) == ok);  // another incarnation of the key
    CHECK(r.accept(U, next.items[0], 10, h) == conflict);
    CHECK(q.accept(U, next.items[0], 950, h) == missing);  // expired here
    o.release(next.hold);

    // remove: a live record of an incarnation the tombstone covers
    auto gone = o.prepare(op(D, "s", "k", "", 0, 45), 10);
    CHECK(gone.status == ok && gone.items[0].kind == rs::Item::tombstone);
    CHECK(q.accept(U, gone.items[0], 10, h) == invalid && q.accept(C, gone.items[0], 10, h) == invalid);
    rs::Store later(roomy()), none(roomy());
    CHECK(later.apply(op(C, "s", "k", "v", 900, 48), 10) == ok);
    CHECK(later.accept(D, gone.items[0], 10, h) == conflict && none.accept(D, gone.items[0], 10, h) == missing);
    CHECK(q.accept(D, gone.items[0], 950, h) == missing);
    CHECK(q.accept(D, gone.items[0], 10, h) == ok && h.bytes == 0);
    CHECK(q.commit(gone.items[0], h, 10) == ok && o.commit(gone.items[0], gone.hold, 10) == ok);
    CHECK(q.read("s", "k", 10).status == missing && o.read("s", "k", 10).status == missing);

    // remove_context passes whatever the store holds
    auto all = o.prepare(op(X, "s", "", "", 0, 47), 10);
    CHECK(all.status == ok && none.accept(D, all.items[0], 10, h) == invalid);
    CHECK(none.accept(X, all.items[0], 10, h) == ok && h.bytes == rs::touch_cost(1) && none.usage(0).held == h.bytes);
    CHECK(none.commit(all.items[0], h, 10) == ok && none.usage(0).held == 0);
    CHECK(later.accept(X, all.items[0], 10, h) == ok && later.commit(all.items[0], h, 10) == ok);
    CHECK(later.read("s", "k", 10).status == ok);  // a later incarnation is not covered
    CHECK(o.commit(all.items[0], all.hold, 10) == ok && sorted(o) == sorted(none));
}

// The bytes of a hold when the class is full, and what is counted.
void room() {
    rs::Store f(cfg()), origin(cfg());
    for (int i = 0; i < 2; ++i)
        CHECK(f.apply(op(C, "B", "k" + std::to_string(i), std::string(64, 'v'), 500, 100 + i), 10) == ok);
    const uint64_t used = f.usage(1).used;
    CHECK(f.prepare(op(C, "B", "k2", std::string(64, 'v'), 500, 200), 10).status == no_room);
    CHECK(f.usage(1).refused == 1 && f.usage(1).held == 0 && f.usage(1).used == used);
    auto p = origin.prepare(op(C, "B", "k2", std::string(64, 'v'), 500, 200), 10);
    rs::Hold h;
    CHECK(p.status == ok && f.accept(C, p.items[0], 10, h) == no_room && h.bytes == 0);
    CHECK(f.usage(1).refused == 2 && f.usage(1).held == 0 && f.usage(1).used == used);
    CHECK(f.merge_refused() == 0);  // nothing was merged
    origin.release(p.hold);
    CHECK(origin.usage(1).used == 0 && origin.usage(1).held == 0);

    // commit gives the hold back whatever becomes of the item
    auto q = origin.prepare(op(C, "B", "k", "v", 500, 201), 10);
    CHECK(q.status == ok && origin.usage(1).held == q.hold.bytes && q.hold.cls == 1);
    rs::Item bad = q.items[0];
    bad.version = 0;
    CHECK(origin.commit(bad, q.hold, 10) == invalid && q.hold.bytes == 0);
    CHECK(origin.usage(1).used == 0 && origin.usage(1).held == 0 && origin.merge_invalid() == 1);
    // also when the item belongs to another class than the hold
    q = origin.prepare(op(C, "B", "k", "v", 500, 202), 10);
    rs::Item elsewhere = q.items[0];
    elsewhere.context = "s";
    CHECK(origin.commit(elsewhere, q.hold, 10) == ok && q.hold.bytes == 0);
    CHECK(origin.usage(1).used == 0 && origin.usage(1).held == 0);
    CHECK(origin.usage(0).used == rs::record_cost(1, 1, 1) && origin.usage(0).held == 0);
    // and when what the item would store has passed
    rs::Hold stray{1, 0};
    auto x = origin.prepare(op(X, "B", "", "", 0, 203), 10);
    CHECK(x.status == ok && x.hold.bytes == rs::touch_cost(1));
    CHECK(origin.commit(x.items[0], x.hold, 500) == ok && origin.usage(1).used == 0 && origin.usage(1).held == 0);
    origin.release(stray);
    CHECK(origin.usage(1).used == 0);

    // A hold is what the write adds to what it replaces. When that has shrunk
    // by the commit and the difference no longer fits, the commit is refused
    // and the hold is still given back.
    rs::Store s(cfg());
    CHECK(s.apply(op(C, "B", "k0", std::string(64, 'v'), 20, 100), 10) == ok);
    auto late = s.prepare(op(C, "B", "k0", std::string(64, 'w'), 500, 950), 30);  // over the expired record
    CHECK(late.status == ok && late.hold.bytes == 0);
    s.sweep(30);  // the record leaves its husk, and others take the room
    CHECK(s.apply(op(C, "B", "k1", std::string(64, 'v'), 500, 951), 30) == ok);
    CHECK(s.apply(op(C, "B", "kk", std::string(63, 'v'), 500, 952), 30) == ok);
    const uint64_t full = s.usage(1).used;
    CHECK(s.commit(late.items[0], late.hold, 30) == no_room && late.hold.bytes == 0);
    CHECK(s.usage(1).used == full && s.usage(1).held == 0 && s.merge_refused() == 1 && s.usage(1).refused == 1);
    CHECK(s.read("B", "k0", 30).status == missing);

    // A husk whose keep_until has passed and that no sweep has removed is not
    // counted in a prepared record's favour, as it is not in a merged one's:
    // until the sweep, prepare may refuse what apply finds room for.
    rs::Store unswept(cfg()), swept(cfg());
    for (rs::Store* t : {&unswept, &swept}) {
        CHECK(t->apply(op(C, "B", "k0", std::string(64, 'v'), 20, 100), 10) == ok);
        t->sweep(30);  // the husk is kept until 130
        CHECK(t->apply(op(C, "B", "k1", std::string(64, 'v'), 500, 200), 30) == ok);
        CHECK(t->apply(op(C, "B", "t", "", 500, 201), 30) == ok && t->apply(op(D, "B", "t", "", 0, 202), 30) == ok);
        CHECK(t->usage(1).limit - t->usage(1).used == 205);
    }
    const rs::Op again = op(C, "B", "k0", std::string(64, 'w'), 500, 300);
    CHECK(unswept.prepare(again, 130).status == no_room && unswept.usage(1).held == 0);
    CHECK(unswept.apply(again, 130) == ok);
    swept.sweep(130);
    auto fits = swept.prepare(again, 130);
    CHECK(fits.status == ok && fits.hold.bytes == rs::record_cost(1, 2, 64));
    CHECK(swept.commit(fits.items[0], fits.hold, 130) == ok && sorted(swept) == sorted(unswept));
}

uint64_t failing_seed = 0;
#define SEEDED(expr) \
    do { \
        if (!(expr)) { \
            std::fprintf(stderr, "seed %llu\n", static_cast<unsigned long long>(failing_seed)); \
            CHECK(false); \
        } \
    } while (false)

bool same_usage(const rs::Store& a, const rs::Store& b) {
    const rs::ClassUsage x = a.usage(0), y = b.usage(0);
    return x.used == y.used && x.records == y.records && x.tombstones == y.tombstones;
}

// What the default class must be charged for the items the store holds.
uint64_t charged(const rs::Store& s) {
    uint64_t used = 0;
    std::set<std::string> with_records, touched;
    for (const rs::Item& i : items(s)) {
        if (i.kind == rs::Item::record) {
            used += rs::record_cost(i.context.size(), i.key.size(), i.value.size());
            with_records.insert(i.context);
        } else if (i.kind == rs::Item::husk || i.kind == rs::Item::tombstone) {
            used += rs::tombstone_cost(i.context.size(), i.key.size());
        } else if (i.kind == rs::Item::context_tombstone) {
            used += rs::touch_cost(i.context.size());
        } else {
            touched.insert(i.context);
        }
    }
    for (const std::string& context : touched)
        if (with_records.count(context) == 0) used += rs::touch_cost(context.size());
    return used;
}

// Three stores take the same generated operations: one applies each, one
// prepares and commits it, and one accepts and commits the prepared item as a
// peer would. They must agree after every step, a hold must be exactly what
// the commit then adds, and an operation that is given up must leave nothing.
void lockstep(uint64_t seed, bool tight) {
    failing_seed = seed;
    constexpr int64_t now = 10;
    Generator g(seed);
    rs::Config config = roomy();
    if (tight) config.classes[0].bytes = 1500;
    rs::Store applied(config), origin(config), peer(config);
    rs::Clock clock(1);
    uint64_t wall = 1000;
    for (int n = 0; n < 300; ++n) {
        wall += g.below(4);
        rs::Op o;
        o.context = "c" + std::to_string(g.below(3));
        const std::string key = "k" + std::to_string(g.below(3));
        const uint64_t pick = g.below(100);
        o.stamp = clock.next(wall);
        o.kind = pick < 40 ? C : pick < 60 ? U : pick < 75 ? D : pick < 90 ? T : X;
        if (o.kind == U && g.below(2) == 0) o.expected_version = applied.read(o.context, key, now).version;
        if (o.kind == C || o.kind == U) o.value = "v" + std::to_string(n) + std::string(g.below(60), 'p');
        if (o.kind == C || o.kind == U || o.kind == T) o.expires = 900 + static_cast<int64_t>(g.below(100));
        if (o.kind == C || o.kind == U || o.kind == D) o.key = key;

        if (o.kind == T) {
            bool stored[3] = {true, true, true};
            size_t at = 0;
            for (rs::Store* s : {&applied, &origin, &peer}) {
                SEEDED(s->apply(o, now, nullptr, &stored[at]) == ok);
                const auto held = s->touch_of(o.context);
                SEEDED(stored[at] == (held && held->stamp == o.stamp));
                if (stored[at]) SEEDED(held->expires == o.expires && held->context == o.context);
                ++at;
            }
            SEEDED(stored[0] == stored[1] && stored[0] == stored[2]);
            continue;
        }

        const bool give_up = g.below(5) == 0;
        const auto before = sorted(origin);
        const uint64_t used = origin.usage(0).used, refused = origin.usage(0).refused;
        int32_t version = 0;
        const rs::Status expected = give_up ? applied.check(o, now) : applied.apply(o, now, &version);
        rs::Prepared p = origin.prepare(o, now);
        SEEDED(p.status == expected);
        SEEDED(sorted(origin) == before);
        SEEDED(origin.usage(0).held == p.hold.bytes && origin.usage(0).used == used + p.hold.bytes);
        SEEDED(origin.usage(0).refused == refused + (expected == no_room ? 1 : 0));
        if (p.status != ok) {
            SEEDED(p.items.empty() && p.hold.bytes == 0);
            continue;
        }
        SEEDED(p.items.size() == 1 && p.version == (o.kind == C || o.kind == U ? p.items[0].version : 0));
        rs::Hold h;
        SEEDED(peer.accept(o.kind, p.items[0], now, h) == ok && h.bytes == p.hold.bytes);
        SEEDED(peer.usage(0).held == h.bytes);
        if (give_up) {
            origin.release(p.hold);
            peer.release(h);
            SEEDED(sorted(origin) == before && origin.usage(0).used == used);
        } else {
            const uint64_t held = p.hold.bytes;
            SEEDED(origin.commit(p.items[0], p.hold, now) == ok && peer.commit(p.items[0], h, now) == ok);
            const uint64_t after = origin.usage(0).used;
            SEEDED(held == (after > used ? after - used : 0));
            if (o.kind == C || o.kind == U) SEEDED(p.version == version);
        }
        SEEDED(p.hold.bytes == 0 && h.bytes == 0 && origin.usage(0).held == 0 && peer.usage(0).held == 0);
        SEEDED(sorted(origin) == sorted(applied) && sorted(peer) == sorted(applied));
        SEEDED(same_usage(origin, applied) && same_usage(peer, applied));
        SEEDED(origin.usage(0).used <= origin.usage(0).limit);
        SEEDED(origin.usage(0).used == charged(origin) && peer.usage(0).used == charged(peer));
    }
    SEEDED(origin.records() == origin.usage(0).records + origin.usage(1).records);
}

// Two stores while time moves: operations, sweeps, and single items of the
// other store that arrive whenever, among them ones whose tombstone or husk
// here has passed and not been swept. A hold is taken for each arriving item
// and the item is committed out of it. A held item always commits, the hold
// is never less than what the commit adds, and it is more only for a record,
// by no more than what the passed entries in its way were charged. When the
// hold does not fit, merging the item does not fit either. Returns how many
// holds held bytes and how many were more than the commit added.
std::pair<size_t, size_t> held_commits(uint64_t seed) {
    failing_seed = seed;
    Generator g(seed);
    rs::Config config = roomy();
    config.contexts.clear();
    if (seed % 3 == 0) config.classes[0].bytes = 1500;
    config.sweep_grace = seed % 2 == 0 ? 0 : 10;
    rs::Store stores[2] = {rs::Store(config), rs::Store(config)};
    rs::Clock clocks[2] = {rs::Clock(1), rs::Clock(2)};
    int64_t now = 1000;
    uint64_t issued = 0;
    const auto wall = [&] { return static_cast<uint64_t>(now) * 1000 + issued++ % 900; };
    size_t with_bytes = 0, generous = 0;
    for (int n = 0; n < 400; ++n) {
        if (g.below(4) == 0) now += static_cast<int64_t>(g.below(40));
        const size_t at = g.below(2);
        rs::Store& s = stores[at];
        const uint64_t pick = g.below(100);
        if (pick < 45) {
            rs::Op o;
            o.context = "c" + std::to_string(g.below(3));
            o.stamp = clocks[at].next(wall());
            o.kind = pick < 20 ? C : pick < 28 ? U : pick < 34 ? D : pick < 41 ? T : X;
            if (o.kind == C || o.kind == U) o.value = "v" + std::to_string(n) + std::string(g.below(60), 'p');
            if (o.kind == C || o.kind == U || o.kind == T)
                o.expires = now + (g.below(3) == 0 ? 200 : static_cast<int64_t>(g.below(30)));
            if (o.kind == C || o.kind == U || o.kind == D) o.key = "k" + std::to_string(g.below(3));
            s.apply(o, now);
        } else if (pick < 55) {
            s.sweep(now, g.below(10) != 0);
        } else {
            const std::vector<rs::Item> theirs = items(stores[1 - at]);
            if (theirs.empty()) continue;
            const rs::Item& item = theirs[g.below(theirs.size())];
            const uint64_t before = s.usage(0).used, refused = s.merge_refused();
            rs::Hold h;
            if (rs::StoreTestAccess::hold(s, item, now, h) == no_room) {
                SEEDED(h.bytes == 0 && s.usage(0).held == 0 && s.usage(0).used == before);
                SEEDED(s.merge(item, now) == no_room);
            } else {
                const uint64_t held = h.bytes;
                SEEDED(s.usage(0).held == held && s.usage(0).used == before + held);
                SEEDED(s.commit(item, h, now) == ok && h.bytes == 0 && s.merge_refused() == refused);
                const uint64_t after = s.usage(0).used, added = after > before ? after - before : 0;
                SEEDED(held >= added);
                const uint64_t passed = rs::touch_cost(item.context.size()) +
                                        2 * rs::tombstone_cost(item.context.size(), item.key.size());
                if (item.kind == rs::Item::record) SEEDED(held - added <= passed);
                else SEEDED(held == added);
                if (held != 0) ++with_bytes;
                if (held != added) ++generous;
            }
            SEEDED(clocks[at].observe(item.stamp, wall(), UINT64_MAX));
            SEEDED(clocks[at].observe(item.incarnation, wall(), UINT64_MAX));
        }
        SEEDED(s.usage(0).held == 0 && s.usage(0).used == charged(s) && s.usage(0).used <= s.usage(0).limit);
    }
    return {with_bytes, generous};
}

// Writers that prepare and then commit or give up, a writer that applies and
// a reader that exports, all at once in a class too small for them. The class
// never reads over its limit, and when they are done no hold is left and the
// class is charged exactly what the store holds.
void threads() {
    rs::Store s(cfg());
    std::atomic<bool> over{false}, running{true};
    std::atomic<uint64_t> committed{0}, refused{0};
    const auto look = [&] {
        const rs::ClassUsage u = s.usage(0);
        if (u.used > u.limit) over = true;
    };
    const auto writer = [&](uint16_t node, bool prepares) {
        rs::Clock clock(node);
        Generator g(node);
        for (int n = 0; n < 4000; ++n) {
            rs::Op o;
            o.context = "c" + std::to_string(g.below(6));
            o.key = "k" + std::to_string(g.below(4));
            const uint64_t pick = g.below(10);
            o.kind = pick < 5 ? C : pick < 7 ? U : pick < 9 ? D : X;
            if (o.kind == X) o.key.clear();
            if (o.kind == C || o.kind == U) o.value = std::string(g.below(300), 'v');
            o.expires = 900;
            o.stamp = clock.next(1000 + static_cast<uint64_t>(n));
            if (!prepares) {
                s.apply(o, 10);
            } else {
                rs::Prepared p = s.prepare(o, 10);
                look();
                if (p.status == no_room) ++refused;
                if (p.status == ok && !p.items.empty()) {
                    if (g.below(4) == 0) {
                        s.release(p.hold);
                    } else {
                        const rs::Status status = s.commit(p.items[0], p.hold, 10);
                        CHECK(status == ok || status == no_room);
                        if (status == ok) ++committed;
                    }
                    CHECK(p.hold.bytes == 0);
                }
            }
            look();
        }
    };
    std::thread reader([&] {
        while (running) {
            for (const rs::Export what : {rs::Export::covers, rs::Export::records, rs::Export::touches}) {
                rs::Cursor cursor;
                while (!cursor.done) {
                    std::string packed;
                    const size_t count = s.export_some(cursor, what, 512, packed);
                    const std::vector<std::string> got = split(packed);
                    CHECK(got.size() == count);
                    for (const std::string& e : got) decoded(e);
                }
            }
            look();
        }
    });
    std::thread first(writer, uint16_t{1}, true), second(writer, uint16_t{2}, true), third(writer, uint16_t{3}, false);
    first.join();
    second.join();
    third.join();
    running = false;
    reader.join();
    CHECK(!over && committed > 0 && refused > 0);
    CHECK(s.usage(0).held == 0 && s.usage(0).used == charged(s) && s.usage(0).used <= s.usage(0).limit);
}

// One pass of export_some to its end, each call checked against its bound.
// Returns the encodings in the order they were reported.
std::vector<std::string> pass(const rs::Store& s, rs::Export what, size_t max_bytes, size_t largest) {
    std::vector<std::string> out;
    rs::Cursor cursor;
    for (int calls = 0; !cursor.done; ++calls) {
        SEEDED(calls < 100000);
        std::string packed = "kept";  // the export is appended to what is there
        const size_t count = s.export_some(cursor, what, max_bytes, packed);
        SEEDED(packed.compare(0, 4, "kept") == 0);
        packed.erase(0, 4);
        const std::vector<std::string> got = split(packed);
        SEEDED(got.size() == count);
        SEEDED(packed.size() <= std::max(max_bytes, 4 + largest));
        SEEDED(count <= 1 || packed.size() <= max_bytes);
        SEEDED(count > 0 || cursor.done);  // a call that is not the last makes progress
        out.insert(out.end(), got.begin(), got.end());
    }
    std::string more;
    SEEDED(s.export_some(cursor, what, max_bytes, more) == 0 && more.empty() && cursor.done);
    return out;
}

// One context's husks and touch through export_touch.
std::vector<std::string> touch_pass(const rs::Store& s, const std::string& context, size_t max_bytes) {
    std::vector<std::string> out;
    rs::Cursor cursor;
    cursor.context = context;
    for (int calls = 0; !cursor.done; ++calls) {
        SEEDED(calls < 100000);
        std::string packed;
        const size_t count = s.export_touch(cursor, max_bytes, packed);
        const std::vector<std::string> got = split(packed);
        SEEDED(got.size() == count && (count <= 1 || packed.size() <= max_bytes));
        SEEDED(count > 0 || cursor.done);
        out.insert(out.end(), got.begin(), got.end());
    }
    std::string more;
    SEEDED(s.export_touch(cursor, max_bytes, more) == 0 && more.empty());
    return out;
}

bool is_cover(const rs::Item& i) {
    return i.kind == rs::Item::context_tombstone || i.kind == rs::Item::tombstone || i.kind == rs::Item::husk;
}

// A store built from 300 generated operations, about half of them with short
// expiries. Time then moves past the short ones and every context is touched,
// which leaves the husks of the expired records beside the touch; on some
// seeds a sweep leaves husks in the contexts the touch did not reach as well.
// The export, in pieces of every size, must be the whole store in the order
// the receiver needs. Returns how many contexts held a husk and a touch.
size_t export_all(uint64_t seed) {
    failing_seed = seed;
    constexpr int64_t now = 10, later = 80;
    Generator g(seed);
    rs::Store s(roomy());
    rs::Clock clock(1);
    uint64_t wall = 1000;
    const auto expiry = [&] {
        return static_cast<int64_t>(g.below(2) == 0 ? 11 + g.below(70) : 900 + g.below(100));
    };
    for (int n = 0; n < 300; ++n) {
        wall += g.below(4);
        rs::Op o;
        o.context = "c" + std::to_string(g.below(4));
        const std::string key = "k" + std::to_string(g.below(3));
        const uint64_t pick = g.below(100);
        o.stamp = clock.next(wall);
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
        SEEDED(status == ok || status == rs::Status::exists || status == missing);
    }
    for (int context = 0; context < 4; ++context) {
        const std::string name = "c" + std::to_string(context);
        if (context % 2 == 0) {
            // A record that is live at later, so that the touch is stored
            // whatever the operations left of the context.
            wall += 1 + g.below(4);
            rs::Op o = op(C, name, "live", "v", 900, 0);
            o.stamp = clock.next(wall);
            SEEDED(s.apply(o, later) == ok);
        }
        wall += 1 + g.below(4);
        rs::Op o = op(T, name, "", "", 900 + static_cast<int64_t>(g.below(100)), 0);
        o.stamp = clock.next(wall);
        SEEDED(s.apply(o, later) == ok);
    }
    if (seed % 2 == 1) s.sweep(later);

    const std::vector<rs::Item> held = items(s);
    const std::vector<std::string> whole = sorted(s);
    size_t largest = 0;
    for (const std::string& e : whole) largest = std::max(largest, e.size());
    std::set<std::string> touched, husked;
    for (const rs::Item& i : held) {
        if (i.kind == rs::Item::touch) touched.insert(i.context);
        if (i.kind == rs::Item::husk) husked.insert(i.context);
    }
    // What a pass of touches must carry: every touch, and the husks beside it.
    std::vector<std::string> owed;
    std::map<std::string, std::vector<std::string>> owed_by_context;
    for (const rs::Item& i : held) {
        const bool wanted = i.kind == rs::Item::touch || (i.kind == rs::Item::husk && touched.count(i.context) != 0);
        if (wanted) owed.push_back(encoded(i));
        if (i.kind == rs::Item::touch || i.kind == rs::Item::husk) owed_by_context[i.context].push_back(encoded(i));
    }

    std::vector<std::string> reference[3];
    for (const size_t max_bytes : {size_t{1}, size_t{200}, size_t{4096}, size_t{1} << 20}) {
        const std::vector<std::string> covers = pass(s, rs::Export::covers, max_bytes, largest);
        const std::vector<std::string> records = pass(s, rs::Export::records, max_bytes, largest);
        const std::vector<std::string> touches = pass(s, rs::Export::touches, max_bytes, largest);
        std::vector<std::string> both = covers;
        both.insert(both.end(), records.begin(), records.end());
        SEEDED(sorted(both) == whole);
        // Covers first and no cover after a record; within a context no husk
        // after the touch; and the receiver ends with the same store.
        rs::Store fresh(roomy());
        bool record_seen = false;
        std::set<std::string> touch_seen;
        for (const std::string& e : both) {
            const rs::Item i = decoded(e);
            SEEDED(e == encoded(i));
            if (is_cover(i)) SEEDED(!record_seen);
            else record_seen = true;
            if (i.kind == rs::Item::husk) SEEDED(touch_seen.count(i.context) == 0);
            if (i.kind == rs::Item::touch) SEEDED(touch_seen.insert(i.context).second);
            SEEDED(fresh.merge(i, later) == ok);
        }
        for (const std::string& e : covers) SEEDED(is_cover(decoded(e)));
        for (const std::string& e : records) SEEDED(!is_cover(decoded(e)));
        SEEDED(sorted(fresh) == whole && fresh.usage(0).used == s.usage(0).used);
        // The pass of touches: exactly the touches and the husks of their
        // contexts, each context's husks before its touch.
        SEEDED(sorted(touches) == sorted(owed));
        touch_seen.clear();
        for (const std::string& e : touches) {
            const rs::Item i = decoded(e);
            SEEDED(i.kind == rs::Item::husk || i.kind == rs::Item::touch);
            if (i.kind == rs::Item::husk) SEEDED(touch_seen.count(i.context) == 0);
            else SEEDED(touch_seen.insert(i.context).second);
        }
        // The order does not depend on the size of the pieces.
        if (reference[0].empty() && reference[1].empty()) {
            reference[0] = covers;
            reference[1] = records;
            reference[2] = touches;
        }
        SEEDED(covers == reference[0] && records == reference[1] && touches == reference[2]);
        // Nor on how the store came to hold what it holds.
        SEEDED(pass(fresh, rs::Export::covers, max_bytes, largest) == covers);
        SEEDED(pass(fresh, rs::Export::records, max_bytes, largest) == records);
    }

    // One context at a time: its husks, keys ascending, and then its touch.
    size_t both_kinds = 0;
    for (int context = 0; context < 5; ++context) {  // the last one holds nothing
        const std::string name = "c" + std::to_string(context);
        const std::vector<std::string>& expected = owed_by_context[name];
        for (const size_t max_bytes : {size_t{1}, size_t{4096}}) {
            const std::vector<std::string> got = touch_pass(s, name, max_bytes);
            SEEDED(sorted(got) == sorted(expected));
            std::string previous;
            for (size_t at = 0; at < got.size(); ++at) {
                const rs::Item i = decoded(got[at]);
                SEEDED(i.context == name);
                if (i.kind == rs::Item::touch) {
                    SEEDED(at + 1 == got.size());
                } else {
                    SEEDED(i.kind == rs::Item::husk && previous < i.key);
                    previous = i.key;
                }
            }
        }
        if (touched.count(name) != 0 && husked.count(name) != 0) ++both_kinds;
        const auto touch = s.touch_of(name);
        SEEDED(touch.has_value() == (touched.count(name) != 0));
    }
    // A cursor that starts after a key reports only the husks after it.
    for (const auto& entry : owed_by_context) {
        rs::Cursor cursor;
        cursor.context = entry.first;
        cursor.key = "k0";
        std::string packed;
        s.export_touch(cursor, 1 << 20, packed);
        for (const std::string& e : split(packed)) {
            const rs::Item i = decoded(e);
            SEEDED(i.kind == rs::Item::touch || (i.kind == rs::Item::husk && i.key > "k0"));
        }
        SEEDED(cursor.done);
    }
    return both_kinds;
}

// The smallest items there are, 2000 of them: no call returns more than it
// was allowed, and together the calls return every record.
void smallest_items() {
    failing_seed = 0;
    rs::Config config = roomy();
    config.contexts.clear();  // every one-byte context in the roomy class
    rs::Store s(config);
    int made = 0;
    for (int context = 1; made < 2000; ++context)
        for (int key = 1; key <= 20 && made < 2000; ++key, ++made) {
            const std::string c(1, static_cast<char>(context)), k(1, static_cast<char>(key));
            CHECK(s.apply(op(C, c, k, "v", 900, 100 + static_cast<uint64_t>(made)), 10) == ok);
        }
    CHECK(s.records() == 2000);
    const size_t each = encoded(items(s)[0]).size();
    rs::Cursor cursor;
    size_t total = 0, calls = 0;
    std::vector<std::string> all;
    while (!cursor.done) {
        std::string packed;
        const size_t count = s.export_some(cursor, rs::Export::records, 65536, packed);
        CHECK(packed.size() <= 65536 && packed.size() == count * (4 + each));
        // A call stops only before the item that would pass the bound.
        if (!cursor.done) CHECK(packed.size() + 4 + each > 65536);
        for (std::string& e : split(packed)) all.push_back(std::move(e));
        total += count;
        ++calls;
    }
    const size_t fitting = 65536 / (4 + each);
    CHECK(total == 2000 && calls == (2000 + fitting - 1) / fitting);
    CHECK(sorted(all) == sorted(s));
    rs::Cursor covers;
    std::string none;
    CHECK(s.export_some(covers, rs::Export::covers, 65536, none) == 0 && covers.done && none.empty());
    rs::Cursor touches;
    CHECK(s.export_some(touches, rs::Export::touches, 65536, none) == 0 && touches.done && none.empty());
}

// Where an item is held: its place does not change when its content does.
std::string place(const rs::Item& i) {
    return std::string(1, static_cast<char>('0' + i.kind)) + '/' + i.context + '/' + i.key;
}

// Writes land behind and ahead of a cursor between two calls. Whatever was
// held before the first call and is still held at the end was reported
// exactly once, and nothing was reported twice.
void moving_cursor(rs::Export what, size_t stop_after) {
    failing_seed = stop_after;
    rs::Store s(roomy());
    uint64_t stamp = 100;
    for (int context = 0; context < 12; ++context)
        for (int key = 0; key < 6; ++key) {
            const std::string c = "c" + std::to_string(context), k = "k" + std::to_string(key);
            SEEDED(s.apply(op(C, c, k, "v", key < 2 ? 20 : 900, stamp++), 10) == ok);
            if (key == 2) SEEDED(s.apply(op(D, c, k, "", 0, stamp++), 10) == ok);
        }
    for (int context = 0; context < 12; context += 2) {
        const std::string c = "c" + std::to_string(context);
        SEEDED(s.apply(op(T, c, "", "", 900, stamp++), 30) == ok);  // leaves the husks of k0 and k1
    }
    const std::vector<std::string> before = sorted(s);

    rs::Cursor cursor;
    std::vector<std::string> reported;
    const auto call = [&] {
        std::string packed;
        s.export_some(cursor, what, 150, packed);
        for (std::string& e : split(packed)) reported.push_back(std::move(e));
    };
    for (size_t calls = 0; calls < stop_after && !cursor.done; ++calls) call();
    // In every context: new keys before and after the ones held, a record
    // updated, one removed, one created over its tombstone, and a context
    // removed whole.
    for (int context = 0; context < 12; ++context) {
        const std::string c = "c" + std::to_string(context);
        if (context == 5) {
            SEEDED(s.apply(op(X, c, "", "", 0, stamp++), 30) == ok);
            continue;
        }
        SEEDED(s.apply(op(C, c, "a", "new", 900, stamp++), 30) == ok);
        SEEDED(s.apply(op(C, c, "z", "new", 900, stamp++), 30) == ok);
        SEEDED(s.apply(op(U, c, "k3", "changed", 900, stamp++), 30) == ok);
        SEEDED(s.apply(op(D, c, "k4", "", 0, stamp++), 30) == ok);
        SEEDED(s.apply(op(C, c, "k2", "again", 900, stamp++), 30) == ok);
        SEEDED(s.apply(op(C, c, "k0", "again", 900, stamp++), 30) == ok);  // takes the husk's place where there was one
    }
    while (!cursor.done) call();

    const std::vector<std::string> after = sorted(s);
    std::vector<std::string> stayed;
    std::set_intersection(before.begin(), before.end(), after.begin(), after.end(), std::back_inserter(stayed));
    SEEDED(!stayed.empty());
    std::set<std::string> places, touched;
    for (const std::string& e : reported) SEEDED(places.insert(place(decoded(e))).second);
    for (const std::string& e : stayed)
        if (decoded(e).kind == rs::Item::touch) touched.insert(decoded(e).context);
    SEEDED(touched.size() == 6);
    for (const std::string& e : stayed) {
        const rs::Item i = decoded(e);
        const bool cover = is_cover(i);
        bool wanted = what == rs::Export::covers ? cover : !cover;
        if (what == rs::Export::touches)
            wanted = i.kind == rs::Item::touch || (i.kind == rs::Item::husk && touched.count(i.context) != 0);
        SEEDED(std::count(reported.begin(), reported.end(), e) == (wanted ? 1 : 0));
    }
}

}  // namespace

// Runs every test, or only the one named by the first argument.
int main(int argc, char** argv) {
    const std::string only = argc > 1 ? argv[1] : "";
    const std::pair<const char*, void (*)()> directed[] = {
        {"holds", holds},
        {"prepared_items", prepared_items},
        {"verdicts", verdicts},
        {"room", room},
        {"smallest_items", smallest_items},
        {"threads", threads},
    };
    for (const auto& test : directed)
        if (only.empty() || only == test.first) test.second();
    if (only.empty() || only == "lockstep")
        for (uint64_t seed = 1; seed <= 100; ++seed) {
            lockstep(seed, false);
            lockstep(seed, true);
        }
    if (only.empty() || only == "held_commits") {
        size_t with_bytes = 0, generous = 0;
        for (uint64_t seed = 1; seed <= 200; ++seed) {
            const auto counted = held_commits(seed);
            with_bytes += counted.first;
            generous += counted.second;
        }
        std::printf("holds with bytes: %zu, of them more than the commit added: %zu\n", with_bytes, generous);
        std::fflush(stdout);
        CHECK(with_bytes >= 1000 && generous >= 1);
    }
    if (only.empty() || only == "export") {
        size_t both_kinds = 0;
        for (uint64_t seed = 1; seed <= 50; ++seed) both_kinds += export_all(seed);
        std::printf("contexts exported with husks beside a touch: %zu\n", both_kinds);
        std::fflush(stdout);
        // The order of husks and touch was put to the test.
        CHECK(both_kinds >= 50);
    }
    if (only.empty() || only == "moving_cursor")
        for (const rs::Export what : {rs::Export::covers, rs::Export::records, rs::Export::touches})
            for (size_t stop_after = 0; stop_after <= 60; ++stop_after) moving_cursor(what, stop_after);
    return 0;
}
