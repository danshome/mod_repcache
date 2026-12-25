// SPDX-License-Identifier: Apache-2.0
// The background send: local writes answered at once, batches, touches,
// sequence numbers, acknowledgements and deletion entries.
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rl_sim.hpp"
#include "rs_check.hpp"
#include "rs_wire.hpp"

namespace {

using rl::Cause;
using rl::Event;
using rl::State;

// The case to run, or every case when empty.
std::string only;
bool wanted(const char* name) { return only.empty() || only == name; }

// A record of the key in the context, as the node would have written it now.
std::string item_of(const Sim& sim, unsigned node, const std::string& ctx, const std::string& key) {
    rs::Item item;
    item.kind = rs::Item::record;
    item.context = ctx;
    item.key = key;
    item.value = "v";
    item.version = 1;
    item.stamp = rs::Stamp{sim.wall(node), 0, static_cast<uint16_t>(node)};
    item.incarnation = item.stamp;
    item.expires = static_cast<int64_t>(sim.wall(node) / 1000) + 600;
    std::string out;
    rs::encode(sim.spec(node).stores[0].config.binding, item, out);
    return out;
}

std::string write_frame(uint16_t store, uint64_t seq, const std::string& item) {
    rl::Msg m;
    m.type = rl::Type::write;
    m.store = store;
    m.seq = seq;
    m.items = {item};
    std::string out;
    rl::encode(m, out);
    return out;
}

std::string ack_frame(uint16_t store, uint64_t seq) {
    rl::Msg m;
    m.type = rl::Type::ack;
    m.store = store;
    m.seq = seq;
    std::string out;
    rl::encode(m, out);
    return out;
}

void answered_at_once() {
    if (wanted("burst")) {   // answered without waiting on the peer; on the peer within the send interval; one frame for a burst
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.hold_type(1, 2, rl::Type::write, true);
        CHECK(s.create(1, "c", "k", "v").result == rl::Result::ok && s.read(2, "c", "k").result == rl::Result::missing);
        s.hold_type(1, 2, rl::Type::write, false); s.run(100 + 2); CHECK(s.read(2, "c", "k").value == "v" && s.read(2, "c", "k").version == 1);
        uint64_t before = s.frames(1, 2, rl::Type::write);
        for (int i = 0; i < 10; ++i) { s.create(1, "c", "b" + std::to_string(i), "v"); s.run(5); }
        s.run(100); CHECK(s.frames(1, 2, rl::Type::write) == before + 1);
    }
    if (wanted("same_key")) {   // the same new key on both at once: both accept, and both end with the record of the higher stamp
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        CHECK(s.create(1, "c", "k", "one").result == rl::Result::ok && s.create(2, "c", "k", "two").result == rl::Result::ok);
        CHECK(s.settle() && s.read(1, "c", "k").value == s.read(2, "c", "k").value && same(s, 1, 2));
    }
}

void batches() {
    if (wanted("max_items")) {   // a batch is sealed at 65535 items, the most a write frame counts, whatever room the chunk size leaves
        SimOptions o; o.chunk_bytes = 8u << 20;
        o.stores[0].config.budget = uint64_t{64} << 20; o.stores[0].link_allowance = uint64_t{64} << 20;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        const size_t before = s.frames(1, 2, rl::Type::write);
        for (int i = 0; i < 65536; ++i) CHECK(s.create(1, "c", std::to_string(i), "v").result == rl::Result::ok);
        CHECK(s.settle() && s.frames(1, 2, rl::Type::write) == before + 2 && s.store(2).records() == 65536);
    }
}

void deletes() {
    if (wanted("delete_acked")) {   // a delete is kept before it is answered, goes out at once, and is forgotten when acknowledged
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        uint64_t before = s.frames(1, 2, rl::Type::write);
        CHECK(s.remove(1, "c", "k").result == rl::Result::ok && s.calls(1).back() == "answer" && s.calls(1).end()[-2] == "keep");
        s.run(1); CHECK(s.frames(1, 2, rl::Type::write) == before + 1);
        CHECK(s.settle() && s.kept(1, 0) == 0 && last_of(s, 1, Event::deletes_acked).a == 1);
    }
    if (wanted("delete_missing")) {   // deleting a key that is not held keeps nothing
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        CHECK(s.remove(1, "c", "none").result == rl::Result::missing && s.kept(1, 0) == 0 && s.calls(1).back() == "answer" && s.calls(1).size() == 1);
    }
    if (wanted("delete_unsaved")) {   // a delete that cannot be kept is refused and the record stays
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle()); s.fail_deletes(1, true);
        CHECK(s.remove(1, "c", "k").result == rl::Result::no_room && s.count(1, Event::delete_unsaved) == 1);
        CHECK(s.settle() && s.read(1, "c", "k").value == "v" && s.read(2, "c", "k").value == "v");
    }
    if (wanted("one_member")) {   // one member: deletes keep nothing
        SimOptions o; o.nodes = 1; Sim s(1, o); s.start(1); CHECK(s.settle()); s.create(1, "c", "k", "v");
        CHECK(s.remove(1, "c", "k").result == rl::Result::ok && s.kept(1, 0) == 0);
    }
    if (wanted("alone_context")) {   // two members and alone: a context delete is kept too, and forgotten at the first merge
        Sim s(1, {}); s.start(1); s.run(31000); CHECK(s.state(1) == State::serving);
        s.create(1, "c", "k", "v");
        CHECK(s.remove_context(1, "c").result == rl::Result::ok && s.kept(1, 0) == 1 && s.calls(1).end()[-2] == "keep");
        s.start(2); CHECK(s.settle() && s.kept(1, 0) == 0 && last_of(s, 1, Event::deletes_acked).a == 1);
    }
    if (wanted("one_ack_many")) {   // one ack that covers several carried deletes drops them at once: one deletes_acked, one drop
        for (int n : {2, 3}) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
            for (int i = 0; i < n; ++i) s.create(1, "c", "k" + std::to_string(i), "v");
            CHECK(s.settle());
            const unsigned acked = s.count(1, Event::deletes_acked);
            const size_t drops = std::count(s.calls(1).begin(), s.calls(1).end(), std::string("drop"));
            s.hold_type(2, 1, rl::Type::ack, true);   // the peer's own acks wait
            for (int i = 0; i < n; ++i) CHECK(s.remove(1, "c", "k" + std::to_string(i)).result == rl::Result::ok);
            CHECK(s.run_until([&] { return s.read(2, "c", "k" + std::to_string(n - 1)).result == rl::Result::missing; }));
            CHECK(s.kept(1, 0) == static_cast<size_t>(n));
            // Every write the node sent on the link is one seq, from 1.
            s.inject(2, 1, ack_frame(0, s.frames(1, 2, rl::Type::write)));
            s.run(1);
            CHECK(s.kept(1, 0) == 0 && s.count(1, Event::deletes_acked) == acked + 1);
            CHECK(static_cast<size_t>(std::count(s.calls(1).begin(), s.calls(1).end(), std::string("drop"))) == drops + 1);
            CHECK(last_of(s, 1, Event::deletes_acked).a == static_cast<uint64_t>(n));
        }
    }
}

void crashes() {
    if (wanted("crash_unsent")) {   // linked, delete, crash before it is sent: after restart and merge it is gone on both
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.hold_type(1, 2, rl::Type::write, true); s.remove(1, "c", "k"); s.kill(1); s.hold_type(1, 2, rl::Type::write, false);
        CHECK(s.kept(1, 0) == 1); s.start(1); CHECK(s.settle());
        CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing && s.kept(1, 0) == 0);
    }
    if (wanted("crash_sent")) {   // the same after it was sent and before it was acknowledged, and after the acknowledgement
        for (bool acked : {false, true}) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
            if (!acked) s.hold_type(2, 1, rl::Type::ack, true);
            s.remove(1, "c", "k"); s.run(10);
            CHECK(s.read(2, "c", "k").result == rl::Result::missing && s.kept(1, 0) == (acked ? 0u : 1u));
            s.kill(1); s.hold_type(2, 1, rl::Type::ack, false); s.start(1); CHECK(s.settle());
            CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing && s.kept(1, 0) == 0);
        }
    }
    if (wanted("damaged")) {   // a damaged deletion file leaves the store Failed until it is removed
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.kill(1); s.damage_deletes(1); s.start(1); s.run(2000);
        CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::deletion_file && s.read(1, "c", "k").result == rl::Result::unavailable);
    }
    if (wanted("unusable")) {   // a kept delete that cannot be put back leaves the store Failed, and no entry is dropped
        // Kept tombstones for keys k0.., stamped at the node's wall clock
        // plus ahead_ms.
        const auto kept = [](Sim& s, unsigned count, uint64_t ahead_ms) {
            s.edit(1, [&s, count, ahead_ms](rl::NodeSpec& spec) {
                for (unsigned i = 0; i < count; ++i) {
                    rs::Item item;
                    item.kind = rs::Item::tombstone;
                    item.context = "c";
                    item.key = "k" + std::to_string(i);
                    item.stamp = rs::Stamp{s.wall(1) + ahead_ms, i, 1};
                    item.keep_until = static_cast<int64_t>(s.wall(1) / 1000) + 600;
                    spec.stores[0].kept_deletes.emplace_back(i + 1, item);
                }
            });
        };
        const auto dropped = [](const Sim& s) {
            for (const std::string& call : s.calls(1))
                if (call == "drop") return true;
            return false;
        };
        SimOptions tight; tight.stores[0].config.budget = 16384;
        {   // a few fit
            Sim s(1, tight); kept(s, 10, 0); s.start(1); s.start(2); CHECK(s.settle());
            CHECK(s.state(1) == State::serving && s.read(1, "c", "k3").result == rl::Result::missing);
        }
        {   // the clock is behind the stamp of a kept entry, as after a step
            // back: cause clock, not a damaged file, with the entry's id
            Sim s(1, {}); kept(s, 1, 3600 * 1000); s.start(1); s.start(2); s.run(2000);
            CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::clock && !dropped(s));
            CHECK(s.count(1, Event::kept_refused) == 1 && last_of(s, 1, Event::kept_refused).a == 1);
            CHECK(last_of(s, 1, Event::kept_refused).b == static_cast<uint64_t>(Cause::clock));
        }
        {   // more than the store has room for: the entries no longer fit
            // these settings, which is its own cause too
            Sim s(1, tight); kept(s, 1000, 0); s.start(1); s.start(2); s.run(2000);
            CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::deletion_setting && !dropped(s));
            CHECK(s.read(1, "c", "k3").result == rl::Result::unavailable);
            const Sim::Seen refused = last_of(s, 1, Event::kept_refused);
            CHECK(s.count(1, Event::kept_refused) == 1 && refused.a > 10 && refused.a <= 1000);
            CHECK(refused.b == static_cast<uint64_t>(Cause::deletion_setting));
        }
    }
}

void lies() {
    if (wanted("seq_skips")) {   // a sequence that skips, and an ack for a sequence never sent, drop the link and forget no entry
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.inject(2, 1, write_frame(0, /*seq*/ 99, item_of(s, 2, "c", "x"))); s.run(10); CHECK(last_down(s, 1) == Cause::bad_frame);
        CHECK(s.settle()); s.hold_type(2, 1, rl::Type::ack, true); s.remove(1, "c", "k"); s.run(10);
        s.inject(2, 1, ack_frame(0, 500)); s.run(10); CHECK(last_down(s, 1) == Cause::bad_frame && s.kept(1, 0) == 1);
    }
    if (wanted("seq_repeats")) {   // a sequence that repeats or goes back, and an ack below one already taken, do the same
        const auto dropped = [](void (*play)(Sim&)) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
            s.create(1, "c", "a", "v"); CHECK(s.settle()); s.create(1, "c", "b", "v"); CHECK(s.settle());
            s.create(2, "c", "x", "v"); CHECK(s.settle()); s.create(2, "c", "y", "v"); CHECK(s.settle());
            const unsigned downs_before = s.count(1, Event::link_down);
            play(s); s.run(10);
            return last_down(s, 1) == Cause::bad_frame && s.count(1, Event::link_down) == downs_before + 1;
        };
        CHECK(dropped([](Sim& s) { s.inject(2, 1, write_frame(0, 2, item_of(s, 2, "c", "z"))); }));   // 2 came already
        CHECK(dropped([](Sim& s) { s.inject(2, 1, write_frame(0, 1, item_of(s, 2, "c", "z"))); }));
        CHECK(dropped([](Sim& s) { s.inject(2, 1, ack_frame(0, 1)); }));                            // 2 was acknowledged
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "a", "v"); CHECK(s.settle());
        s.inject(2, 1, ack_frame(0, 1)); s.inject(2, 1, write_frame(0, 1, item_of(s, 2, "c", "z"))); s.run(10);   // a repeated ack is no lie
        CHECK(downs(s, 1, Cause::bad_frame) == 0 && s.count(1, Event::dropped_frame) == 0 && s.read(1, "c", "z").value == "v");
    }
}

void memory() {
    if (wanted("silent_peer")) {   // a peer that reads nothing: memory stays inside the allowance, and a round carries what could not wait
        // A budget of 4 MiB holds every write, so the link allowance (1 MiB) is what runs out. A write
        // is refused before it is made when its charge does not fit; a touch is made, and when what it
        // owes the peer does not fit, that is given up and a round carries it (cannot_queue).
        SimOptions o; o.stores[0].config.budget = uint64_t{4} << 20;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); s.stall(1, 2, true);
        const unsigned rounds = s.count(1, Event::exchange_begin);
        const auto fits = [&] { auto u = s.engine(1).link_usage(0); return u.fixed + u.used <= u.allowance; };
        for (int i = 0; i < 5000; ++i) { CHECK(s.create(1, "c" + std::to_string(i), "k", std::string(200, 'v')).result != rl::Result::unavailable);
                                         CHECK(fits()); s.run(1); }
        CHECK(s.engine(1).link_usage(0).refused > 0);   // the allowance ran out
        for (int i = 0; i < 200; ++i) { CHECK(s.touch(1, "c" + std::to_string(i), 600) == rl::Result::ok); CHECK(fits()); }
        s.stall(1, 2, false); CHECK(s.settle() && same(s, 1, 2));
        CHECK(s.count(1, Event::exchange_begin) > rounds);   // the overflow path ran: a round carried what was given up
        CHECK(s.read(2, "c0", "k").expires == s.read(1, "c0", "k").expires);
    }
}

// Short lifetimes, so that a record expires and is still held for its sweep
// grace within a test: a 15 s lifetime, a 6 s grace and 40 s husks, with
// timings that fit in half of those 40 s.
SimOptions short_lives() {
    SimOptions o;
    o.stores[0].config.tombstone_seconds = 40;
    o.stores[0].config.sweep_grace = 6;
    o.stores[0].config.max_lifetime = 15;
    o.timing.exchange_stall = 4000;
    o.timing.keepalive = 4000;
    o.timing.resume_wait = 2000;
    return o;
}

// Both nodes read the key alike: missing on both, or the same expiry.
bool agree(Sim& s, const std::string& key) {
    const rl::Read a = s.read(1, "c", key), b = s.read(2, "c", key);
    return a.result == b.result && (a.result != rl::Result::ok || (a.expires == b.expires && a.value == b.value));
}

void touches() {
    if (wanted("touches")) {   // many touches of one context in an interval: one touches frame, the peer has the latest expiry
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 1); uint64_t before = s.frames(1, 2, rl::Type::touches);
        for (int i = 0; i < 50; ++i) { s.touch(1, "c", 600 + i); s.run(1); }
        s.run(150); CHECK(s.frames(1, 2, rl::Type::touches) == before + 1 && s.read(2, "c", "k0").expires == s.read(1, "c", "k0").expires);
    }
    if (wanted("touch_expired")) {   // a touch after a record expired, within the sweep grace: the record stays missing on the peer too
        // The touch goes out on the link, or after a cut through the round
        // that follows, while the peer still holds the expired record.
        for (const bool round : {false, true}) {
            Sim s(1, short_lives()); s.start(1); s.start(2); CHECK(s.settle());
            CHECK(s.create(1, "c", "k", "v", 15).result == rl::Result::ok && s.create(1, "c", "other", "w", 15).result == rl::Result::ok);
            s.run(10000); CHECK(s.update(1, "c", "other", "w2", 0, 15).result == rl::Result::ok);   // the context keeps a live record
            s.run(6000); CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing);
            const uint64_t rounds = s.count(2, Event::exchange_end);
            if (round) s.cut(1, 2);
            CHECK(s.touch(1, "c", 15) == rl::Result::ok);
            if (round) { s.run(500); s.heal(1, 2); }
            CHECK(s.settle());
            CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing);
            CHECK(s.read(2, "c", "other").result == rl::Result::ok && agree(s, "other") && same(s, 1, 2));
            CHECK(round == (s.count(2, Event::exchange_end) > rounds));
        }
    }
    if (wanted("touch_husk_refused")) {   // a husk that cannot be queued holds back its touch: the reopened round carries both
        SimOptions o = short_lives();
        o.stores[0].config.budget = uint64_t{8} << 20;   // the link allowance is then 1 MiB
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        const std::string key(400, 'k');   // its husk costs more than the room left below, the touch less
        CHECK(s.create(1, "c", key, "v", 15).result == rl::Result::ok && s.create(1, "c", "other", "w", 15).result == rl::Result::ok);
        s.run(10000); CHECK(s.update(1, "c", "other", "w2", 0, 15).result == rl::Result::ok);
        s.run(6000); CHECK(s.settle() && s.read(2, "c", key).result == rl::Result::missing);
        const uint64_t touches = s.frames(1, 2, rl::Type::touches), rounds = s.count(2, Event::exchange_end);
        // With the link held, writes to another context fill the allowance
        // until less than 200 bytes are left, none of them refused.
        s.stall(1, 2, true);
        const auto left = [&] { const rl::LinkUsage u = s.engine(1).link_usage(0); return u.allowance - u.fixed - u.used; };
        for (int i = 0; left() > 9000; ++i) CHECK(s.create(1, "f", "b" + std::to_string(i), std::string(4000, 'v'), 15).result == rl::Result::ok);
        for (int i = 0; left() > 200; ++i) CHECK(s.create(1, "f", "s" + std::to_string(i), "v", 15).result == rl::Result::ok);
        CHECK(s.engine(1).link_usage(0).refused == 0 && left() > 20);
        CHECK(s.touch(1, "c", 15) == rl::Result::ok && s.engine(1).link_usage(0).refused == 1);
        s.stall(1, 2, false);
        // The peer never reads the record again, and no touches frame goes out.
        CHECK(!s.run_until([&] { return s.read(2, "c", key).result == rl::Result::ok; }, 3000));
        CHECK(s.settle() && s.count(2, Event::exchange_end) > rounds && s.frames(1, 2, rl::Type::touches) == touches);
        CHECK(s.read(1, "c", key).result == rl::Result::missing && s.read(2, "c", key).result == rl::Result::missing);
        CHECK(s.read(2, "c", "other").result == rl::Result::ok && agree(s, "other") && same(s, 1, 2));
    }
    if (wanted("touch_swept")) {   // the owner's sweep husked the record before the touch, the peer's has not: missing on both
        // The two nodes sweep at different phases: node 1 every second,
        // node 2 every 30 s.
        SimOptions o = short_lives();
        o.stores[0].config.max_lifetime = 30;
        Sim s(1, o);
        s.edit(1, [](rl::NodeSpec& n) { n.timing.sweep = 1000; });
        s.edit(2, [](rl::NodeSpec& n) { n.timing.sweep = 30000; });
        s.start(1); s.start(2); CHECK(s.settle());
        CHECK(s.create(1, "c", "k", "v", 15).result == rl::Result::ok && s.create(1, "c", "other", "w", 30).result == rl::Result::ok);
        const auto holds = [&](unsigned node, rs::Item::Kind kind) {
            bool found = false;
            s.store(node).for_each_item([&](const rs::Item& i) { found = found || (i.key == "k" && i.kind == kind); });
            return found;
        };
        s.run(23000); CHECK(holds(1, rs::Item::husk) && holds(2, rs::Item::record));   // past the grace: only node 1 has swept
        CHECK(s.touch(1, "c", 15) == rl::Result::ok && s.settle());
        CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing);
        CHECK(holds(2, rs::Item::husk) && s.read(2, "c", "other").result == rl::Result::ok && agree(s, "other") && same(s, 1, 2));
        CHECK(s.touch(1, "c", 15) == rl::Result::ok && s.settle() && s.read(2, "c", "k").result == rl::Result::missing);
    }
    if (wanted("touch_chain")) {   // two touches one after the other: a live record takes the latest on both, an expired one stays missing
        // The touches go out one at a time, or within one send interval, so
        // that only the latest of them is sent.
        for (const bool one_frame : {false, true}) {
            SimOptions o = short_lives();
            if (one_frame) o.timing.send_interval = 3900;
            const auto between = [&](Sim& s) {
                if (one_frame) s.run(3200); else { CHECK(s.settle()); s.run(3200); }
            };
            {   // both touches find the record live; at the second, only by the first
                Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
                CHECK(s.create(1, "c", "k", "v", 15).result == rl::Result::ok && s.settle());
                const uint64_t frames = s.frames(1, 2, rl::Type::touches);
                CHECK(s.update(1, "c", "k", "v2", 0, 2).result == rl::Result::ok);   // its own expiry is now close
                s.run(500); CHECK(s.touch(1, "c", 15) == rl::Result::ok);
                between(s); CHECK(s.touch(1, "c", 15) == rl::Result::ok);   // the record's own expiry has passed
                const int64_t latest = static_cast<int64_t>(s.wall(1) / 1000) + 15;
                CHECK(s.settle() && s.read(1, "c", "k").expires == latest && agree(s, "k") && same(s, 1, 2));
                CHECK(s.frames(1, 2, rl::Type::touches) == frames + (one_frame ? 1u : 2u));
            }
            {   // the first touch shortens the record, which has expired by the second
                Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
                CHECK(s.create(1, "c", "k", "v", 15).result == rl::Result::ok && s.create(1, "c", "other", "w", 15).result == rl::Result::ok);
                CHECK(s.settle());
                const uint64_t frames = s.frames(1, 2, rl::Type::touches);
                s.run(500); CHECK(s.touch(1, "c", 1) == rl::Result::ok);
                CHECK(s.update(1, "c", "other", "w2", 0, 15).result == rl::Result::ok);   // the context keeps a live record
                between(s); CHECK(s.read(1, "c", "k").result == rl::Result::missing);
                CHECK(s.touch(1, "c", 15) == rl::Result::ok);
                CHECK(s.settle());
                CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing);
                CHECK(s.read(2, "c", "other").result == rl::Result::ok && agree(s, "other") && same(s, 1, 2));
                CHECK(s.frames(1, 2, rl::Type::touches) == frames + (one_frame ? 1u : 2u));
            }
        }
    }
}

}  // namespace

// With no argument every case is run; with one, the case of that name.
int main(int argc, char** argv) {
    if (argc > 1) only = argv[1];
    answered_at_once();
    batches();
    deletes();
    crashes();
    lies();
    memory();
    touches();
    return 0;
}
