// SPDX-License-Identifier: Apache-2.0
// The background send: local writes answered at once, batches, touches,
// sequence numbers, acknowledgements and deletion entries.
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
        SimOptions small; small.stores[0].config.budget = 16384;
        {   // a few fit
            Sim s(1, small); kept(s, 10, 0); s.start(1); s.start(2); CHECK(s.settle());
            CHECK(s.state(1) == State::serving && s.read(1, "c", "k3").result == rl::Result::missing);
        }
        {   // more than the store has room for
            Sim s(1, small); kept(s, 1000, 0); s.start(1); s.start(2); s.run(2000);
            CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::deletion_file && !dropped(s));
            CHECK(s.read(1, "c", "k3").result == rl::Result::unavailable);
        }
        {   // stamped further ahead than the clocks may differ: the clock refuses it
            Sim s(1, {}); kept(s, 1, 3600 * 1000); s.start(1); s.start(2); s.run(2000);
            CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::deletion_file && !dropped(s));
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
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.stall(1, 2, true);
        for (int i = 0; i < 5000; ++i) { CHECK(s.create(1, "c", "k" + std::to_string(i), std::string(200, 'v')).result != rl::Result::unavailable);
                                         auto u = s.engine(1).link_usage(0); CHECK(u.fixed + u.used <= u.allowance); s.run(1); }
        s.stall(1, 2, false); CHECK(s.settle() && same(s, 1, 2));
    }
}

void touches() {
    if (wanted("touches")) {   // many touches of one context in an interval: one touches frame, the peer has the latest expiry
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 1); uint64_t before = s.frames(1, 2, rl::Type::touches);
        for (int i = 0; i < 50; ++i) { s.touch(1, "c", 600 + i); s.run(1); }
        s.run(150); CHECK(s.frames(1, 2, rl::Type::touches) == before + 1 && s.read(2, "c", "k0").expires == s.read(1, "c", "k0").expires);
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
