// SPDX-License-Identifier: Apache-2.0
// Join and exchange: rounds, merge and copy, the freshness rule, the step from
// Joining to Serving, and the sweep.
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

// Every state the node's first store was reported in, oldest first.
std::vector<State> states_of(const Sim& sim, unsigned node) {
    std::vector<State> states;
    for (const Sim::Seen& s : sim.seen(node))
        if (s.is_state && s.store == 0) states.push_back(s.state);
    return states;
}

uint64_t recovered_records(const Sim& sim, unsigned node) { return last_of(sim, node, Event::recovered).a; }

// What the latest sweep was told of its peers, or 2 when there was none.
uint64_t last_swept_flag(const Sim& sim, unsigned node) {
    uint64_t flag = 2;
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == Event::swept && s.store == 0) flag = s.a;
    return flag;
}

// No sweep was reported after a `from` and before the `to` that followed.
bool no_sweep_between(const Sim& sim, unsigned node, Event from, Event to) {
    bool inside = false;
    for (const Sim::Seen& s : sim.seen(node)) {
        if (s.is_state || s.store != 0) continue;
        if (s.event == from) inside = true;
        if (s.event == to) inside = false;
        if (s.event == Event::swept && inside) return false;
    }
    return true;
}

// Every exchange that ended on a node that was Serving then, or became so at
// that moment, was followed by a sweep at the same instant, before anything
// else began. There was at least one.
bool sweep_right_after_end(const Sim& sim, unsigned node) {
    const std::vector<Sim::Seen>& seen = sim.seen(node);
    unsigned ends = 0;
    for (size_t i = 0; i < seen.size(); ++i) {
        if (seen[i].is_state || seen[i].event != Event::exchange_end || seen[i].store != 0) continue;
        ++ends;
        bool swept = false;
        for (size_t j = i + 1; j < seen.size() && seen[j].at == seen[i].at && !swept; ++j) {
            if (seen[j].is_state) continue;
            if (seen[j].event == Event::exchange_begin) break;
            swept = seen[j].event == Event::swept;
        }
        if (!swept) return false;
    }
    return ends > 0;
}

// Node 1 creates keys, while nothing is taken from it for node 2, until one
// is stored whose item finds no room in the link allowance. That write is
// sized so that its own charge fits to the byte, and its item in the batch,
// which is larger, does not. With `large` it is sized once the room left is
// under 4000 bytes; otherwise every write is small, and the last is sized
// once the room is under 200. The number of keys stored.
unsigned fill_until_unsent(Sim& sim, bool large) {
    unsigned stored = 0;
    for (int i = 0; i < 100000; ++i) {
        const rl::LinkUsage before = sim.engine(1).link_usage(0);
        const uint64_t room = before.allowance - before.fixed - before.used;
        const std::string key = "k" + std::to_string(i);
        std::string value(1 + (i * 7) % 50, 'v');
        // An item is charged five bytes more than its write, so a write of
        // any other size is stored, or refused, with its item.
        const bool sized = room < (large ? 4000u : 200u);
        if (sized) value.assign(room - 64 - 1 - key.size(), 'B');
        const auto op = sim.create(1, "c", key, value);
        const rl::LinkUsage after = sim.engine(1).link_usage(0);
        CHECK(after.fixed + after.used <= after.allowance);
        if (op.result == rl::Result::ok) {
            ++stored;
            if (after.refused != before.refused) return stored;   // the client was told ok, and the item is not queued
        } else {
            CHECK(op.result == rl::Result::no_room && after.refused == before.refused + 1);
        }
        CHECK(!sized);
    }
    CHECK(false);
    return stored;
}

// One engine, node 1, on a connection to node 2 that carries only what the
// test hands it. Time moves only when the test runs the harness.
struct Solo {
    Sim s;
    explicit Solo(SimOptions o = SimOptions{}) : s(1, std::move(o)) { s.start(1); }

    rl::Now now() const { return rl::Now{s.wall(1), s.now()}; }
    rl::Engine& engine() { return s.engine(1); }

    void hand(const rl::Msg& m, uint16_t from = 2) {
        std::string frame;
        rl::encode(m, frame);
        engine().received(from, reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), now());
    }
    bool take(rl::Msg& m, uint16_t to = 2) {
        std::string frame;
        if (!engine().next_frame(to, frame, now())) return false;
        m = rl::Msg{};
        CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(),
                         engine().frame_limit(), m));
        return true;
    }
    // Everything the engine has to send now, by type.
    std::vector<rl::Msg> drain(uint16_t to = 2) {
        std::vector<rl::Msg> all;
        rl::Msg m;
        while (take(m, to)) all.push_back(m);
        return all;
    }
    rl::Msg hello(uint16_t from = 2) const {
        const rl::NodeSpec& spec = s.spec(1);
        rl::Msg m;
        m.type = rl::Type::hello;
        m.proto = rl::protocol;
        m.node = from;
        m.generation = 99;
        m.wall_ms = s.wall(1);
        m.tolerance_s = 5;
        m.chunk_bytes = spec.chunk_bytes;
        m.members = spec.members;
        m.stores = 1;
        return m;
    }
    rl::Msg store_hello(uint32_t round, uint8_t state = 1, uint8_t flags = 0x02) const {
        rl::Msg m;
        m.type = rl::Type::store_hello;
        m.round = round;
        m.name = s.spec(1).stores[0].name;
        m.shape = rl::shape_of(s.spec(1).stores[0].config);
        m.code = state;
        m.flags = flags;
        return m;
    }
    // The link is brought up and both hellos and both store hellos of round
    // 1 cross. What the engine sent is thrown away.
    void link(uint8_t state = 1, uint8_t flags = 0x02) {
        engine().link_up(2, now());
        hand(hello());
        hand(store_hello(1, state, flags));
    }
    // The peer's whole stream of a merge round, without items.
    void empty_stream(uint32_t round, uint8_t mode = 1) {
        hand(msg(rl::Type::xbegin, round, mode));
        hand(msg(rl::Type::xend, round));
    }
    static rl::Msg msg(rl::Type type, uint32_t round, uint8_t code = 0) {
        rl::Msg m;
        m.type = type;
        m.round = round;
        m.code = code;
        return m;
    }
    // A record as node 2 would have written it now.
    std::string record(const std::string& key, const std::string& value, uint64_t ahead_ms = 0) const {
        rs::Item item;
        item.kind = rs::Item::record;
        item.context = "c";
        item.key = key;
        item.value = value;
        item.version = 1;
        item.stamp = rs::Stamp{s.wall(1) + ahead_ms, 0, 2};
        item.incarnation = item.stamp;
        item.expires = static_cast<int64_t>(s.wall(1) / 1000) + 600;
        std::string out;
        rs::encode(s.spec(1).stores[0].config.binding, item, out);
        return out;
    }
    // A record tombstone as node 2 would have written it now.
    std::string tombstone(const std::string& key) const {
        rs::Item item;
        item.kind = rs::Item::tombstone;
        item.context = "c";
        item.key = key;
        item.stamp = rs::Stamp{s.wall(1), 0, 2};
        item.keep_until = static_cast<int64_t>(s.wall(1) / 1000) + 600;
        std::string out;
        rs::encode(s.spec(1).stores[0].config.binding, item, out);
        return out;
    }
    bool dropped_for(Cause cause) const {
        return last_down(s, 1) == cause && s.count(1, Event::link_down) == 1 &&
               s.count(1, Event::dropped_frame) == (cause == Cause::bad_frame ? 1u : 0u);
    }
};

std::vector<rl::Type> types(const std::vector<rl::Msg>& all) {
    std::vector<rl::Type> out;
    for (const rl::Msg& m : all) out.push_back(m.type);
    return out;
}

void starting() {
    {   // all down: both start, nobody is serving, both serve an empty store and say so
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        CHECK(s.state(1) == State::serving && s.state(2) == State::serving);
        CHECK(s.count(1, Event::started_empty) == 1 && s.count(2, Event::started_empty) == 1 && s.now() < 1000);
        CHECK(last_cause(s, 1) == Cause::both_joining && last_cause(s, 2) == Cause::both_joining && s.unannounced() == 0);
        CHECK(s.engine(1).reason(0) == Cause::both_joining && s.count(1, Event::recovered) == 0);
        CHECK(s.count(1, Event::exchange_begin) == 1 && s.count(1, Event::exchange_end) == 1);
        CHECK(last_of(s, 1, Event::exchange_begin).a == 1 && last_of(s, 1, Event::exchange_begin).b == 1);
        CHECK(last_of(s, 1, Event::exchange_end).a == 0 && last_of(s, 1, Event::exchange_end).b == 1);
        CHECK(last_of(s, 1, Event::exchange_end).peer == 2 && s.frames(1, 2, rl::Type::store_state) == 1);
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(u.used == 0 && u.refused == 0 && s.frames(1, 2, rl::Type::xchunk) == 0);
        auto w = s.create(1, "c", "k", "v"); CHECK(s.settle() && w.result == rl::Result::ok && w.version == 1);
        CHECK(s.read(2, "c", "k").value == "v" && s.read(1, "c", "k").version == 1);
    }
    {   // two nodes, peer never answers: Available serves alone after the startup wait, Strict does not
        Sim a(1, {}); a.start(1); a.run(29000); CHECK(a.state(1) == State::joining);
        CHECK(a.count(1, Event::swept) == 0);                              // a store that is Joining is never swept
        a.run(2000); CHECK(a.state(1) == State::serving && last_cause(a, 1) == Cause::alone && a.count(1, Event::started_empty) == 1);
        Sim edge(1, {}); edge.start(1); edge.run(29999); CHECK(edge.state(1) == State::joining);
        edge.run(1); CHECK(edge.state(1) == State::serving);              // at the wait, to the millisecond
        SimOptions st; st.strict = true;
        Sim b(1, st); b.start(1); b.run(120000); CHECK(b.state(1) == State::joining);
        CHECK(b.count(1, Event::swept) == 0 && b.create(1, "c", "k", "v").result == rl::Result::unavailable);
        Sim both(1, st); both.start(1); both.start(2);                     // with its peer a Strict pair serves at once
        CHECK(both.settle() && both.state(1) == State::serving && both.state(2) == State::serving && both.now() < 1000);
    }
    {   // a peer that answers and refuses is not "no peer"
        Sim s(1, {}); s.skew(2, 9000); s.start(1); s.start(2); s.run(120000);
        CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::clock);
        Sim gone(1, {}); gone.start(1); gone.start(2);   // one whose hello was taken and went: the wait starts again from the loss
        CHECK(gone.run_until([&] { return gone.count(1, Event::link_up) == 1; }) && gone.state(1) == State::joining);
        gone.kill(2); gone.run(29999); CHECK(gone.state(1) == State::joining);
        gone.run(1); CHECK(gone.state(1) == State::serving && last_cause(gone, 1) == Cause::alone);
        SimOptions st; st.strict = true;                  // Strict stays Joining
        Sim held(1, st); held.start(1); held.start(2);
        CHECK(held.run_until([&] { return held.count(1, Event::link_up) == 1; }));
        held.kill(2); held.run(120000); CHECK(held.state(1) == State::joining);
        Sim mute(1, {}); mute.start(1); mute.start(2); mute.run(0); mute.kill(2); mute.run(31000);
        CHECK(mute.count(1, Event::link_up) == 0 && mute.state(1) == State::serving);   // gone before its hello: no answer
    }
    {   // a node that is the only member serves at once, with cause alone; Strict needs two members
        SimOptions lone; lone.nodes = 1;
        Sim s(1, lone); s.start(1);
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone && s.count(1, Event::started_empty) == 1);
        CHECK(states_of(s, 1) == std::vector<State>({State::serving}) && s.engine(1).reason(0) == Cause::alone);
        auto w = s.create(1, "c", "k", "v"); CHECK(s.settle() && s.now() == 0 && w.result == rl::Result::ok);
        CHECK(s.read(1, "c", "k").value == "v");
        lone.strict = true;
        Sim st(1, lone); st.start(1);
        CHECK(st.state(1) == State::failed && st.engine(1).reason(0) == Cause::config);
    }
}

void restarting() {
    {   // restart: the survivor keeps serving, the returning node serves nothing until merged, then holds everything
        Sim s(1, {}); s.start(1); s.start(2); s.settle(); fill(s, 1, 100);
        s.kill(1); s.run(100); CHECK(s.state(2) == State::serving && s.read(2, "c", "k7").value == "v7");
        s.delay(1, 2, 5, 5); s.start(1); s.run(8);
        CHECK(s.state(1) == State::joining && s.read(1, "c", "k7").result == rl::Result::unavailable);
        CHECK(s.settle() && s.state(1) == State::serving && same(s, 1, 2));
        auto r1 = s.read(1, "c", "k7"), r2 = s.read(2, "c", "k7");
        CHECK(r1.value == "v7" && r1.version == r2.version && r1.expires == r2.expires);
        CHECK(s.count(1, Event::recovered) == 1 && recovered_records(s, 1) == 100);
        CHECK(states_of(s, 2) == std::vector<State>({State::joining, State::serving}));   // never left Serving
        CHECK(last_cause(s, 1) == Cause::merged && s.count(1, Event::started_empty) == 0);
        CHECK(last_of(s, 1, Event::exchange_end).a == 100 && last_of(s, 2, Event::exchange_end).a == 0);
        CHECK(s.count(1, Event::copy_discarded) + s.count(2, Event::copy_discarded) == 0 && s.unannounced() == 0);
    }
    {   // the store is swept only after a whole exchange
        SimOptions o; o.chunk_bytes = 1024; o.timing.sweep = 1;            // a sweep is due every millisecond, the exchange takes about 50
        Sim s(1, o); s.start(1); s.start(2); s.settle(); fill(s, 1, 200);
        s.kill(2); s.delay(1, 2, 3, 3); s.start(2); s.settle();
        for (unsigned n : {1u, 2u}) CHECK(no_sweep_between(s, n, Event::exchange_begin, Event::exchange_end) && sweep_right_after_end(s, n));
        CHECK(s.frames(1, 2, rl::Type::xchunk) >= 12 && s.count(1, Event::swept) > 100);
        CHECK(same(s, 1, 2) && s.store(2).records() == 200);
    }
    {   // small items at the default chunk size: every frame fits the receiver's limit
        Sim s(1, {}); s.start(1); s.run(31000);
        for (int i = 0; i < 2000; ++i) { s.create(1, "c", "k" + std::to_string(i), "v"); if (i % 100 == 99) s.settle(); }
        s.start(2); CHECK(s.settle() && same(s, 1, 2) && s.store(2).records() == 2000);
        CHECK(downs(s, 1, Cause::bad_frame) + downs(s, 2, Cause::bad_frame) == 0 && s.count(2, Event::exchange_end) == 1);
    }
    {   // peers_current is true only while every member is linked and exchanged
        Sim s(1, {}); s.start(1); s.run(31000); s.run(3000); CHECK(last_swept_flag(s, 1) == 0);
        s.start(2); s.settle(); s.run(3000); CHECK(last_swept_flag(s, 1) == 1);
        s.cut(1, 2); s.run(3000); CHECK(last_swept_flag(s, 1) == 0);
    }
    {   // a sweep is due once in every sweep time and not sooner
        Sim s(1, {}); s.start(1); s.start(2); s.settle();
        const unsigned before = s.count(1, Event::swept); s.run(10000);
        CHECK(s.count(1, Event::swept) >= before + 9 && s.count(1, Event::swept) <= before + 11);
    }
    {   // what is written while a stream is on its way reaches the joiner too
        SimOptions o; o.chunk_bytes = 1024;
        Sim s(1, o); s.start(1); s.run(31000); fill(s, 1, 200);
        s.delay(1, 2, 3, 3); s.start(2); s.run(30);                        // some chunks are through, most are not
        CHECK(s.state(2) == State::joining && s.frames(1, 2, rl::Type::xchunk) >= 2 && !s.engine(1).idle());
        auto a = s.create(1, "c", "late", "x"), b = s.update(1, "c", "k0", "changed"), c = s.remove(1, "c", "k1");
        CHECK(s.settle() && a.result == rl::Result::ok && b.result == rl::Result::ok && c.result == rl::Result::ok);
        CHECK(s.state(2) == State::serving && same(s, 1, 2) && s.read(2, "c", "late").value == "x");
        CHECK(s.read(2, "c", "k0").value == "changed" && s.read(2, "c", "k1").result == rl::Result::missing);
        CHECK(s.frames(1, 2, rl::Type::write) == 2 && s.count(2, Event::exchange_end) == 1);   // the create and the update in one batch, the delete in its own frame
    }
    {   // what is written once the round is over, before the joiner is known to serve, reaches the joiner too
        for (uint32_t delay : {1u, 5u, 50u}) {
            Sim s(1, {}); s.start(1); s.run(31000); fill(s, 1, 20);
            s.delay(1, 2, delay, delay); s.start(2);
            while (s.count(1, Event::exchange_end) == 0) s.run(1);         // node 1 has sent and received all of the round
            CHECK(s.state(2) == State::joining && s.frames(2, 1, rl::Type::store_state) == 0);
            auto a = s.create(1, "c", "late", "x"), b = s.remove(1, "c", "k3");
            CHECK(a.result == rl::Result::ok && b.result == rl::Result::ok);
            CHECK(s.settle()); s.run(20000);
            CHECK(s.state(1) == State::serving && s.state(2) == State::serving && same(s, 1, 2));
            CHECK(s.read(2, "c", "late").value == "x" && s.read(2, "c", "k3").result == rl::Result::missing);
            CHECK(s.frames(1, 2, rl::Type::write) == 2 && s.count(1, Event::exchange_end) == 1 && s.store(2).records() == 20);
        }
        for (unsigned at = 0; at < 40; ++at) {      // and at every moment of a join
            Sim s(1, {}); s.start(1); s.run(31000);
            s.delay(1, 2, 5, 5); s.start(2); s.run(at);
            auto w = s.create(1, "c", "k", "v");
            CHECK(s.settle() && w.result == rl::Result::ok && s.state(2) == State::serving);
            CHECK(s.read(2, "c", "k").value == "v" && same(s, 1, 2) && s.count(2, Event::exchange_end) == 1);
        }
    }
}

void splits() {
    {   // split, delete on 2, update on 1, heal: gone on both (Available)
        Sim s(1, {}); s.start(1); s.start(2); s.settle(); auto c = s.create(1, "c", "k", "v1"); s.settle();
        s.cut(1, 2); s.run(100); auto d = s.remove(2, "c", "k"); auto u = s.update(1, "c", "k", "v2"); s.run(100);
        CHECK(d.result == rl::Result::ok && u.result == rl::Result::ok);
        s.heal(1, 2); CHECK(s.settle());
        CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing && same(s, 1, 2));
        CHECK(states_of(s, 1).back() == State::serving && count_states(s, 1, State::joining) == 1);   // healing never left Serving
        CHECK(c.result == rl::Result::ok && s.count(1, Event::copy_discarded) + s.count(2, Event::copy_discarded) == 0);
    }
    {   // long split: past the freshness horizon one side takes the other's copy and no deleted record returns
        SimOptions o = short_retention(); o.stores[0].config.max_lifetime = 15;
        Sim s(1, o); s.start(1); s.start(2); s.settle(); s.create(1, "c", "k", "v1", 15); s.settle();
        s.cut(1, 2); s.run(100); auto d = s.remove(1, "c", "k"); s.run(100); CHECK(d.result == rl::Result::ok);
        for (int i = 0; i < 5; ++i) { s.run(5000); CHECK(s.touch(2, "c", 15) == rl::Result::ok); }   // node 2 keeps its copy of k alive
        CHECK(s.store(1).tombstone_count() == 0 && s.read(2, "c", "k").value == "v1");   // the tombstone is gone on 1; a merge would bring k back
        auto w = s.create(2, "c", "only2", "x", 15); s.run(100);
        s.heal(1, 2); CHECK(s.settle());
        CHECK(s.read(1, "c", "k").result == rl::Result::missing && s.read(2, "c", "k").result == rl::Result::missing);
        CHECK(s.count(2, Event::copy_discarded) == 1 && s.read(2, "c", "only2").result == rl::Result::missing && same(s, 1, 2));
        CHECK(count_states(s, 2, State::joining) == 2 && count_states(s, 1, State::joining) == 1);   // node 1, the lower, kept its copy
        CHECK(w.result == rl::Result::ok && last_cause(s, 2) == Cause::merged && s.count(1, Event::copy_discarded) == 0);
        CHECK(last_of(s, 2, Event::copy_discarded).a == 2 && last_of(s, 2, Event::copy_discarded).peer == 1);
        CHECK(last_of(s, 1, Event::exchange_end).b == 2 && last_of(s, 2, Event::exchange_end).b == 3);
        bool stale = false;                         // and node 2 was reported Joining for it
        for (const Sim::Seen& seen : s.seen(2)) stale = stale || (seen.is_state && seen.cause == Cause::stale_copy);
        CHECK(stale && s.state(2) == State::serving);
    }
    {   // a split shorter than the horizon is merged, and both keep what they wrote
        Sim s(1, short_retention()); s.start(1); s.start(2); s.settle();
        s.cut(1, 2); s.run(9000);
        auto a = s.create(1, "c", "from1", "x"), b = s.create(2, "c", "from2", "y");
        s.heal(1, 2); CHECK(s.settle() && a.result == rl::Result::ok && b.result == rl::Result::ok);
        CHECK(s.read(2, "c", "from1").value == "x" && s.read(1, "c", "from2").value == "y" && same(s, 1, 2));
        CHECK(s.count(1, Event::copy_discarded) + s.count(2, Event::copy_discarded) == 0);
    }
    {   // the horizon is counted from the moment the two were last in step, not from their start
        for (uint64_t apart : {1000u, 9000u, 11000u}) {
            Sim s(1, short_retention()); s.start(1); s.start(2); CHECK(s.settle());
            s.run(15000);                           // linked and in step for longer than the horizon
            s.cut(1, 2); s.run(apart);
            auto a = s.create(1, "c", "from1", "x"), b = s.create(2, "c", "from2", "y");
            CHECK(a.result == rl::Result::ok && b.result == rl::Result::ok);
            s.heal(1, 2); CHECK(s.settle() && same(s, 1, 2) && s.read(2, "c", "from1").value == "x");
            CHECK(s.state(1) == State::serving && s.state(2) == State::serving && s.count(1, Event::copy_discarded) == 0);
            const bool merged = apart < 10000;      // a short cut is merged and what node 2 wrote meanwhile is kept
            CHECK(s.count(2, Event::copy_discarded) == (merged ? 0u : 1u) && count_states(s, 2, State::joining) == (merged ? 1u : 2u));
            CHECK(s.read(1, "c", "from2").result == (merged ? rl::Result::ok : rl::Result::missing));
            CHECK(s.read(2, "c", "from2").result == (merged ? rl::Result::ok : rl::Result::missing));
            CHECK(last_of(s, 1, Event::exchange_begin).b == (merged ? 1u : 2u) && last_of(s, 2, Event::exchange_begin).b == (merged ? 1u : 3u));
        }
    }
    {   // what the side that takes a copy writes before it learns so is on neither node, except its deletes, on both
        unsigned tried = 0;
        for (uint64_t after = 1; after <= 20; ++after) {
            Sim s(1, short_retention()); s.start(1); s.start(2); CHECK(s.settle());
            s.create(1, "c", "both", "v1"); s.create(1, "c", "gone", "v"); CHECK(s.settle());
            s.cut(1, 2); s.run(15000);              // past the horizon: node 2, the higher, takes node 1's copy
            s.delay(1, 2, 5, 5); s.heal(1, 2); s.run(after);
            if (s.state(2) != State::serving || s.count(2, Event::copy_discarded) != 0) continue;
            ++tried;
            const auto u = s.update(2, "c", "both", "v2"), r = s.remove(2, "c", "gone");   // node 2 still serves and says ok
            CHECK(u.result == rl::Result::ok && r.result == rl::Result::ok);
            CHECK(s.settle());
            CHECK(s.state(1) == State::serving && s.state(2) == State::serving && s.count(2, Event::copy_discarded) == 1);
            CHECK(s.read(1, "c", "both").value == "v1" && s.read(2, "c", "both").value == "v1");
            CHECK(s.read(1, "c", "gone").result == rl::Result::missing && s.read(2, "c", "gone").result == rl::Result::missing);
            CHECK(same(s, 1, 2) && s.count(1, Event::link_down) == 1 && s.count(2, Event::link_down) == 1);
        }
        CHECK(tried >= 3);
    }
}

// Rounds between two servers: the round table, taking a copy, and items a
// store does not take.
void rounds() {
    {   // restart: the returning node takes the serving node's copy and keeps nothing else
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 50);
        s.kill(2); s.start(2); CHECK(s.settle());
        CHECK(last_of(s, 2, Event::exchange_begin).b == 3 && last_of(s, 1, Event::exchange_begin).b == 2);
        CHECK(s.state(2) == State::serving && last_cause(s, 2) == Cause::merged && last_of(s, 2, Event::recovered).a == 50 && same(s, 1, 2));
    }
    {   // short split: a merge, deletes and writes of both sides on both
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 3);   // k0 k1 k2
        s.cut(1, 2); s.remove(2, "c", "k0"); s.update(1, "c", "k1", "v2"); s.create(2, "c", "n", "v"); s.run(2000); s.heal(1, 2); CHECK(s.settle());
        CHECK(last_of(s, 1, Event::exchange_begin).b == 1 && s.read(1, "c", "k0").result == rl::Result::missing && s.read(2, "c", "k1").value == "v2");
        CHECK(s.read(1, "c", "n").result == rl::Result::ok && same(s, 1, 2));
    }
    {   // long split: the lower node keeps, the taker's deletes hold on both, its other writes are given up
        Sim s(1, short_retention()); s.start(1); s.start(2); CHECK(s.settle());
        s.create(1, "c", "a", "v"); s.create(1, "c", "b", "v"); s.create(1, "c", "keep", "v"); CHECK(s.settle());
        s.cut(1, 2); s.remove(1, "c", "a"); s.remove(2, "c", "b"); s.create(2, "c", "d", "v"); s.run(15000); s.heal(1, 2); CHECK(s.settle());
        CHECK(last_of(s, 2, Event::exchange_begin).b == 3 && s.count(2, Event::copy_discarded) == 1 && s.count(1, Event::copy_discarded) == 0);
        for (unsigned n : {1u, 2u}) CHECK(s.read(n, "c", "a").result == rl::Result::missing && s.read(n, "c", "b").result == rl::Result::missing &&
                                          s.read(n, "c", "d").result == rl::Result::missing && s.read(n, "c", "keep").result == rl::Result::ok);
        CHECK(same(s, 1, 2));
    }
    {   // the old Task 4 finding: a first round cut short, a remove, a long wait: the removed record never returns
        Sim s(1, short_retention()); s.cut(1, 2); s.start(1); s.start(2); s.run(31000); fill(s, 1, 200);
        s.hold_type(1, 2, rl::Type::xend, true); s.heal(1, 2); CHECK(s.run_until([&] { return s.store(2).records() >= 50; })); s.cut(1, 2); s.hold_type(1, 2, rl::Type::xend, false);
        s.remove(1, "c", "k0"); s.run(45000); s.heal(1, 2); CHECK(s.settle());
        CHECK(s.read(1, "c", "k0").result == rl::Result::missing && s.read(2, "c", "k0").result == rl::Result::missing && same(s, 1, 2));
    }
    {   // a touch made while apart reaches the peer through the merge
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 1);
        s.cut(1, 2); CHECK(s.touch(1, "c", 900) == rl::Result::ok); s.run(1000); s.heal(1, 2); CHECK(s.settle());
        CHECK(s.read(2, "c", "k0").expires == s.read(1, "c", "k0").expires && same(s, 1, 2));
    }
    {   // a damaged item in a stream is dropped and counted; the link and the round go on
        Sim s(1, {}); s.start(1); s.run(31000); fill(s, 1, 20); s.corrupt_next_item(1, 2, rl::Type::xchunk); s.start(2); CHECK(s.settle());
        CHECK(s.count(2, Event::item_refused) == 1 && last_of(s, 2, Event::item_refused).a == 2 && s.count(2, Event::link_down) == 0);
        CHECK(last_of(s, 2, Event::item_refused).b == 1 && last_of(s, 2, Event::item_refused).peer == 1);
        CHECK(s.state(2) == State::serving && s.store(2).records() == 19);
    }
    {   // no room on the receiving side: counted, the record is missing there, the link stays
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.cut(1, 2);
        fill_until_no_room(s, 2, "full"); fill(s, 1, 5); s.heal(1, 2);
        const unsigned downs_before = s.count(2, Event::link_down);   // the cut's
        CHECK(s.settle());
        CHECK(s.count(2, Event::item_refused) >= 1 && last_of(s, 2, Event::item_refused).a == 1 && s.count(2, Event::link_down) == downs_before);
        CHECK(downs(s, 2, Cause::bad_item) == 0 && last_of(s, 2, Event::item_refused).b == 1);
        CHECK(s.state(1) == State::serving && s.state(2) == State::serving && s.linked(1, 2));
    }
}

void failures() {
    {   // store independence: a mismatch in one store leaves the other serving and intact
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.edit(2, [](rl::NodeSpec& n) { n.stores[1].config.binding = "other"; });
        s.start(1); s.start(2); s.run(60000);
        CHECK(s.state(1, 0) == State::serving && s.state(2, 0) == State::serving);
        CHECK(s.state(1, 1) == State::joining && s.engine(1).reason(1) == Cause::shape_binding);
        auto w = s.create(1, "c", "k", "v", 900, 0); s.settle();
        CHECK(w.result == rl::Result::ok && s.read(2, "c", "k", 0).value == "v");
        CHECK(s.create(1, "c", "k", "v", 900, 1).result == rl::Result::unavailable && s.count(1, Event::swept, 1) == 0);
    }
    {   // a stalled exchange restarts and the node stays Joining
        SimOptions o; o.chunk_bytes = 1024; o.timing.keepalive = 30000;    // so the keepalive rule cannot fire first
        Sim s(1, o); s.start(1); s.settle(); s.run(31000); fill(s, 1, 200);
        s.delay(1, 2, 2, 2); s.start(2); s.run(20); s.stall(1, 2, true); s.run(11000);
        CHECK(downs(s, 1, Cause::exchange_stalled) + downs(s, 2, Cause::exchange_stalled) >= 1);
        CHECK(downs(s, 1, Cause::keepalive) + downs(s, 2, Cause::keepalive) == 0 && s.state(2) == State::joining);
        s.stall(1, 2, false); CHECK(s.settle() && same(s, 1, 2));
        CHECK(s.state(1) == State::serving && s.state(2) == State::serving && s.store(2).records() == 200);
    }
    {   // two stores on one link: the second waits its turn for longer than a stream may stand still
        SimOptions o; o.stores = {plain("s"), plain("t")}; o.chunk_bytes = 1024; o.timing.exchange_stall = 2000;
        Sim s(1, o); s.start(1); s.run(31000);
        for (int i = 0; i < 400; ++i) s.create(1, "c", "k" + std::to_string(i), "v" + std::to_string(i), 900, 0);
        for (int i = 0; i < 3; ++i) s.create(1, "c", "k" + std::to_string(i), "v", 900, 1);
        CHECK(s.settle() && s.store(1, 0).records() == 400 && s.store(1, 1).records() == 3);
        s.delay(1, 2, 100, 100); s.start(2);
        const uint64_t began = s.now();
        CHECK(s.settle(600000) && s.now() - began > 2000);                 // the first stream alone outlasts the bound
        for (unsigned store : {0u, 1u})
            CHECK(s.state(2, store) == State::serving && same(s, 1, 2, store) && s.count(2, Event::exchange_end, store) == 1);
        CHECK(s.store(2, 0).records() == 400 && s.store(2, 1).records() == 3 && s.frames(1, 2, rl::Type::xchunk) >= 20);
        CHECK(s.count(1, Event::link_down) + s.count(2, Event::link_down) == 0);
    }
    {   // a peer that reads nothing: writes wait within the link allowance, then a new exchange replaces them
        SimOptions o;
        o.stores[0].link_allowance = 4 * 65600 + 69632 + 2 * 5440;         // the least a store may have
        Sim s(1, o); s.start(1); s.start(2); s.settle(); s.stall(1, 2, true);
        unsigned stored = 0;
        for (int i = 0; i < 400; ++i) {
            const auto op = s.create(1, "c", "k" + std::to_string(i), "v");
            CHECK(op.result == rl::Result::ok || op.result == rl::Result::no_room);
            if (op.result == rl::Result::ok) ++stored;
            const rl::LinkUsage u = s.engine(1).link_usage(0);
            CHECK(u.fixed + u.used <= u.allowance);
        }
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(stored >= 100 && u.refused >= 1 && u.fixed + u.peak <= u.allowance && s.store(1).records() == stored);
        s.stall(1, 2, false); CHECK(s.settle() && same(s, 1, 2) && s.store(2).records() == stored);
        CHECK(s.engine(1).link_usage(0).used == 0 && s.state(1) == State::serving && s.state(2) == State::serving);
    }
    {   // a write that is stored while its frame finds no room is sent by a new round, on the link as it is
        for (bool large : {true, false}) {          // a frame larger than a store hello, and one that is smaller
            SimOptions o = short_retention();
            o.stores[0].link_allowance = 4 * 65600 + 69632 + 2 * 5440;
            Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
            s.run(15000);                           // in step for longer than the horizon
            const size_t hellos = s.frames(1, 2, rl::Type::store_hello);
            s.stall(1, 2, true);
            const unsigned stored = fill_until_unsent(s, large);
            CHECK(stored >= 50 && s.store(1).records() == stored && s.count(1, Event::link_down) == 0);
            s.stall(1, 2, false); CHECK(s.settle());
            CHECK(s.frames(1, 2, rl::Type::store_hello) == hellos + 1 && s.frames(1, 2, rl::Type::write) < stored);
            CHECK(same(s, 1, 2) && s.store(2).records() == stored && s.engine(1).link_usage(0).used == 0);
            for (unsigned n : {1u, 2u}) {           // the link stayed up and the new round was a merge: the two were in step until then
                CHECK(s.state(n) == State::serving && count_states(s, n, State::joining) == 1);
                CHECK(s.count(n, Event::link_down) == 0 && s.count(n, Event::copy_discarded) == 0);
                CHECK(s.count(n, Event::exchange_begin) == 2 && last_of(s, n, Event::exchange_begin).a == 2);
                CHECK(last_of(s, n, Event::exchange_begin).b == 1 && last_of(s, n, Event::exchange_end).b == 1);
            }
        }
    }
}

// One engine against frames written by hand.
void frames() {
    using rl::Type;
    {   // a round as the engine runs it, frame by frame
        Solo p; p.link();
        std::vector<rl::Msg> sent = p.drain();
        CHECK(types(sent) == std::vector<Type>({Type::hello, Type::store_hello, Type::xbegin, Type::xend}));
        CHECK(sent[1].round == 1 && sent[1].code == 1 && sent[1].flags == 0x02);   // Joining, not held, fresh
        CHECK(sent[2].round == 1 && sent[2].code == 1 && sent[3].round == 1 && sent[3].count == 0);
        CHECK(p.s.state(1) == State::joining && !p.engine().idle() && p.s.count(1, Event::exchange_end) == 0);
        p.empty_stream(1);
        CHECK(p.s.state(1) == State::serving && p.s.count(1, Event::exchange_end) == 1 && p.s.count(1, Event::swept) == 1);
        sent = p.drain();                           // and it says so, and that the peer's stream got here
        CHECK(types(sent) == std::vector<Type>({Type::store_state, Type::xdone}) && sent[0].code == 2 && sent[1].round == 1 && p.engine().idle());
        CHECK(p.s.count(1, Event::link_down) == 0 && p.s.count(1, Event::dropped_frame) == 0);
    }
    {   // an xend whose count is wrong, an xbegin whose mode is wrong
        Solo count; count.link(); count.hand(Solo::msg(Type::xbegin, 1, 1));
        rl::Msg end = Solo::msg(Type::xend, 1); end.count = 1; count.hand(end);
        CHECK(count.dropped_for(Cause::bad_frame) && count.s.state(1) == State::joining);
        for (uint8_t mode : {2, 3}) {
            Solo wrong; wrong.link(); wrong.hand(Solo::msg(Type::xbegin, 1, mode));
            CHECK(wrong.dropped_for(Cause::bad_frame));
        }
        Solo items; items.link(); items.drain(); items.hand(Solo::msg(Type::xbegin, 1, 1));   // a count that matches what came is taken
        rl::Msg chunk = Solo::msg(Type::xchunk, 1); chunk.items = {items.record("a", "1"), items.record("b", "2")};
        items.hand(chunk); end.count = 2; items.hand(end);
        CHECK(items.s.count(1, Event::link_down) == 0 && items.s.state(1) == State::serving && items.s.store(1).records() == 2);
        CHECK(last_of(items.s, 1, Event::exchange_end).a == 2 && items.s.count(1, Event::recovered) == 1);
        CHECK(last_of(items.s, 1, Event::recovered).a == 2 && items.s.count(1, Event::started_empty) == 0);
    }
    {   // store hellos of a round that is neither the current one nor the next
        const auto second = [](Solo& p) {           // the peer opens round 2 and the engine answers it
            p.link(); p.empty_stream(1); p.drain();
            p.hand(p.store_hello(2, 2, 0x03));
            const std::vector<rl::Msg> sent = p.drain();
            CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xend}));
            CHECK(sent[0].round == 2 && sent[0].code == 2 && sent[0].flags == 0x03 && sent[1].round == 2);   // Serving, seeded, fresh
            CHECK(p.s.count(1, Event::link_down) == 0 && p.s.count(1, Event::exchange_begin) == 2);
        };
        Solo back; second(back); back.hand(back.store_hello(1));
        CHECK(back.dropped_for(Cause::bad_frame));
        Solo ahead; second(ahead); ahead.hand(ahead.store_hello(4));
        CHECK(ahead.dropped_for(Cause::bad_frame));
        Solo twice; second(twice); twice.hand(twice.store_hello(2, 2, 0x03));
        CHECK(twice.dropped_for(Cause::bad_frame));
        Solo skip; skip.link(); skip.hand(skip.store_hello(3));            // from round 1
        CHECK(skip.dropped_for(Cause::bad_frame));
        Solo early; early.engine().link_up(2, early.now());
        early.hand(early.hello()); early.hand(early.store_hello(2));       // a first store hello that is not of round 1
        CHECK(early.dropped_for(Cause::bad_frame));
        Solo failed; failed.engine().link_up(2, failed.now());
        failed.hand(failed.hello()); failed.hand(failed.store_hello(1, 0)); // no store that says hello is Failed
        CHECK(failed.dropped_for(Cause::bad_frame));
        // Frames of the round before were on their way: they are passed over.
        Solo late; second(late);
        rl::Msg chunk = Solo::msg(Type::xchunk, 1); chunk.items = {late.record("a", "1")};
        late.hand(chunk); late.hand(Solo::msg(Type::xbegin, 1, 1)); late.hand(Solo::msg(Type::xend, 1));
        CHECK(late.s.count(1, Event::link_down) == 0 && late.s.count(1, Event::dropped_frame) == 0 && late.s.store(1).records() == 0);
        late.empty_stream(2);                       // and the round itself goes on, and owes its xdone
        CHECK(late.s.count(1, Event::exchange_end) == 2 && late.s.count(1, Event::link_down) == 0 && types(late.drain()) == std::vector<Type>({Type::xdone}) && late.engine().idle());
        Solo next; second(next);                    // of a round that is not open yet they are refused
        chunk.round = 3; next.hand(chunk);
        CHECK(next.dropped_for(Cause::bad_frame) && next.s.store(1).records() == 0);
    }
    {   // frames of a stream out of their order
        const auto refused = [](void (*play)(Solo&)) {
            Solo p; p.link(); play(p);
            return p.dropped_for(Cause::bad_frame);
        };
        CHECK(refused([](Solo& p) { rl::Msg c = Solo::msg(Type::xchunk, 1); c.items = {p.record("a", "1")}; p.hand(c); }));   // before xbegin
        CHECK(refused([](Solo& p) { p.hand(Solo::msg(Type::xend, 1)); }));
        CHECK(refused([](Solo& p) { p.hand(Solo::msg(Type::xbegin, 1, 1)); p.hand(Solo::msg(Type::xbegin, 1, 1)); }));
        CHECK(refused([](Solo& p) { p.hand(Solo::msg(Type::xbegin, 1, 1)); p.hand(Solo::msg(Type::xchunk, 1)); }));   // a chunk of nothing
        CHECK(refused([](Solo& p) { p.empty_stream(1); p.hand(Solo::msg(Type::xend, 1)); }));
        CHECK(refused([](Solo& p) { p.empty_stream(1); rl::Msg c = Solo::msg(Type::xchunk, 1); c.items = {p.record("a", "1")}; p.hand(c); }));
        CHECK(refused([](Solo& p) { rl::Msg b = Solo::msg(Type::xbegin, 1, 1); b.store = 1; p.hand(b); }));   // a store it did not announce
        CHECK(refused([](Solo& p) { rl::Msg w = Solo::msg(Type::write, 0); w.store = 1; w.seq = 1; w.items = {p.record("a", "1")}; p.hand(w); }));
        CHECK(refused([](Solo& p) { rl::Msg w = Solo::msg(Type::write, 0); w.seq = 1; p.hand(w); }));
        CHECK(refused([](Solo& p) { rl::Msg t = Solo::msg(Type::store_state, 0, 2); t.store = 1; p.hand(t); }));
        CHECK(refused([](Solo& p) { p.hand(Solo::msg(Type::store_state, 0, 0)); }));   // no store becomes Failed
        Solo before; before.engine().link_up(2, before.now()); before.hand(before.hello());
        before.hand(Solo::msg(Type::xbegin, 1, 1));                         // before the store hello it belongs to
        CHECK(before.dropped_for(Cause::bad_frame));
    }
    {   // the chunk rule: several items fit the chunk size, or the frame holds one
        SimOptions o; o.chunk_bytes = 1024;
        Solo one(o); one.link(); one.hand(Solo::msg(Type::xbegin, 1, 1));
        rl::Msg chunk = Solo::msg(Type::xchunk, 1); chunk.items = {one.record("big", std::string(3000, 'x'))};
        one.hand(chunk);
        CHECK(one.s.count(1, Event::link_down) == 0 && one.s.store(1).records() == 1);
        chunk.items = {one.record("a", std::string(500, 'x')), one.record("b", std::string(500, 'y'))};
        one.hand(chunk);
        CHECK(one.dropped_for(Cause::bad_frame) && one.s.store(1).records() == 1);
        Solo write(o); write.link(2, 0x03); write.empty_stream(1, 2);
        rl::Msg w = Solo::msg(Type::write, 0); w.seq = 1; w.items = {write.record("a", std::string(500, 'x')), write.record("b", std::string(500, 'y'))};
        write.hand(w);
        CHECK(write.dropped_for(Cause::bad_frame) && write.s.store(1).records() == 0);
    }
    {   // items the store does not take
        Solo ahead; ahead.link(); ahead.hand(Solo::msg(Type::xbegin, 1, 1));
        rl::Msg chunk = Solo::msg(Type::xchunk, 1); chunk.items = {ahead.record("a", "1", 6000)};   // stamped past the tolerance
        ahead.hand(chunk);   // the clock refuses it: cause clock, not a bad item
        CHECK(ahead.dropped_for(Cause::clock) && ahead.s.store(1).records() == 0 && ahead.s.state(1) == State::joining);
        Solo near; near.link(); near.hand(Solo::msg(Type::xbegin, 1, 1));
        chunk.items = {near.record("a", "1", 5000)};
        near.hand(chunk);
        CHECK(near.s.count(1, Event::link_down) == 0 && near.s.store(1).records() == 1);
        Solo damaged; damaged.link(); damaged.hand(Solo::msg(Type::xbegin, 1, 1));
        std::string item = damaged.record("a", "1"); item.back() = static_cast<char>(item.back() ^ 1);
        chunk.items = {damaged.record("b", "2"), item};
        damaged.hand(chunk);                        // a damaged item is passed over and counted, and the round goes on
        CHECK(damaged.s.count(1, Event::link_down) == 0 && damaged.s.store(1).records() == 1 && damaged.s.count(1, Event::item_refused) == 1);
        CHECK(last_of(damaged.s, 1, Event::item_refused).a == 2 && last_of(damaged.s, 1, Event::item_refused).b == 1);
        rl::Msg ended = Solo::msg(Type::xend, 1); ended.count = 2; damaged.hand(ended); damaged.drain();
        CHECK(damaged.s.state(1) == State::serving && damaged.s.read(1, "c", "b").value == "2");
        Solo other; other.link(); other.hand(Solo::msg(Type::xbegin, 1, 1));   // an item that is no item
        chunk.items = {std::string(80, '\x07')};
        other.hand(chunk);
        CHECK(other.dropped_for(Cause::bad_item) && other.s.store(1).records() == 0);
        Solo write; write.link(2, 0x03); write.empty_stream(1, 2);         // a write is merged as a stream item is
        rl::Msg w = Solo::msg(Type::write, 0); w.seq = 1; w.items = {write.record("a", "1")};
        write.hand(w);
        CHECK(write.s.count(1, Event::link_down) == 0 && write.s.store(1).records() == 1);
        item = write.record("c", "3"); item.back() = static_cast<char>(item.back() ^ 1);
        w.items = {item}; w.seq = 2;                         // a damaged one too, counted as of a write
        write.hand(w);
        CHECK(write.s.count(1, Event::link_down) == 0 && write.s.store(1).records() == 1 && write.s.count(1, Event::item_refused) == 1);
        CHECK(last_of(write.s, 1, Event::item_refused).a == 2 && last_of(write.s, 1, Event::item_refused).b == 0);
        w.items = {write.record("b", "2", 6000)}; w.seq = 3;
        write.hand(w);
        CHECK(write.dropped_for(Cause::clock) && write.s.store(1).records() == 1);
    }
    {   // copy rounds: who keeps, and what each side may send
        Solo keep; keep.link(); keep.empty_stream(1); keep.drain();        // the engine is Serving; the peer is not held
        keep.hand(keep.store_hello(2, 1, 0x02));
        std::vector<rl::Msg> sent = keep.drain();
        CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xend}) && sent[1].code == 2);
        CHECK(keep.s.count(1, Event::copy_discarded) == 0 && keep.s.state(1) == State::serving);
        keep.hand(Solo::msg(Type::xbegin, 2, 3)); keep.hand(Solo::msg(Type::xend, 2));
        CHECK(keep.s.count(1, Event::link_down) == 0 && last_of(keep.s, 1, Event::exchange_end).b == 2);
        // The side that takes the copy sends its covers, which the keeper
        // merges, and nothing else.
        Solo covers; covers.link(); covers.empty_stream(1); covers.drain();
        CHECK(covers.s.create(1, "c", "a", "1").result == rl::Result::ok && covers.s.create(1, "c", "b", "1").result == rl::Result::ok);
        covers.s.run(110); covers.drain();          // the two creates go out in one batch after send_interval
        covers.hand(covers.store_hello(2, 1, 0x02)); covers.drain(); covers.hand(Solo::msg(Type::xbegin, 2, 3));
        rl::Msg chunk = Solo::msg(Type::xchunk, 2); chunk.items = {covers.tombstone("a")};
        covers.hand(chunk);
        CHECK(covers.s.count(1, Event::link_down) == 0 && covers.s.read(1, "c", "a").result == rl::Result::missing);
        rl::Msg end = Solo::msg(Type::xend, 2); end.count = 1; covers.hand(end);
        CHECK(covers.s.state(1) == State::serving && covers.s.read(1, "c", "b").value == "1" && types(covers.drain()) == std::vector<Type>({Type::xdone}) && covers.engine().idle());
        Solo lie; lie.link(); lie.empty_stream(1); lie.drain();
        lie.hand(lie.store_hello(2, 1, 0x02)); lie.hand(Solo::msg(Type::xbegin, 2, 3));
        chunk.items = {lie.record("a", "1")};
        lie.hand(chunk);
        CHECK(lie.dropped_for(Cause::bad_item) && lie.s.store(1).records() == 0);
        Solo mode; mode.link(); mode.empty_stream(1); mode.drain();        // nor may it claim to keep
        mode.hand(mode.store_hello(2, 1, 0x02)); mode.hand(Solo::msg(Type::xbegin, 2, 2));
        CHECK(mode.dropped_for(Cause::bad_frame));
        // What the side that takes the copy wrote before it gave its own up
        // comes before its xbegin: its records are given up with it, its
        // deletes are kept.
        Solo given; given.link(); given.empty_stream(1); given.drain();
        given.hand(given.store_hello(2, 2, 0x01));  // the peer serves too and is out of step too long: the lower node keeps
        rl::Msg written = Solo::msg(Type::write, 0); written.seq = 1; written.items = {given.record("before", "1")};
        given.hand(written);
        CHECK(given.s.count(1, Event::link_down) == 0 && given.s.store(1).records() == 0 && !given.engine().idle());
        written.items = {given.tombstone("x")}; written.seq = 2;
        given.hand(written);
        CHECK(given.s.count(1, Event::link_down) == 0 && given.s.store(1).tombstone_count() == 1);
        sent = given.drain();                       // the two writes are acknowledged at once, and the delete is part of the copy that is kept
        CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::ack, Type::xbegin, Type::xchunk, Type::xend}) && sent[1].seq == 2 && sent[2].code == 2 && sent[4].count == 1);
        given.hand(Solo::msg(Type::xbegin, 2, 3));
        written.items = {given.record("after", "2")}; written.seq = 3;                  // from then on it writes on the copy it took
        given.hand(written);
        CHECK(given.s.store(1).records() == 1 && given.s.read(1, "c", "after").value == "2");
        CHECK(given.s.read(1, "c", "before").result == rl::Result::missing);
        given.hand(Solo::msg(Type::xend, 2));
        CHECK(given.s.count(1, Event::link_down) == 0 && given.s.count(1, Event::exchange_end) == 2 && types(given.drain()) == std::vector<Type>({Type::ack, Type::xdone}) && given.engine().idle());
        SimOptions small; small.chunk_bytes = 1024;
        Solo rule(small); rule.link(); rule.empty_stream(1); rule.drain(); // a frame that is passed over is held to the chunk rule
        written.seq = 1; written.items = {rule.record("a", std::string(500, 'x')), rule.record("b", std::string(500, 'y'))};
        rule.hand(rule.store_hello(2, 2, 0x01)); rule.hand(written);
        CHECK(rule.dropped_for(Cause::bad_frame));
        // The engine, still Joining with part of a stream merged, takes the
        // copy of a peer that is held. It keeps its deletes.
        Solo take; take.link(); take.drain(); take.hand(Solo::msg(Type::xbegin, 1, 1));
        chunk = Solo::msg(Type::xchunk, 1); chunk.items = {take.record("old", "1"), take.tombstone("gone")}; take.hand(chunk);
        CHECK(take.s.store(1).records() == 1 && take.s.store(1).tombstone_count() == 1 && take.s.state(1) == State::joining);
        take.hand(take.store_hello(2, 2, 0x03));
        CHECK(take.s.state(1) == State::joining && take.s.store(1).records() == 0 && take.s.store(1).tombstone_count() == 1);
        CHECK(take.s.count(1, Event::copy_discarded) == 1 && last_of(take.s, 1, Event::copy_discarded).a == 1);
        sent = take.drain();                        // its stream is its covers only
        CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xchunk, Type::xend}));
        CHECK(sent[0].code == 1 && sent[0].flags == 0x02 && sent[1].code == 3 && sent[3].count == 1);
        take.hand(Solo::msg(Type::xbegin, 2, 2));
        chunk = Solo::msg(Type::xchunk, 2); chunk.items = {take.record("new", "2")}; take.hand(chunk);
        end = Solo::msg(Type::xend, 2); end.count = 1; take.hand(end);
        CHECK(take.s.state(1) == State::serving && last_cause(take.s, 1) == Cause::merged && take.s.read(1, "c", "new").value == "2");
        CHECK(take.s.read(1, "c", "old").result == rl::Result::missing && last_of(take.s, 1, Event::exchange_end).b == 3);
        CHECK(take.s.store(1).tombstone_count() == 1);
    }
    {   // the deletes given out before a round's covers are acknowledged by the peer's xdone, not by its xend
        // Linked and Serving, one delete given out and not acknowledged,
        // and round 2 opened: its stream, covers and xend, is given out and
        // not yet read by the peer.
        const auto opened = [](Solo& p) {
            p.link(); p.empty_stream(1); p.drain();
            CHECK(p.s.create(1, "c", "k", "v").result == rl::Result::ok && p.s.remove(1, "c", "k").result == rl::Result::ok);
            p.s.run(110); p.drain();
            CHECK(p.s.kept(1, 0) == 1);
            p.hand(p.store_hello(2, 2, 0x03));
            CHECK(types(p.drain()) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xchunk, Type::xend}));
            p.empty_stream(2);                      // the peer's xend says only that its own stream was sent
            CHECK(p.s.count(1, Event::exchange_end) == 2 && p.s.state(1) == State::serving);
            CHECK(p.s.kept(1, 0) == 1 && p.s.count(1, Event::deletes_acked) == 0);
        };
        Solo p; opened(p);
        CHECK(types(p.drain()) == std::vector<Type>({Type::xdone}));
        p.hand(Solo::msg(Type::xdone, 1));          // one of a round that is passed is passed over
        CHECK(p.s.count(1, Event::link_down) == 0 && p.s.kept(1, 0) == 1);
        p.hand(Solo::msg(Type::xdone, 2));
        CHECK(p.s.kept(1, 0) == 0 && last_of(p.s, 1, Event::deletes_acked).a == 1 && p.s.count(1, Event::link_down) == 0);
        p.hand(Solo::msg(Type::xdone, 2));          // a second one is refused
        CHECK(p.dropped_for(Cause::bad_frame));
        Solo cut; opened(cut);                      // a cut before the xdone leaves the entry kept
        cut.engine().link_down(2, Cause::lost, cut.now()); cut.s.run(10);
        CHECK(cut.s.kept(1, 0) == 1 && cut.s.count(1, Event::deletes_acked) == 0);
        Solo early; early.link();                   // an xdone before this node's xend is refused
        early.hand(Solo::msg(Type::xdone, 1));
        CHECK(early.dropped_for(Cause::bad_frame));
        Solo ahead; ahead.link(); ahead.drain();    // and one of a round that is not open
        ahead.hand(Solo::msg(Type::xdone, 2));
        CHECK(ahead.dropped_for(Cause::bad_frame));
    }
    {   // an ack does not carry the held prefix over an entry that only a
        // round's covers carry: entry 1, made while no link was up, waits for
        // the xdone, and so does entry 2, acked by its write's ack before it
        Solo p; p.link(); p.empty_stream(1); p.drain();
        CHECK(p.s.create(1, "c", "a", "v").result == rl::Result::ok && p.s.create(1, "c", "b", "v").result == rl::Result::ok);
        p.s.run(110); p.drain();
        p.engine().link_down(2, Cause::lost, p.now()); p.s.run(10);
        CHECK(p.s.state(1) == State::serving && p.s.remove(1, "c", "a").result == rl::Result::ok && p.s.kept(1, 0) == 1);
        p.link(2, 0x03);
        const std::vector<Type> stream = types(p.drain());   // the round's covers carry entry 1
        CHECK(std::count(stream.begin(), stream.end(), Type::xchunk) >= 1 && stream.back() == Type::xend);
        CHECK(p.s.remove(1, "c", "b").result == rl::Result::ok && p.s.kept(1, 0) == 2);
        uint64_t seq = 0;
        for (const rl::Msg& m : p.drain())
            if (m.type == Type::write) seq = m.seq;
        CHECK(seq != 0);
        rl::Msg ack = Solo::msg(Type::ack, 0); ack.seq = seq;
        p.hand(ack);
        CHECK(p.s.count(1, Event::link_down) == 1 && p.s.kept(1, 0) == 2 && p.s.count(1, Event::deletes_acked) == 0);
        p.empty_stream(1);
        p.hand(Solo::msg(Type::xdone, 1));
        CHECK(p.s.kept(1, 0) == 0 && p.s.count(1, Event::deletes_acked) == 1 && last_of(p.s, 1, Event::deletes_acked).a == 2);
        CHECK(p.s.count(1, Event::link_down) == 1);
    }
    {   // a write the store has no room for: counted, missing here, and the link stays
        SimOptions o; o.stores[0].config.budget = 16384;
        Solo p(o); p.link(2, 0x03); p.empty_stream(1, 2); p.drain();
        CHECK(p.s.state(1) == State::serving && p.engine().idle());
        unsigned held = 0;
        while (p.s.create(1, "c", "k" + std::to_string(held), std::string(200, 'x')).result == rl::Result::ok) ++held;
        p.s.run(100); p.drain();                    // the batch goes out after send_interval
        CHECK(held > 10 && p.s.store(1).records() == held && p.engine().idle());
        rl::Msg written = Solo::msg(Type::write, 0); written.seq = 1; written.items = {p.record("more", std::string(200, 'y'))};
        p.hand(written);
        CHECK(p.s.count(1, Event::item_refused) == 1 && last_of(p.s, 1, Event::item_refused).a == 1);
        CHECK(last_of(p.s, 1, Event::item_refused).b == 0 && last_of(p.s, 1, Event::item_refused).peer == 2);
        CHECK(p.s.count(1, Event::link_down) == 0 && p.s.store(1).records() == held && p.s.state(1) == State::serving);
        CHECK(p.s.read(1, "c", "more").result == rl::Result::missing && types(p.drain()) == std::vector<Type>({Type::ack}) && p.engine().idle());
    }
    {   // fresh: the time out of step is counted from the moment the two stopped being in step, and stands still while they are
        SimOptions o = short_retention();           // the horizon is 10 seconds
        const auto in_step = [](Solo& p, uint64_t ms) {   // linked, round 1 through, and then that long in step
            p.link(2, 0x03); p.empty_stream(1, 2); p.drain();
            for (uint64_t at = 0; at < ms; at += 1000) {
                p.s.run(1000);
                rl::Msg ping; ping.type = Type::ping; ping.wall_ms = p.s.wall(1); p.hand(ping);
                p.drain();
            }
            CHECK(p.s.state(1) == State::serving && p.s.count(1, Event::link_down) == 0);
        };
        const auto relinked_flags = [](Solo& p, uint64_t apart) {   // the link is lost for that long: this node's next store hello
            p.engine().link_down(2, Cause::lost, p.now()); p.s.run(apart);
            p.link(2, 0x03);
            const std::vector<rl::Msg> sent = p.drain();
            CHECK(sent.size() >= 2 && sent[1].type == Type::store_hello && sent[1].round == 1 && sent[1].code == 2);
            return sent[1].flags;
        };
        Solo blip(o); in_step(blip, 15000);         // in step for longer than the horizon, apart for a second
        CHECK(relinked_flags(blip, 1000) == 0x03);  // seeded and fresh
        Solo under(o); in_step(under, 15000);
        CHECK(relinked_flags(under, 10000) == 0x03);
        Solo over(o); in_step(over, 15000);
        CHECK(relinked_flags(over, 10001) == 0x01); // a millisecond past the horizon
        Solo twice(o); in_step(twice, 15000);       // the time apart is not added up over the links
        CHECK(relinked_flags(twice, 6000) == 0x03);
        twice.empty_stream(1); twice.drain();
        CHECK(relinked_flags(twice, 6000) == 0x03);
        Solo part(o); in_step(part, 15000);         // but a link on which the round did not end does not put the two in step
        CHECK(relinked_flags(part, 6000) == 0x03);
        CHECK(relinked_flags(part, 6000) == 0x01);
        // A new round on the link as it is: the peer opens round 2, and
        // round 3 before round 2 has ended. In step until round 2 was
        // opened, the store is fresh in both.
        Solo live(o); in_step(live, 15000);
        live.hand(live.store_hello(2, 2, 0x03));
        std::vector<rl::Msg> sent = live.drain();
        CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xend}) && sent[0].flags == 0x03 && sent[1].code == 1);
        live.hand(live.store_hello(3, 2, 0x03));
        sent = live.drain();
        CHECK(types(sent) == std::vector<Type>({Type::store_hello, Type::xbegin, Type::xend}) && sent[0].flags == 0x03 && sent[1].code == 1);
        live.s.run(1000); live.empty_stream(3);     // and out of step for no longer than the round took
        CHECK(live.s.count(1, Event::link_down) == 0 && live.s.count(1, Event::copy_discarded) == 0);
        CHECK(relinked_flags(live, 9000) == 0x03);
    }
    {   // a stream that makes no progress is dropped, whichever way it was going
        SimOptions o; o.timing.keepalive = 30000;
        Solo in(o); in.link(); in.drain(); in.s.run(9999);
        CHECK(in.s.count(1, Event::link_down) == 0);
        in.s.run(1);
        CHECK(in.dropped_for(Cause::exchange_stalled) && in.s.state(1) == State::joining);
        Solo out(o); out.link(); out.empty_stream(1); out.s.run(9999);     // the peer's stream is through; nobody takes the engine's
        CHECK(out.s.count(1, Event::link_down) == 0);
        out.s.run(1);
        CHECK(out.dropped_for(Cause::exchange_stalled));
        Solo slow(o); slow.link(); slow.drain();    // each frame of the stream counts as progress
        slow.s.run(9000); slow.hand(Solo::msg(Type::xbegin, 1, 1)); slow.s.run(9000);
        CHECK(slow.s.count(1, Event::link_down) == 0);
        slow.hand(Solo::msg(Type::xend, 1)); slow.s.run(25000);
        CHECK(slow.s.count(1, Event::link_down) == 0 && slow.s.state(1) == State::serving);
    }
    {   // a peer sends the streams of its stores one after the other: while one moves, the next is waited for
        SimOptions o; o.stores = {plain("s"), plain("t")}; o.timing.keepalive = 30000;
        Solo p(o); p.engine().link_up(2, p.now());
        rl::Msg hello = p.hello(); hello.stores = 2; p.hand(hello);
        rl::Msg second = p.store_hello(1); second.store = 1; second.name = "t";
        second.shape = rl::shape_of(p.s.spec(1).stores[1].config);
        p.hand(p.store_hello(1)); p.hand(second);
        CHECK(p.s.count(1, Event::store_refused, 1) == 0 && p.s.count(1, Event::exchange_begin, 1) == 1);
        const std::vector<rl::Msg> sent = p.drain();   // this node's two streams, whole
        CHECK(sent.size() == 7 && sent[3].type == Type::xbegin && sent[4].type == Type::xend && sent[6].type == Type::xend && sent[6].store == 1);
        p.hand(Solo::msg(Type::xbegin, 1, 1));      // the first store's stream; of the second, nothing yet
        for (int i = 0; i < 6; ++i) {
            p.s.run(4000);
            rl::Msg chunk = Solo::msg(Type::xchunk, 1); chunk.items = {p.record("k" + std::to_string(i), "v")};
            p.hand(chunk);
        }
        CHECK(p.s.count(1, Event::link_down) == 0 && p.s.store(1, 0).records() == 6);   // 24 seconds, and the bound is 10
        rl::Msg end = Solo::msg(Type::xend, 1); end.count = 6; p.hand(end);
        CHECK(p.s.state(1, 0) == State::serving && p.s.state(1, 1) == State::joining);
        for (int i = 0; i < 3; ++i) {               // a ping is no part of any stream
            p.s.run(3000);
            rl::Msg ping; ping.type = Type::ping; ping.wall_ms = p.s.wall(1); p.hand(ping);
        }
        CHECK(p.s.count(1, Event::link_down) == 0);
        p.s.run(999); CHECK(p.s.count(1, Event::link_down) == 0);
        p.s.run(1);                                 // ten seconds after the last frame of a stream
        CHECK(p.dropped_for(Cause::exchange_stalled));
        CHECK(p.s.state(1, 1) == State::joining && p.s.state(1, 0) == State::serving);
    }
}

}  // namespace

// With no argument every group is run; with one, the group of that name.
int main(int argc, char** argv) {
    const std::string only = argc > 1 ? argv[1] : "";
    const auto wanted = [&only](const char* name) { return only.empty() || only == name; };
    if (wanted("starting")) starting();
    if (wanted("restarting")) restarting();
    if (wanted("splits")) splits();
    if (wanted("rounds")) rounds();
    if (wanted("failures")) failures();
    if (wanted("frames")) frames();
    return 0;
}
