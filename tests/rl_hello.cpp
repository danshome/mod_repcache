// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
#include <string>
#include <vector>

#include "rl_engine.hpp"
#include "rl_impl.hpp"
#include "rl_msg.hpp"
#include "rl_sim.hpp"
#include "rs_check.hpp"

namespace rl {
// Reaches the engine's state, for what no peer can be made to produce yet.
struct EngineTestAccess {
    static Impl& impl(Engine& engine) { return *engine.impl_; }
};
}  // namespace rl

namespace {

using rl::Cause;
using rl::Event;
using rl::State;

void inject(Sim& sim, unsigned from, unsigned to, const std::string& frame) { sim.inject(from, to, frame); }

uint64_t wall_of(const Sim& sim, unsigned node) { return sim.wall(node); }

// The cause of the node's latest link_down, or none when it saw none.
Cause last_down(const Sim& sim, unsigned node) {
    Cause cause = Cause::none;
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == Event::link_down) cause = static_cast<Cause>(s.a);
    return cause;
}

unsigned downs(const Sim& sim, unsigned node, Cause cause) {
    unsigned total = 0;
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == Event::link_down && static_cast<Cause>(s.a) == cause) ++total;
    return total;
}

// The node's latest event of that kind.
Sim::Seen last_of(const Sim& sim, unsigned node, Event event) {
    Sim::Seen found{};
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == event) found = s;
    return found;
}

std::string xchunk_for_store(uint16_t store) {
    rl::Msg m;
    m.type = rl::Type::xchunk;
    m.store = store;
    m.round = 1;
    std::string out;
    rl::encode(m, out);
    return out;
}

std::string ping_frame(uint64_t wall_ms) {
    rl::Msg m;
    m.type = rl::Type::ping;
    m.wall_ms = wall_ms;
    std::string out;
    rl::encode(m, out);
    return out;
}

// The hello node `node` of a default pair would send, for a test to alter.
rl::Msg hello_of(const Sim& sim, unsigned node) {
    const rl::NodeSpec& spec = sim.spec(node);
    rl::Msg m;
    m.type = rl::Type::hello;
    m.proto = rl::protocol;
    m.node = spec.node;
    m.generation = 99;
    m.wall_ms = sim.wall(node);
    m.tolerance_s = 5;
    m.chunk_bytes = spec.chunk_bytes;
    m.members = spec.members;
    m.stores = static_cast<uint16_t>(spec.stores.size());
    return m;
}

std::string encoded(const rl::Msg& m) {
    std::string out;
    rl::encode(m, out);
    return out;
}

// Puts one counted answer for `peer` in the node's queue, as the engine does
// when it answers a peer about a store. It is a store_refuse for the node's
// first store, which the peer takes at any time once the link is up.
void queue_answer(Sim& sim, unsigned node, uint16_t peer) {
    rl::Impl& e = rl::EngineTestAccess::impl(sim.engine(node));
    rl::Msg m;
    m.type = rl::Type::store_refuse;
    m.store = 0;
    m.code = 1;
    rl::Frame f;
    f.type = m.type;
    rl::encode(m, f.bytes);
    f.counted = true;
    rl::Peer* p = e.find(peer);
    CHECK(p != nullptr);
    e.send(*p, std::move(f), rl::Now{sim.wall(node), sim.now()});
}

// Hands a frame straight to the node's engine, as a carrier that does not ask
// can_receive first would.
void hand(Sim& sim, unsigned from, unsigned to, const std::string& frame) {
    sim.engine(to).received(static_cast<uint16_t>(from), reinterpret_cast<const unsigned char*>(frame.data()),
                            frame.size(), rl::Now{sim.wall(to), sim.now()});
}

// What a node does with one hello, on a connection nothing else carries: the
// link is brought up on the engine itself, the hello is handed to it, and
// what it then has to send is read back.
struct Answered {
    unsigned wire = 0;            // the reason of the refuse it queued, 0 when it queued none
    Cause cause = Cause::none;    // what it remembers for the peer afterwards
    bool accepted = false;
};

Answered answer_to(void (*change)(rl::Msg&)) {
    Sim s(1, {});
    s.start(1);
    const rl::Now now{wall_of(s, 1), s.now()};
    s.engine(1).link_up(2, now);
    rl::Msg m = hello_of(s, 2);
    change(m);
    hand(s, 2, 1, encoded(m));
    Answered out;
    out.cause = s.engine(1).reason(0);
    out.accepted = s.count(1, Event::link_up) == 1;
    CHECK(s.count(1, Event::dropped_frame) == 0);
    CHECK(s.count(1, Event::link_refused) == (out.accepted ? 0u : 1u));
    CHECK(s.count(1, Event::link_down) == (out.accepted ? 0u : 1u));
    if (!out.accepted) CHECK(last_down(s, 1) == out.cause);
    std::string frame;
    unsigned taken = 0;
    while (s.engine(1).next_frame(2, frame, now)) {
        rl::Msg got;
        CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(),
                         s.engine(1).frame_limit(), got));
        // Its own hello first, then either the refusal or its store hello.
        if (taken == 0) CHECK(got.type == rl::Type::hello);
        if (taken == 1) CHECK(got.type == (out.accepted ? rl::Type::store_hello : rl::Type::refuse));
        if (got.type == rl::Type::refuse) out.wire = got.code;
        ++taken;
    }
    CHECK(taken == 2);
    return out;
}

bool refused_as(void (*change)(rl::Msg&), Cause cause, unsigned wire) {
    const Answered a = answer_to(change);
    return !a.accepted && a.cause == cause && a.wire == wire;
}

// What node 1's store makes, at node 1's present time, of a record that
// carries the stamp given.
rs::Status merged_from(Sim& sim, const rs::Stamp& stamp, unsigned number) {
    rs::Item item;
    item.kind = rs::Item::record;
    item.context = "c";
    item.key = "k" + std::to_string(number);
    item.value = "v";
    item.version = 1;
    item.stamp = stamp;
    item.incarnation = stamp;
    item.expires = static_cast<int64_t>(sim.wall(1) / 1000) + 60;
    return sim.store(1).merge(item, static_cast<int64_t>(sim.wall(1) / 1000));
}

// A store whose own store hello is larger than the two smallest items its
// link allowance must have room for: the name is as long as a name may be and
// an item is at most 68 bytes. `room` is what the allowance leaves beside the
// fixed part.
constexpr uint64_t small_item = 65 + 1 + 1 + 1;
constexpr uint64_t long_hello = 138;

SimOptions long_name(uint64_t room) {
    SimOptions o;
    o.stores = {plain(std::string(64, 'n'))};
    o.stores[0].config.max_context = 1;
    o.stores[0].config.max_key = 1;
    o.stores[0].config.classes[0].max_value = 1;
    o.stores[0].link_allowance = 4 * (65536 + 64) + 69632 + room;
    return o;
}

// Changes exactly one of the seven things a store's shape is made of.
void change_field(rs::Config& c, int field) {
    switch (field) {
        case 0: c.binding += "x"; break;
        case 1: c.classes[0].max_value += 1; break;
        case 2: c.contexts.emplace_back("special", 0u); break;
        case 3: c.max_key += 1; break;
        case 4: c.tombstone_seconds += 1; break;
        case 5: c.max_lifetime += 1; break;
        default: c.clock_tolerance -= 1; break;
    }
}

Cause refusal_for_changed_field(int field) {
    Sim s(1, {});
    s.edit(2, [field](rl::NodeSpec& n) { change_field(n.stores[0].config, field); });
    s.start(1);
    s.start(2);
    s.run(2000);
    CHECK(s.count(1, Event::store_refused) == 1 && s.count(2, Event::store_refused) == 1);
    CHECK(s.count(1, Event::link_refused) == 0 && s.engine(2).reason(0) == s.engine(1).reason(0));
    return s.engine(1).reason(0);
}

Cause expected_cause(int field) {
    const Cause causes[7] = {Cause::shape_binding,   Cause::shape_classes,  Cause::shape_contexts,
                             Cause::shape_limits,    Cause::shape_retention, Cause::shape_lifetime,
                             Cause::shape_tolerance};
    return causes[field];
}

void clean_pair() {
    {   // a clean pair: hello and store hello pass, nothing is refused
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        CHECK(s.count(1, Event::link_up) == 1 && s.count(1, Event::link_refused) == 0 && s.count(2, Event::store_refused) == 0);
        CHECK(s.frames(1, 2, rl::Type::hello) == 1 && s.frames(1, 2, rl::Type::store_hello) == 1);
        CHECK(s.linked(1, 2) && s.state(1) == State::serving && s.engine(1).reason(0) == Cause::quorum);
        CHECK(s.engine(1).idle() && s.engine(2).idle() && s.engine(1).link_usage(0).used == 0);
        Sim lone(1, {}); lone.start(1); lone.run(100);                     // a store that is Joining answers nothing
        CHECK(lone.state(1) == State::joining && lone.engine(1).reason(0) == Cause::start);
        CHECK(lone.read(1, "c", "k").result == rl::Result::unavailable);
        CHECK(lone.create(1, "c", "k", "v")->result == rl::Result::unavailable);
        CHECK(lone.touch(1, "c", 60) == rl::Result::unavailable);
    }
    {   // a pair settles once both hellos and every store hello are through, and every frame was announced
        Sim s(2, {});
        s.start(1);
        CHECK(s.settle() && s.now() == 0);          // a lone node is settled at once
        s.start(2);
        CHECK(!s.linked(1, 2) && s.settle() && s.linked(1, 2) && s.now() <= 10);
        CHECK(s.unannounced() == 0);
        s.run(60000);                               // keepalives go both ways and the link stays up
        CHECK(s.linked(1, 2) && s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0);
        CHECK(s.frames(1, 2, rl::Type::ping) >= 10 && s.frames(2, 1, rl::Type::pong) >= 10);
        CHECK(s.frames(1, 2, rl::Type::ping) <= 13 && s.unannounced() == 0);
        s.kill(2);                                  // the survivor is told, and settles alone
        CHECK(last_down(s, 1) == Cause::lost && s.settle() && s.engine(1).reason(0) == Cause::quorum);
        s.start(2);
        CHECK(s.settle() && s.linked(1, 2) && s.count(1, Event::link_up) == 2);
        s.cut(1, 2);
        CHECK(last_down(s, 2) == Cause::lost && s.settle() && !s.linked(1, 2));
        s.heal(1, 2);
        CHECK(!s.settle(0) && s.settle() && s.linked(1, 2));
    }
}

void link_refusals() {
    {   // clock skew is a link-level refusal and is remembered as the reason
        Sim s(1, {}); s.skew(2, 6001); s.start(1); s.start(2); s.run(40000);
        CHECK(s.count(1, Event::link_refused) >= 1 && s.state(1) == State::joining && s.engine(1).reason(0) == Cause::clock);
        CHECK(s.frames(1, 2, rl::Type::store_hello) == 0);                 // nothing of a store before the link is accepted
        CHECK(s.engine(2).reason(0) == Cause::clock && s.count(1, Event::link_up) == 0 && !s.settle(1000));
        CHECK(s.count(1, Event::link_refused) == downs(s, 1, Cause::clock));
        Sim near(1, {}); near.skew(2, 4990); near.start(1); near.start(2); near.run(2000);
        CHECK(near.linked(1, 2) && near.count(1, Event::link_refused) == 0);
    }
    {   // node number, member list and setting
        Sim s(1, {}); s.edit(2, [](rl::NodeSpec& n) { n.node = 7; n.members = {1, 7}; });
        s.start(1); s.start(2); s.run(2000); CHECK(s.engine(1).reason(0) == Cause::node);
        CHECK(s.engine(2).reason(0) == Cause::members);                    // each keeps the refusal it made itself
        SimOptions three; three.nodes = 3;
        Sim m(1, three); m.edit(2, [](rl::NodeSpec& n) { n.members = {1, 2, 3, 4}; }); m.start(1); m.start(2); m.run(2000);
        CHECK(m.count(1, Event::link_refused) == 0);                       // differs by one: a change in progress
        CHECK(m.linked(1, 2));
        Sim w(1, three); w.edit(2, [](rl::NodeSpec& n) { n.members = {1, 2, 4, 5}; }); w.start(1); w.start(2); w.run(2000);
        CHECK(w.engine(1).reason(0) == Cause::members);
        Sim t(1, {}); t.edit(2, [](rl::NodeSpec& n) { n.strict = true; }); t.start(1); t.start(2); t.run(2000);
        CHECK(t.engine(1).reason(0) == Cause::setting);
        SimOptions both; both.strict = true;                               // the setting is told, so two nodes that share it link
        Sim p(1, both); p.start(1); p.start(2);
        CHECK(p.settle() && p.linked(1, 2) && p.count(1, Event::link_refused) == 0 && p.count(2, Event::link_refused) == 0);
        CHECK(p.engine(1).reason(0) == Cause::quorum && p.engine(2).reason(0) == Cause::quorum);
    }
    {   // a refusal that only one side makes is remembered by the other, under the same cause
        Sim s(1, {}); s.start(1); s.start(2); s.run(0);                    // linked, both hellos still on their way
        rl::Msg later = hello_of(s, 2); later.proto = 2;
        inject(s, 2, 1, encoded(later)); s.run(10);
        CHECK(s.engine(1).reason(0) == Cause::version && s.engine(2).reason(0) == Cause::version);
        CHECK(s.count(1, Event::link_refused) == 1 && s.count(2, Event::link_refused) == 1);
        CHECK(last_down(s, 1) == Cause::version && last_down(s, 2) == Cause::version);
        CHECK(s.frames(1, 2, rl::Type::refuse) == 1 && s.frames(2, 1, rl::Type::refuse) == 0);
        CHECK(s.count(1, Event::dropped_frame) == 0);
        s.run(2000);                                                       // the next hello is accepted and clears it
        CHECK(s.linked(1, 2) && s.engine(1).reason(0) == Cause::quorum && s.engine(2).reason(0) == Cause::quorum);
    }
    {   // a key the transport refused is remembered the same way
        Sim s(1, {}); s.start(1);
        s.engine(1).link_down(2, Cause::pin, rl::Now{wall_of(s, 1), s.now()});
        CHECK(s.engine(1).reason(0) == Cause::pin && s.count(1, Event::link_refused) == 1 && s.count(1, Event::link_down) == 0);
    }
}

void clocks() {
    {   // the tolerance is the bound to the millisecond: at it the hello is taken, one past it refused
        Sim in(1, {}); in.skew(2, 4999); in.start(1); in.start(2); in.run(2000);    // node 2 reads 5000 ms
        CHECK(in.linked(1, 2) && in.count(1, Event::link_refused) == 0 && in.count(2, Event::link_refused) == 0);
        Sim out(1, {}); out.skew(2, 5000); out.start(1); out.start(2); out.run(2000);   // node 2 reads 5001 ms
        CHECK(!out.linked(1, 2) && out.count(2, Event::link_up) == 0 && out.engine(2).reason(0) == Cause::clock);
        CHECK(out.engine(1).reason(0) == Cause::clock);
        Sim part(1, {}); part.skew(2, 5600); part.start(1); part.start(2); part.run(2000);   // no part of a second is given on top
        CHECK(!part.linked(1, 2) && part.count(1, Event::link_up) == 0 && part.count(2, Event::link_up) == 0);
        CHECK(part.engine(1).reason(0) == Cause::clock && part.engine(2).reason(0) == Cause::clock);
    }
    {   // clocks that link are clocks whose stamps a store takes: at the widest difference, through every part of a second
        Sim s(1, {}); s.skew(2, 4999); s.start(1); s.start(2); s.run(100);
        CHECK(s.linked(1, 2));
        rs::Clock theirs(2);
        for (unsigned part = 0; part < 1000; ++part) {
            CHECK(merged_from(s, theirs.next(wall_of(s, 2)), part) == rs::Status::ok);
            s.run(1);
        }
        CHECK(s.linked(1, 2) && s.store(1).records() == 1000);
        // One millisecond wider and there is a moment in each second at which the stamp is not taken.
        while (wall_of(s, 1) % 1000 != 998) s.run(1);
        CHECK(merged_from(s, theirs.next(wall_of(s, 1) + 5001), 2000) == rs::Status::ok);
        s.run(1);
        CHECK(merged_from(s, theirs.next(wall_of(s, 1) + 5000), 2001) == rs::Status::ok);
        CHECK(merged_from(s, theirs.next(wall_of(s, 1) + 5001), 2002) == rs::Status::invalid);
    }
    {   // a store with a tolerance of 0 cannot share with a peer: it is Failed, and the node's other stores link without it
        const auto exact = [](rl::NodeSpec& n) { n.stores[0].config.clock_tolerance = 0; };
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.edit(1, exact); s.edit(2, exact); s.skew(2, 3000); s.start(1); s.start(2);
        CHECK(s.state(1, 0) == State::failed && s.engine(1).reason(0) == Cause::config && s.state(1, 1) == State::joining);
        CHECK(s.engine(1).link_usage(0).allowance == 0 && s.engine(1).link_usage(1).allowance > 0);
        CHECK(s.settle() && s.linked(1, 2) && s.count(1, Event::link_refused) == 0 && s.count(2, Event::link_refused) == 0);
        s.run(60000);                               // the tolerance of the stores that are left is the node's
        CHECK(s.linked(1, 2) && s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0);
        CHECK(s.frames(1, 2, rl::Type::store_hello) == 1 && s.state(1, 0) == State::failed && s.engine(1).reason(1) == Cause::quorum);
        Sim half(1, o); half.edit(1, exact); half.start(1); half.start(2); half.run(2000);   // the peer finds it absent
        CHECK(half.state(1, 0) == State::failed && half.state(2, 0) == State::joining && half.linked(1, 2));
        CHECK(half.engine(2).reason(0) == Cause::absent && half.engine(2).reason(1) == Cause::quorum);
        Sim spent(1, o);                            // nor does any other Failed store count towards the node's tolerance
        spent.edit(1, [](rl::NodeSpec& n) { n.stores[0].config.clock_tolerance = 1; n.stores[0].link_allowance = 4096; });
        spent.skew(2, 3000); spent.start(1); spent.start(2); spent.run(2000);
        CHECK(spent.engine(1).reason(0) == Cause::link_allowance && spent.linked(1, 2) && spent.count(2, Event::link_refused) == 0);
        SimOptions lone; lone.nodes = 1;            // a node that is the only member has no clock to differ from
        Sim a(1, lone); a.edit(1, exact); a.start(1);
        CHECK(a.state(1) == State::joining && a.engine(1).reason(0) == Cause::start && a.settle());
    }
    {   // a frame that waited in a slow link reads old, and is not taken for a wrong clock
        const auto tight = [](rl::NodeSpec& n) { n.stores[0].config.clock_tolerance = 2; };
        Sim s(1, {}); s.edit(1, tight); s.edit(2, tight); s.start(1); s.start(2); s.run(4000);
        const size_t pongs = s.frames(2, 1, rl::Type::pong);
        s.stall(1, 2, true); s.run(4500);           // node 1's ping and its pong wait more than twice the tolerance
        CHECK(s.frames(1, 2, rl::Type::ping) == 0 && s.frames(1, 2, rl::Type::pong) == 0);
        s.stall(1, 2, false); s.run(5);
        CHECK(s.frames(1, 2, rl::Type::ping) == 1 && s.frames(2, 1, rl::Type::pong) == pongs + 1);   // and the late ping is answered
        CHECK(s.linked(1, 2) && s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0);
        s.run(60000);
        CHECK(s.linked(1, 2) && s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0);
        s.stall(1, 2, true); s.run(10100);          // a link that stays silent is ended for that, under its own name
        CHECK(downs(s, 2, Cause::keepalive) == 1 && downs(s, 2, Cause::clock) == 0 && downs(s, 1, Cause::clock) == 0);
    }
    {   // the smaller of the two tolerances decides, whichever side has it: neither accepts the other's hello
        for (unsigned stricter : {1u, 2u}) {
            Sim s(1, {}); s.edit(stricter, [](rl::NodeSpec& n) { n.stores[0].config.clock_tolerance = 2; });
            s.skew(2, 3500); s.start(1); s.start(2); s.run(2000);
            CHECK(s.count(1, Event::link_up) == 0 && s.count(2, Event::link_up) == 0);
            CHECK(s.engine(1).reason(0) == Cause::clock && s.engine(2).reason(0) == Cause::clock);
            CHECK(s.count(1, Event::link_refused) == downs(s, 1, Cause::clock) && s.count(1, Event::link_refused) >= 1);
            CHECK(s.count(2, Event::link_refused) == downs(s, 2, Cause::clock) && s.count(2, Event::store_refused) == 0);
        }
        Sim wide(1, {}); wide.skew(2, 3500); wide.start(1); wide.start(2); wide.run(2000);   // and 5 s on both sides takes it
        CHECK(wide.linked(1, 2) && wide.count(1, Event::link_refused) == 0);
        const auto loose = [](rl::NodeSpec& n) { n.stores[0].config.clock_tolerance = 10; };   // a node's stores decide, not a default
        Sim far(1, {}); far.edit(1, loose); far.edit(2, loose); far.skew(2, 8000); far.start(1); far.start(2); far.run(2000);
        CHECK(far.state(1) == State::serving && far.linked(1, 2) && far.count(1, Event::link_refused) == 0);
    }
    {   // the clock is checked on a pong as on a ping
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        while (s.frames(1, 2, rl::Type::ping) == 0) s.run(1);
        // Both pings are in and were answered; both pongs are on their way.
        CHECK(s.now() < 5100 && s.frames(2, 1, rl::Type::ping) == 1);
        CHECK(s.frames(1, 2, rl::Type::pong) == 0 && s.frames(2, 1, rl::Type::pong) == 0);
        s.skew(2, -5002); s.run(1);                 // node 2's clock falls back; only a pong reaches it after that
        CHECK(s.frames(1, 2, rl::Type::pong) == 1 && s.frames(1, 2, rl::Type::ping) == 1);
        CHECK(downs(s, 2, Cause::clock) == 1 && downs(s, 1, Cause::clock) == 0 && s.count(2, Event::link_refused) == 0);
        CHECK(s.count(2, Event::dropped_frame) == 0 && last_down(s, 1) == Cause::closed);
        Sim in(1, {}); in.start(1); in.start(2); in.run(100);   // a pong that reads the whole tolerance ahead is taken
        while (in.frames(1, 2, rl::Type::ping) == 0) in.run(1);
        in.skew(2, -5001); in.run(1);
        CHECK(in.frames(1, 2, rl::Type::pong) == 1 && in.count(2, Event::link_down) == 0);
        Sim old(1, {}); old.start(1); old.start(2); old.run(100);   // and one that reads behind is not judged at all
        while (old.frames(1, 2, rl::Type::ping) == 0) old.run(1);
        old.skew(2, 60000); old.run(1);
        CHECK(old.frames(1, 2, rl::Type::pong) == 1 && old.count(2, Event::link_down) == 0);
    }
    {   // a node's tolerance is the smallest among its own stores, wherever that store stands
        for (unsigned strictest : {0u, 1u}) {
            SimOptions o; o.stores = {plain("s"), plain("t")};
            o.stores[strictest].config.clock_tolerance = 2;
            o.stores[1 - strictest].config.clock_tolerance = 10;
            Sim out(1, o); out.skew(2, 2000); out.start(1); out.start(2); out.run(2000);   // node 2 reads 2001 ms
            CHECK(!out.linked(1, 2) && out.count(2, Event::link_up) == 0 && out.count(2, Event::link_refused) >= 1);
            CHECK(out.engine(1).reason(0) == Cause::clock && out.engine(2).reason(0) == Cause::clock);
            Sim far(1, o); far.skew(2, 5000); far.start(1); far.start(2); far.run(2000);   // nor is it any value between the two
            CHECK(far.count(1, Event::link_up) == 0 && far.count(2, Event::link_up) == 0);
            CHECK(far.engine(1).reason(0) == Cause::clock && far.engine(2).reason(0) == Cause::clock);
            Sim in(1, o); in.skew(2, 1999); in.start(1); in.start(2); in.run(2000);
            CHECK(in.linked(1, 2) && in.count(1, Event::link_refused) == 0 && in.count(2, Event::link_refused) == 0);
            Sim told(1, o); told.start(1);          // and it is what the node says in its hello
            const rl::Now now{wall_of(told, 1), told.now()};
            told.engine(1).link_up(2, now);
            std::string frame; rl::Msg got;
            CHECK(told.engine(1).next_frame(2, frame, now));
            CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(),
                             told.engine(1).frame_limit(), got));
            CHECK(got.type == rl::Type::hello && got.tolerance_s == 2);
        }
    }
    {   // a ping carries its sender's clock: a node that is behind and gets no pong learns it from the peer's ping
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        s.hold_type(2, 1, rl::Type::pong, true); s.skew(2, 6001); s.run(4910);
        CHECK(s.frames(2, 1, rl::Type::ping) == 1 && s.frames(2, 1, rl::Type::pong) == 0);
        CHECK(downs(s, 1, Cause::clock) == 1 && s.count(1, Event::link_down) == 1 && downs(s, 2, Cause::clock) == 0);
    }
}

void dropped_links() {
    {   // a refusal the far end never reads does not keep a node busy once that end is gone
        Sim s(1, {}); s.skew(2, 6001); s.stall(1, 2, true); s.start(1); s.start(2); s.run(5);
        CHECK(s.count(1, Event::link_refused) == 1 && s.frames(1, 2, rl::Type::refuse) == 0);
        CHECK(s.engine(1).idle() && !s.engine(2).idle() && !s.settle(0));   // node 2 still waits for a hello
        s.kill(2);
        CHECK(s.settle() && s.engine(1).idle() && s.engine(1).reason(0) == Cause::clock);
        s.skew(2, 0); s.stall(1, 2, false); s.start(2);                     // the next link starts clean
        CHECK(s.settle() && s.linked(1, 2) && s.frames(1, 2, rl::Type::refuse) == 0 && s.frames(1, 2, rl::Type::hello) == 1);
        CHECK(s.engine(1).reason(0) == Cause::quorum && s.unannounced() == 0);
    }
    {   // the same when the pair is cut instead
        Sim s(1, {}); s.skew(2, 6001); s.stall(1, 2, true); s.start(1); s.start(2); s.run(5);
        CHECK(s.count(1, Event::link_refused) == 1 && s.frames(1, 2, rl::Type::refuse) == 0);
        s.cut(1, 2);
        CHECK(s.settle() && s.engine(1).idle() && s.engine(2).idle() && downs(s, 1, Cause::lost) == 0);
        s.skew(2, 0); s.stall(1, 2, false); s.heal(1, 2);
        CHECK(s.settle() && s.linked(1, 2) && s.frames(1, 2, rl::Type::refuse) == 0 && s.unannounced() == 0);
    }
    {   // and when the carrier gives up waiting for the far end to read it
        Sim s(1, {}); s.skew(2, 6001); s.stall(1, 2, true); s.start(1); s.start(2); s.run(Sim::drain_limit_ms + 5);
        CHECK(s.count(1, Event::link_refused) == 1 && s.frames(1, 2, rl::Type::refuse) == 0);   // closed, not yet linked again
        CHECK(s.engine(1).idle() && s.engine(2).idle() && downs(s, 2, Cause::hello_timeout) == 1);
        s.skew(2, 0); s.stall(1, 2, false);
        CHECK(s.settle() && s.linked(1, 2) && s.frames(1, 2, rl::Type::refuse) == 0 && s.count(1, Event::link_up) == 1);
    }
    {   // a link that is up with something still to send is not idle
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        CHECK(s.engine(1).idle());
        s.stall(1, 2, true); queue_answer(s, 1, 2); queue_answer(s, 1, 2); s.run(10);
        CHECK(!s.engine(1).idle() && !s.settle(100));
        s.stall(1, 2, false);
        CHECK(s.settle() && s.engine(1).idle() && s.frames(1, 2, rl::Type::store_refuse) == 2);
    }
}

void held_back() {
    {   // a peer is held back while more than 64 counted answers wait for it, and read again as they go
        Sim s(1, {}); s.start(1); s.start(2); s.run(100); s.stall(1, 2, true);
        for (int i = 0; i < 64; ++i) queue_answer(s, 1, 2);
        CHECK(s.engine(1).can_receive(2));
        queue_answer(s, 1, 2);
        CHECK(!s.engine(1).can_receive(2) && s.engine(2).can_receive(1));
        queue_answer(s, 1, 2);                      // the carrier takes one of the 66 and can deliver none
        const size_t pongs = s.frames(1, 2, rl::Type::pong);
        inject(s, 2, 1, ping_frame(wall_of(s, 2))); s.run(10);
        CHECK(!s.engine(1).can_receive(2) && !s.engine(1).idle());
        CHECK(s.count(1, Event::link_down) == 0 && s.count(1, Event::dropped_frame) == 0);   // the ping waits outside the engine
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(u.used == 0 && u.refused == 0);       // bounded by count, not charged
        s.stall(1, 2, false); s.run(200);
        CHECK(s.engine(1).can_receive(2) && s.frames(1, 2, rl::Type::store_refuse) == 66);
        CHECK(s.frames(1, 2, rl::Type::pong) == pongs + 1);                 // the ping was handed over once there was room
        CHECK(s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0 && s.count(2, Event::dropped_frame) == 0);
        CHECK(s.linked(1, 2) && s.settle() && s.engine(1).idle());
    }
    {   // a carrier that hands a frame over all the same loses the link; the queue does not grow
        Sim s(1, {}); s.start(1); s.start(2); s.run(100); s.stall(1, 2, true);
        for (int i = 0; i < 64; ++i) queue_answer(s, 1, 2);
        hand(s, 2, 1, ping_frame(wall_of(s, 2)));                           // 64 waiting: taken
        CHECK(s.count(1, Event::link_down) == 0 && s.engine(1).can_receive(2));
        queue_answer(s, 1, 2);
        hand(s, 2, 1, ping_frame(wall_of(s, 2)));                           // 65 waiting: not taken
        CHECK(s.count(1, Event::link_down) == 1 && last_down(s, 1) == Cause::queue_full);
        CHECK(s.count(1, Event::dropped_frame) == 0 && s.engine(1).idle());
        std::string frame;                          // nothing of it is left for the far end
        CHECK(!s.engine(1).next_frame(2, frame, rl::Now{wall_of(s, 1), s.now()}));
    }
    {   // a frame is taken up to the frame limit and not a byte beyond it
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        const size_t pongs = s.frames(1, 2, rl::Type::pong);
        rl::Impl& e = rl::EngineTestAccess::impl(s.engine(1));
        e.frame_limit = ping_frame(0).size();
        CHECK(s.engine(1).frame_limit() == 9);
        inject(s, 2, 1, ping_frame(wall_of(s, 2))); s.run(10);
        CHECK(s.count(1, Event::dropped_frame) == 0 && s.frames(1, 2, rl::Type::pong) == pongs + 1);
        e.frame_limit = ping_frame(0).size() - 1;
        inject(s, 2, 1, ping_frame(wall_of(s, 2))); s.run(10);
        CHECK(s.count(1, Event::dropped_frame) == 1 && last_down(s, 1) == Cause::bad_frame);
    }
}

void refusal_rules() {
    {   // each cause goes out under its own reason, and a hello that is right is not refused
        const Answered right = answer_to([](rl::Msg&) {});
        CHECK(right.accepted && right.wire == 0 && right.cause == Cause::start);
        CHECK(refused_as([](rl::Msg& m) { m.proto = 2; }, Cause::version, 1));
        CHECK(refused_as([](rl::Msg& m) { m.node = 3; m.members = {1, 2, 3}; }, Cause::node, 2));
        CHECK(refused_as([](rl::Msg& m) { m.members = {1, 2, 3, 4}; }, Cause::members, 3));
        CHECK(refused_as([](rl::Msg& m) { m.flags |= 0x01; }, Cause::setting, 4));
        CHECK(refused_as([](rl::Msg& m) { m.chunk_bytes = 32768; }, Cause::setting, 4));
        CHECK(refused_as([](rl::Msg& m) { m.wall_ms += 6000; }, Cause::clock, 5));
        CHECK(refused_as([](rl::Msg& m) { m.wall_ms -= 6000; }, Cause::clock, 5));
        CHECK(refused_as([](rl::Msg& m) { m.wall_ms += 5001; }, Cause::clock, 5));
        CHECK(refused_as([](rl::Msg& m) { m.wall_ms -= 5001; }, Cause::clock, 5));
        CHECK(answer_to([](rl::Msg& m) { m.wall_ms += 5000; }).accepted);
        CHECK(answer_to([](rl::Msg& m) { m.wall_ms -= 5000; }).accepted);
    }
    {   // a hello wrong in two ways is refused for the earlier of them: version, node, members, setting, clock
        CHECK(refused_as([](rl::Msg& m) { m.proto = 2; m.node = 3; m.members = {1, 2, 3}; }, Cause::version, 1));
        CHECK(refused_as([](rl::Msg& m) { m.node = 3; m.members = {1, 3, 4, 5}; }, Cause::node, 2));
        CHECK(refused_as([](rl::Msg& m) { m.members = {1, 2, 3, 4}; m.flags |= 0x01; }, Cause::members, 3));
        CHECK(refused_as([](rl::Msg& m) { m.members = {1, 2, 3, 4}; m.chunk_bytes = 32768; }, Cause::members, 3));
        CHECK(refused_as([](rl::Msg& m) { m.flags |= 0x01; m.wall_ms += 6000; }, Cause::setting, 4));
        CHECK(refused_as([](rl::Msg& m) { m.chunk_bytes = 32768; m.wall_ms += 6000; }, Cause::setting, 4));
        CHECK(refused_as([](rl::Msg& m) { m.proto = 2; m.node = 3; m.members = {1, 3, 4, 5}; m.flags |= 0x01; m.wall_ms += 6000; },
                         Cause::version, 1));
    }
    {   // a refusal that arrives is remembered under the cause its reason stands for
        const Cause causes[] = {Cause::version, Cause::node, Cause::members, Cause::setting, Cause::clock};
        SimOptions three; three.nodes = 3;          // the third member is never started, so the stores stay Joining
        for (unsigned reason = 1; reason <= 5; ++reason) {
            Sim s(1, three); s.start(1); s.start(2); s.run(100);
            CHECK(s.linked(1, 2) && s.engine(1).reason(0) == Cause::start);
            rl::Msg m; m.type = rl::Type::refuse; m.code = static_cast<uint8_t>(reason);
            inject(s, 2, 1, encoded(m));
            CHECK(s.engine(1).reason(0) == causes[reason - 1] && last_down(s, 1) == causes[reason - 1]);
            CHECK(s.count(1, Event::link_refused) == 1 && s.count(1, Event::link_down) == 1);
            CHECK(s.seen(1).back().cause == causes[reason - 1] && s.count(1, Event::dropped_frame) == 0);
            CHECK(s.engine(2).reason(0) == Cause::start);                  // node 2 refused nothing itself
        }
        Sim s(1, three); s.start(1); s.start(2); s.run(100);               // a reason of a later version
        rl::Msg m; m.type = rl::Type::refuse; m.code = 9;
        inject(s, 2, 1, encoded(m));
        CHECK(s.engine(1).reason(0) == Cause::version && s.count(1, Event::dropped_frame) == 0);
    }
    {   // a node that has refused a hello takes nothing more on that connection: its own refusal stands
        Sim s(1, {}); s.edit(2, [](rl::NodeSpec& n) { n.node = 7; n.members = {1, 7}; });
        s.stall(1, 2, true); s.start(1); s.start(2); s.run(5);             // the connection stays open, unread
        CHECK(s.engine(1).reason(0) == Cause::node && s.count(1, Event::link_refused) == 1 && s.count(1, Event::link_down) == 1);
        const size_t told = s.seen(1).size();
        const rl::LinkUsage before = s.engine(1).link_usage(0);
        rl::Msg m; m.type = rl::Type::refuse; m.code = 4;
        hand(s, 2, 1, encoded(m));                                         // a refusal with another reason
        CHECK(s.engine(1).reason(0) == Cause::node);
        hand(s, 2, 1, ping_frame(wall_of(s, 1)));
        hand(s, 2, 1, ping_frame(wall_of(s, 1) + 60000));
        rl::Msg right = hello_of(s, 1); right.node = 2;
        hand(s, 2, 1, encoded(right));                                     // the hello it would have accepted
        hand(s, 2, 1, std::string(1, '\x01'));                             // a frame that does not decode
        hand(s, 2, 1, xchunk_for_store(9));
        hand(s, 2, 1, std::string());
        CHECK(s.engine(1).reason(0) == Cause::node && s.seen(1).size() == told && s.count(1, Event::dropped_frame) == 0);
        CHECK(s.count(1, Event::link_up) == 0 && s.engine(1).idle());
        const rl::LinkUsage after = s.engine(1).link_usage(0);
        CHECK(after.used == before.used && after.peak == before.peak && after.refused == before.refused);
        std::string frame;                          // the hello is in flight; the refusal is all that is left to give
        const rl::Now now{wall_of(s, 1), s.now()};
        CHECK(s.engine(1).next_frame(2, frame, now) && frame.size() == 2 && frame[0] == '\x41' && frame[1] == 2);
        CHECK(!s.engine(1).next_frame(2, frame, now));
    }
    {   // the same after any other drop: nothing is taken and nothing is answered until the next link
        SimOptions three; three.nodes = 3;          // the third member is never started, so the stores stay Joining
        Sim s(1, three); s.start(1); s.start(2); s.run(100); s.stall(1, 2, true);
        hand(s, 2, 1, xchunk_for_store(9));
        CHECK(last_down(s, 1) == Cause::bad_frame && s.count(1, Event::dropped_frame) == 1);
        const size_t told = s.seen(1).size();
        hand(s, 2, 1, ping_frame(wall_of(s, 1)));
        hand(s, 2, 1, xchunk_for_store(9));
        rl::Msg m; m.type = rl::Type::refuse; m.code = 5;
        hand(s, 2, 1, encoded(m));
        CHECK(s.seen(1).size() == told && s.engine(1).reason(0) == Cause::start);
        std::string frame;                          // no pong
        CHECK(!s.engine(1).next_frame(2, frame, rl::Now{wall_of(s, 1), s.now()}));
        s.stall(1, 2, false); s.run(3000);          // and the next link is taken as any other
        CHECK(s.linked(1, 2) && s.count(1, Event::link_up) == 2 && s.count(1, Event::dropped_frame) == 1);
    }
    {   // the clock is checked on a ping whatever is checked on a pong: only the side that gets the ping drops
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        const size_t pongs = s.frames(1, 2, rl::Type::pong);
        inject(s, 2, 1, ping_frame(wall_of(s, 1) + 5000)); s.run(10);      // within the tolerance: answered
        CHECK(s.count(1, Event::link_down) == 0 && s.frames(1, 2, rl::Type::pong) == pongs + 1);
        inject(s, 2, 1, ping_frame(wall_of(s, 1) + 5001));
        CHECK(downs(s, 1, Cause::clock) == 1 && s.count(1, Event::link_down) == 1);
        CHECK(s.count(1, Event::link_refused) == 0 && s.count(1, Event::dropped_frame) == 0);
        s.run(10);
        CHECK(s.frames(1, 2, rl::Type::pong) == pongs + 1);                // and it is not answered
        CHECK(downs(s, 2, Cause::clock) == 0 && last_down(s, 2) == Cause::closed && s.count(2, Event::link_down) == 1);
        Sim early(1, {}); early.start(1); early.start(2); early.run(100);  // one that reads behind may only have been long on its way
        const size_t before = early.frames(1, 2, rl::Type::pong);
        inject(early, 2, 1, ping_frame(wall_of(early, 1) - 60000)); early.run(10);
        CHECK(early.count(1, Event::link_down) == 0 && early.frames(1, 2, rl::Type::pong) == before + 1);
    }
}

// One engine with a connection that carries only what the test hands it.
void engine_alone() {
    const auto take = [](Sim& s, rl::Type type) {
        std::string frame;
        return s.engine(1).next_frame(2, frame, rl::Now{wall_of(s, 1), s.now()}) && !frame.empty() &&
               static_cast<rl::Type>(static_cast<uint8_t>(frame[0])) == type;
    };
    const auto nothing = [](Sim& s) {
        std::string frame;
        return !s.engine(1).next_frame(2, frame, rl::Now{wall_of(s, 1), s.now()});
    };
    {   // a connection that ends without the engine asking leaves nothing to send
        Sim s(1, {}); s.start(1);
        const rl::Now now{wall_of(s, 1), s.now()};
        s.engine(1).link_up(2, now);
        CHECK(!s.engine(1).idle());
        s.engine(1).link_down(2, Cause::lost, now);
        CHECK(nothing(s) && s.engine(1).idle() && last_down(s, 1) == Cause::lost && s.count(1, Event::link_down) == 1);
        s.engine(1).link_down(2, Cause::closed, now);                      // told twice: reported once
        CHECK(s.count(1, Event::link_down) == 1);
    }
    {   // a key refused on a connection that is up takes the link down as well as being remembered
        Sim s(1, {}); s.start(1);
        const rl::Now now{wall_of(s, 1), s.now()};
        s.engine(1).link_up(2, now);
        s.engine(1).link_down(2, Cause::pin, now);
        CHECK(s.count(1, Event::link_refused) == 1 && s.count(1, Event::link_down) == 1 && last_down(s, 1) == Cause::pin);
        CHECK(s.engine(1).reason(0) == Cause::pin && nothing(s) && s.engine(1).idle());
    }
    {   // a store refusal still owed keeps the engine busy until the carrier has taken it
        Sim s(1, {}); s.start(1);
        s.engine(1).link_up(2, rl::Now{wall_of(s, 1), s.now()});
        rl::Msg m = hello_of(s, 2); m.stores = 0;                          // the peer hosts nothing
        hand(s, 2, 1, encoded(m));
        CHECK(s.count(1, Event::store_refused) == 1 && s.engine(1).reason(0) == Cause::absent);
        CHECK(take(s, rl::Type::hello) && take(s, rl::Type::store_hello) && !s.engine(1).idle());
        CHECK(take(s, rl::Type::store_refuse) && s.engine(1).idle() && nothing(s));
    }
    {   // what a node says of itself and of a store it hosts
        struct Quiet : rl::Host {
            std::shared_ptr<rs::Store> held;
            void ready(uint16_t) override {}
            void drop(uint16_t, Cause, bool) override {}
            void state(unsigned, State, Cause, uint64_t) override {}
            void store(unsigned, std::shared_ptr<rs::Store> given) override { held = std::move(given); }
            void event(Event, unsigned, uint16_t, uint64_t, uint64_t) override {}
        } host;
        rl::NodeSpec spec = spec_of(1);
        spec.generation = 0x1122334455667788ull;
        const rl::Now now{Sim::wall_base, 0};
        rl::Engine engine(spec, host, now);
        CHECK(host.held && engine.can_receive(2) && !engine.can_receive(9));   // nothing is taken from a node that is no member
        rs::Clock clock(1);
        for (const char* key : {"k", "l"}) {
            rs::Op op; op.kind = rs::Op::create; op.context = "c"; op.key = key; op.value = "v";
            op.expires = static_cast<int64_t>(now.wall_ms / 1000) + 60; op.stamp = clock.next(now.wall_ms);
            CHECK(host.held->apply(op, static_cast<int64_t>(now.wall_ms / 1000)) == rs::Status::ok);
        }
        engine.link_up(2, now);
        rl::Msg m; m.type = rl::Type::hello; m.proto = rl::protocol; m.node = 2; m.generation = 5; m.wall_ms = now.wall_ms;
        m.tolerance_s = 5; m.chunk_bytes = spec.chunk_bytes; m.members = {1, 2}; m.stores = 1;
        const std::string hello = encoded(m);
        engine.received(2, reinterpret_cast<const unsigned char*>(hello.data()), hello.size(), now);
        std::string frame; rl::Msg got;
        CHECK(engine.next_frame(2, frame, now));
        CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), engine.frame_limit(), got));
        CHECK(got.type == rl::Type::hello && got.proto == 1 && got.node == 1 && got.generation == 0x1122334455667788ull);
        CHECK(got.wall_ms == now.wall_ms && got.tolerance_s == 5 && got.chunk_bytes == 65536 && got.flags == 0);
        CHECK(got.members == std::vector<uint16_t>({1, 2}) && got.stores == 1);
        CHECK(engine.next_frame(2, frame, now));
        got = rl::Msg{};
        CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), engine.frame_limit(), got));
        CHECK(got.type == rl::Type::store_hello && got.store == 0 && got.round == 1 && got.name == "s");
        // Joining; not out of step for long, and never exchanged.
        CHECK(got.code == 1 && got.flags == 0x0a && got.count == 2 && got.shape == rl::shape_of(spec.stores[0].config));
        CHECK(!engine.next_frame(2, frame, now));
        // And of its clock: once it has sent nothing for the keepalive time it
        // queues a ping, which carries the time it was queued at.
        m = rl::Msg{}; m.type = rl::Type::store_hello; m.round = 1; m.name = "s"; m.code = 1;
        m.shape = rl::shape_of(spec.stores[0].config);
        const std::string theirs = encoded(m);
        engine.received(2, reinterpret_cast<const unsigned char*>(theirs.data()), theirs.size(), now);
        for (rl::Type next : {rl::Type::xbegin, rl::Type::xchunk, rl::Type::xend}) {   // the round opens, and it sends what it holds
            CHECK(engine.next_frame(2, frame, now) && static_cast<rl::Type>(static_cast<uint8_t>(frame[0])) == next);
        }
        const rl::Now early{now.wall_ms + 4999, 4999}, due{now.wall_ms + 5000, 5000}, later{now.wall_ms + 5007, 5007};
        engine.tick(early);
        CHECK(!engine.next_frame(2, frame, early));
        engine.tick(due);
        CHECK(engine.next_frame(2, frame, later));
        got = rl::Msg{};
        CHECK(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), engine.frame_limit(), got));
        CHECK(got.type == rl::Type::ping && got.wall_ms == due.wall_ms);
        CHECK(!engine.next_frame(2, frame, later));
    }
    {   // a store refusal is taken only once every store hello has come
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.start(1);
        s.engine(1).link_up(2, rl::Now{wall_of(s, 1), s.now()});
        rl::Msg m = hello_of(s, 2); m.stores = 2;
        hand(s, 2, 1, encoded(m));
        m = rl::Msg{}; m.type = rl::Type::store_hello; m.round = 1; m.name = "s"; m.code = 1;
        m.shape = rl::shape_of(plain("s").config);
        hand(s, 2, 1, encoded(m));
        CHECK(s.count(1, Event::link_down) == 0);
        m = rl::Msg{}; m.type = rl::Type::store_refuse; m.store = 0; m.code = 2;
        hand(s, 2, 1, encoded(m));
        CHECK(last_down(s, 1) == Cause::bad_frame && s.count(1, Event::dropped_frame) == 1);
        CHECK(s.count(1, Event::store_refused) == 0);
    }
}

void link_memory() {
    {   // a store hello that does not fit what is left of the allowance drops the link; nothing is taken beyond it
        for (uint64_t room : {2 * small_item, long_hello - 1}) {
            Sim s(1, long_name(room)); s.start(1); s.start(2);
            CHECK(s.state(1) == State::joining && s.engine(1).link_usage(0).refused == 0);
            s.run(60000);
            const rl::LinkUsage u = s.engine(1).link_usage(0);
            CHECK(u.refused >= 1 && u.used == 0 && u.peak == 0 && u.fixed + u.peak <= u.allowance);
            CHECK(downs(s, 1, Cause::queue_full) == u.refused && downs(s, 2, Cause::queue_full) >= 1);
            CHECK(s.count(1, Event::link_up) == u.refused);                // every accepted hello ended that way
            CHECK(!s.linked(1, 2) && s.frames(1, 2, rl::Type::store_hello) == 0 && s.frames(2, 1, rl::Type::store_hello) == 0);
            CHECK(s.count(1, Event::link_refused) == 0 && s.count(1, Event::dropped_frame) == 0);
            CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::start);
        }
        Sim s(1, long_name(long_hello)); s.start(1); s.start(2);            // one byte more and it fits, to the byte
        CHECK(s.settle() && s.linked(1, 2));
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(u.refused == 0 && u.used == 0 && u.peak == long_hello && u.fixed + u.peak == u.allowance);
        CHECK(s.count(1, Event::link_down) == 0 && s.frames(1, 2, rl::Type::store_hello) == 1);
    }
    {   // the second store hello of a store that has room for one: the first is given back when the link drops
        SimOptions o; o.nodes = 3;
        o.stores = long_name(0).stores;
        o.stores[0].link_allowance = 2 * (4 * (65536 + 64) + 69632) + 2 * long_hello - 1;
        Sim s(1, o); s.stall(1, 2, true); s.stall(1, 3, true); s.start(1); s.start(2); s.start(3); s.run(5);
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(u.refused == 1 && u.used == long_hello && u.peak == long_hello && u.fixed + u.peak <= u.allowance);
        CHECK(downs(s, 1, Cause::queue_full) == 1 && s.count(1, Event::link_up) == 2);
    }
    // What a queued store hello was charged is given back however its link ends.
    const auto queued = [](Sim& s) {
        s.stall(1, 2, true); s.start(1); s.start(2); s.run(5);             // node 1 has node 2's hello; its own waits
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        CHECK(s.count(1, Event::link_up) == 1 && s.frames(1, 2, rl::Type::hello) == 0);
        CHECK(u.used > 0 && u.used == u.peak && u.refused == 0);
        return u.used;
    };
    const auto given_back = [](Sim& s, uint64_t held) {
        const rl::LinkUsage u = s.engine(1).link_usage(0);
        return u.used == 0 && u.peak == held && u.refused == 0;
    };
    {   // the peer is gone
        Sim s(1, {}); const uint64_t held = queued(s);
        s.kill(2);
        CHECK(last_down(s, 1) == Cause::lost && given_back(s, held) && s.settle());
    }
    {   // the pair is cut
        Sim s(1, {}); const uint64_t held = queued(s);
        s.cut(1, 2);
        CHECK(last_down(s, 1) == Cause::lost && given_back(s, held) && s.settle());
    }
    {   // the node drops the link itself, for a frame it cannot take
        Sim s(1, {}); const uint64_t held = queued(s);
        inject(s, 2, 1, xchunk_for_store(9));
        CHECK(last_down(s, 1) == Cause::bad_frame && given_back(s, held));
    }
    {   // or because the peer's store hello never came; the peer itself waits longer and stays
        Sim s(1, {}); s.edit(2, [](rl::NodeSpec& n) { n.timing.peer_wait = 5000; });
        const uint64_t held = queued(s);
        s.run(800);
        CHECK(s.count(1, Event::link_down) == 1 && s.count(2, Event::link_down) == 0);
        CHECK(last_down(s, 1) == Cause::hello_timeout && given_back(s, held));
    }
    {   // or because the peer refused it
        Sim s(1, {}); const uint64_t held = queued(s);
        rl::Msg m; m.type = rl::Type::refuse; m.code = 4;
        inject(s, 2, 1, encoded(m));
        CHECK(last_down(s, 1) == Cause::setting && given_back(s, held));
    }
    {   // and with several stores and many losses in a row nothing is left behind
        SimOptions o; o.stores = {plain("s"), plain("t"), plain("u")};
        Sim s(1, o); s.stall(1, 2, true); s.start(1);
        for (int round = 0; round < 50; ++round) {
            s.start(2); s.run(5);
            for (unsigned store = 0; store < 3; ++store) CHECK(s.engine(1).link_usage(store).used > 0);
            s.kill(2);
            for (unsigned store = 0; store < 3; ++store) CHECK(s.engine(1).link_usage(store).used == 0);
        }
        CHECK(s.engine(1).link_usage(0).refused == 0 && s.engine(1).link_usage(0).peak <= long_hello);
    }
}

void store_refusals() {
    {   // a store-level mismatch refuses that store only, and both sides name the field
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.edit(2, [](rl::NodeSpec& n) { n.stores[1].config.classes[0].bytes += 1; });
        s.start(1); s.start(2); s.run(2000);
        CHECK(s.engine(1).reason(1) == Cause::shape_classes && s.engine(2).reason(1) == Cause::shape_classes);
        CHECK(s.engine(1).reason(0) == Cause::quorum && s.count(1, Event::link_refused) == 0);
        CHECK(s.count(1, Event::store_refused, 1) == 1 && s.count(2, Event::store_refused, 1) == 1);
        CHECK(s.count(1, Event::store_refused, 0) == 0 && s.linked(1, 2) && s.settle());
        for (auto field : {0, 1, 2, 3, 4, 5, 6}) CHECK(refusal_for_changed_field(field) == expected_cause(field));
        Sim a(1, o); a.edit(2, [](rl::NodeSpec& n) { n.stores.pop_back(); }); a.start(1); a.start(2); a.run(2000);
        CHECK(a.engine(1).reason(1) == Cause::absent);
        CHECK(a.frames(1, 2, rl::Type::store_refuse) == 1 && a.frames(2, 1, rl::Type::store_refuse) == 0);   // and the peer is told
        CHECK(a.engine(1).reason(0) == Cause::quorum && a.engine(2).reason(0) == Cause::quorum && a.linked(1, 2));
        a.kill(2);                                                         // a store refusal lasts as long as its link
        CHECK(a.engine(1).reason(1) == Cause::start);
    }
    {   // stores are matched by name, whatever their order
        SimOptions o; o.stores = {plain("s"), plain("t"), plain("u")};
        Sim s(1, o);
        s.edit(2, [](rl::NodeSpec& n) { n.stores = {plain("u"), plain("s"), plain("w")}; n.stores[0].config.max_lifetime = 60; });
        s.start(1); s.start(2); s.run(2000);
        CHECK(s.engine(1).reason(0) == Cause::quorum && s.engine(1).reason(1) == Cause::absent && s.engine(1).reason(2) == Cause::shape_lifetime);
        CHECK(s.engine(2).reason(0) == Cause::shape_lifetime && s.engine(2).reason(1) == Cause::quorum && s.engine(2).reason(2) == Cause::absent);
        CHECK(s.linked(1, 2) && s.count(1, Event::dropped_frame) == 0 && s.count(2, Event::dropped_frame) == 0);
    }
    {   // a store is named on a link by its place among the store hellos sent, which a Failed store ahead of it shifts
        SimOptions o; o.stores = {plain("a"), plain("s"), plain("t"), plain("u")};
        Sim s(1, o);
        s.edit(1, [](rl::NodeSpec& n) { n.stores[0].config.tombstone_seconds = 0; });
        s.edit(2, [](rl::NodeSpec& n) { n.stores[2].config.max_lifetime = 60; });
        s.start(1); s.start(2); s.run(2000);
        CHECK(s.state(1, 0) == State::failed && s.state(1, 1) == State::serving && s.linked(1, 2) && s.settle());
        CHECK(s.count(1, Event::dropped_frame) == 0 && s.count(2, Event::dropped_frame) == 0);
        CHECK(s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0);
        const Cause first[] = {Cause::config, Cause::quorum, Cause::shape_lifetime, Cause::quorum};
        const Cause second[] = {Cause::absent, Cause::quorum, Cause::shape_lifetime, Cause::quorum};
        for (unsigned store = 0; store < 4; ++store) {
            CHECK(s.engine(1).reason(store) == first[store] && s.engine(2).reason(store) == second[store]);
            CHECK(s.count(1, Event::store_refused, store) == (store == 2 ? 1u : 0u));
            CHECK(s.count(2, Event::store_refused, store) == (store == 0 || store == 2 ? 1u : 0u));
        }
        CHECK(last_of(s, 1, Event::link_up).a == 4 && last_of(s, 2, Event::link_up).a == 3);   // what each was told to expect
        CHECK(s.frames(1, 2, rl::Type::store_hello) == 3 && s.frames(2, 1, rl::Type::store_hello) == 4);
        CHECK(s.frames(1, 2, rl::Type::store_refuse) == 1 && s.frames(2, 1, rl::Type::store_refuse) == 2);
    }
}

void configuration() {
    {   // bad configuration: the store exists, Failed, and never changes
        Sim s(1, {}); s.edit(1, [](rl::NodeSpec& n) { n.stores[0].config.tombstone_seconds = 0; });
        s.start(1); s.start(2); s.run(60000);
        CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::config && s.read(1, "c", "k").result == rl::Result::unavailable);
        CHECK(s.linked(1, 2) && s.frames(1, 2, rl::Type::store_hello) == 0 && s.engine(2).reason(0) == Cause::absent);
        Sim l(1, {}); l.edit(1, [](rl::NodeSpec& n) { n.stores[0].link_allowance = 4096; }); l.start(1);
        CHECK(l.state(1) == State::failed && l.engine(1).reason(0) == Cause::link_allowance);
        rl::NodeSpec bad = spec_of(1); bad.members = {2, 3}; CHECK(rl::Engine::validate(bad) == Cause::config);
    }
    {   // every rule of the node's configuration
        CHECK(rl::Engine::validate(spec_of(1)) == Cause::none);
        const auto refused = [](void (*change)(rl::NodeSpec&)) {
            rl::NodeSpec n = spec_of(1);
            change(n);
            return rl::Engine::validate(n) == Cause::config;
        };
        CHECK(refused([](rl::NodeSpec& n) { n.node = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.members.clear(); }));
        CHECK(refused([](rl::NodeSpec& n) { n.members = {1, 2, 2}; }));
        CHECK(refused([](rl::NodeSpec& n) { n.members = {0, 1}; }));
        CHECK(refused([](rl::NodeSpec& n) { n.members.clear(); for (uint16_t i = 1; i <= 65; ++i) n.members.push_back(i); }));
        CHECK(!refused([](rl::NodeSpec& n) { n.members.clear(); for (uint16_t i = 64; i >= 1; --i) n.members.push_back(i); }));
        CHECK(refused([](rl::NodeSpec& n) { n.generation = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.stores.push_back(plain("s")); }));
        CHECK(refused([](rl::NodeSpec& n) { n.stores[0].name.clear(); }));
        CHECK(refused([](rl::NodeSpec& n) { n.stores[0].name.assign(65, 'n'); }));
        CHECK(!refused([](rl::NodeSpec& n) { n.stores[0].name.assign(64, 'n'); }));
        CHECK(refused([](rl::NodeSpec& n) { n.stores.clear(); for (int i = 0; i < 257; ++i) n.stores.push_back(plain("s" + std::to_string(i))); }));
        CHECK(!refused([](rl::NodeSpec& n) { n.stores.clear(); }));
        CHECK(refused([](rl::NodeSpec& n) { n.chunk_bytes = 1023; }));
        CHECK(!refused([](rl::NodeSpec& n) { n.chunk_bytes = 1024; }));
        CHECK(refused([](rl::NodeSpec& n) { n.strict = true; n.members = {1, 2, 3}; }));
        CHECK(!refused([](rl::NodeSpec& n) { n.strict = true; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.peer_wait = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.startup_wait = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.backoff_min = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.backoff_max = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.touch_batch = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.keepalive = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.refresh = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.refresh_stagger = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.resume_wait = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.exchange_stall = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.busy_retry = 0; }));
        CHECK(refused([](rl::NodeSpec& n) { n.timing.sweep = 0; }));
        CHECK(!refused([](rl::NodeSpec& n) { n.timing.resume_wait = 6 * n.timing.peer_wait - 1; }));
    }
    {   // an engine built from a configuration that is refused: every store Failed, every link refused
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.edit(1, [](rl::NodeSpec& n) { n.chunk_bytes = 100; });
        s.start(1); s.start(2); s.run(3000);
        CHECK(s.state(1, 0) == State::failed && s.state(1, 1) == State::failed && s.engine(1).reason(1) == Cause::config);
        CHECK(s.count(1, Event::link_refused) >= 1 && s.count(1, Event::link_up) == 0 && s.frames(1, 2, rl::Type::hello) == 0);
        CHECK(s.engine(1).frame_limit() == 1024 && s.engine(1).link_usage(0).allowance == 0 && !s.linked(1, 2));
        CHECK(s.state(2) == State::joining && downs(s, 2, Cause::closed) >= 1);
    }
    {   // what a store may use for its links, and the frame limit they share
        SimOptions o; o.stores = {plain("s"), plain("t")};
        Sim s(1, o);
        s.edit(1, [](rl::NodeSpec& n) { n.stores[1].config.classes.push_back(rs::ClassConfig{"big", uint64_t{64} << 20, 200000}); });
        s.start(1);
        const uint64_t limit = 65 + 255 + 1024 + 200000 + 64, fixed = 4 * limit + 69632;
        CHECK(s.engine(1).frame_limit() == limit);
        rl::LinkUsage u = s.engine(1).link_usage(0), v = s.engine(1).link_usage(1);
        CHECK(u.allowance == (uint64_t{1} << 20) && u.fixed == fixed && u.used == 0 && u.peak == 0 && u.refused == 0);
        CHECK(v.allowance == (uint64_t{65} << 20) / 8 && v.fixed == fixed && s.state(1, 0) == State::joining && s.state(1, 1) == State::joining);
        Sim tight(1, {});                           // room for the fixed part and two items, to the byte
        const uint64_t need = 4 * 65600 + 69632 + 2 * (65 + 255 + 1024 + 4096);
        tight.edit(1, [need](rl::NodeSpec& n) { n.stores[0].link_allowance = need; });
        tight.edit(2, [need](rl::NodeSpec& n) { n.stores[0].link_allowance = need - 1; });
        tight.start(1); tight.start(2);
        CHECK(tight.state(1) == State::joining && tight.state(2) == State::failed && tight.engine(2).reason(0) == Cause::link_allowance);
        CHECK(tight.engine(2).link_usage(0).allowance == need - 1 && tight.engine(2).link_usage(0).fixed == need - 2 * 5440);
        tight.run(100);                             // the store hello is charged while it waits and released when it is sent
        rl::LinkUsage w = tight.engine(1).link_usage(0);
        CHECK(w.used == 0 && w.peak > 0 && w.peak <= 138 && w.fixed + w.peak <= w.allowance && w.refused == 0);
    }
    {   // the seven shape words follow the seven things compared, and nothing else
        const rs::Config base = plain("s").config;
        CHECK(rl::shape_of(base) == rl::shape_of(plain("s").config));
        for (int field = 0; field < 7; ++field) {
            rs::Config changed = base;
            change_field(changed, field);
            const auto a = rl::shape_of(base), b = rl::shape_of(changed);
            for (int word = 0; word < 7; ++word) CHECK((a[word] != b[word]) == (word == field));
        }
        rs::Config one = base, two = base;          // the order the context rules were written in does not matter
        one.contexts = {{"a", 0u}, {"b", 0u}};
        two.contexts = {{"b", 0u}, {"a", 0u}};
        CHECK(rl::shape_of(one) == rl::shape_of(two) && rl::shape_of(one)[2] != rl::shape_of(base)[2]);
        rs::Config grace = base; grace.sweep_grace += 1;
        CHECK(rl::shape_of(grace)[4] != rl::shape_of(base)[4]);
        const auto differ_in = [](const rs::Config& one, const rs::Config& other, int only) {
            const auto a = rl::shape_of(one), b = rl::shape_of(other);
            for (int word = 0; word < 7; ++word)
                if ((a[word] != b[word]) != (word == only)) return false;
            return true;
        };
        rs::Config longer = base; longer.max_context += 1;                  // the other limit of the two
        CHECK(differ_in(base, longer, 3));
        rs::Config pair = base;                     // the same classes and rules, with other contexts sent elsewhere
        pair.classes.push_back(rs::ClassConfig{"second", uint64_t{1} << 20, 4096});
        pair.contexts = {{"special", 0u}};
        rs::Config rest = pair; rest.default_class = 1;
        CHECK(differ_in(pair, rest, 2));
        rs::Config moved = pair; moved.contexts[0].second = 1;              // or one named context
        CHECK(differ_in(pair, moved, 2) && rl::shape_of(moved)[2] != rl::shape_of(rest)[2]);
        rs::Config split = base, joined = base;     // a name cannot run into the one after it
        split.classes = {rs::ClassConfig{"ab", 1, 1}, rs::ClassConfig{"c", 1, 1}};
        joined.classes = {rs::ClassConfig{"a", 1, 1}, rs::ClassConfig{"bc", 1, 1}};
        CHECK(rl::shape_of(split)[1] != rl::shape_of(joined)[1]);
    }
    {   // a read is answered only by a store that is Serving
        rs::Config config = plain("s").config;
        rs::Store store(config);
        rs::Op op; op.kind = rs::Op::create; op.context = "c"; op.key = "k"; op.value = "v"; op.expires = 2000;
        rs::Clock clock(1); op.stamp = clock.next(1000000);
        CHECK(store.apply(op, 1000) == rs::Status::ok);
        for (State state : {State::failed, State::joining, State::frozen})
            CHECK(rl::read_gated(state, &store, "c", "k", 1000).result == rl::Result::unavailable);
        CHECK(rl::read_gated(State::serving, nullptr, "c", "k", 1000).result == rl::Result::unavailable);
        const rl::Read hit = rl::read_gated(State::serving, &store, "c", "k", 1000);
        CHECK(hit.result == rl::Result::ok && hit.value == "v" && hit.version == 1 && hit.expires == 2000);
        CHECK(rl::read_gated(State::serving, &store, "c", "other", 1000).result == rl::Result::missing);
    }
}

void hostile_frames() {
    {   // hostile frames
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        inject(s, /*from*/ 2, /*to*/ 1, xchunk_for_store(9));  s.run(10); CHECK(last_down(s, 1) == Cause::bad_frame);
        CHECK(s.count(1, Event::dropped_frame) == 1 && downs(s, 2, Cause::closed) == 1);
        CHECK(last_of(s, 1, Event::dropped_frame).a == 84 && last_of(s, 1, Event::dropped_frame).b == xchunk_for_store(9).size());
        Sim none(1, {}); none.start(1); none.start(2); none.run(100);       // of an empty frame there is nothing to tell
        inject(none, 2, 1, std::string());
        CHECK(none.count(1, Event::dropped_frame) == 1 && last_of(none, 1, Event::dropped_frame).a == 0 && last_of(none, 1, Event::dropped_frame).b == 0);
        Sim k(1, {}); k.start(1); k.start(2); k.run(100); k.stall(2, 1, true); k.run(10500); CHECK(downs(k, 1, Cause::keepalive) == 1);
        CHECK(k.count(1, Event::link_down) == 1 && downs(k, 2, Cause::clock) == 0);
        rl::NodeSpec slow = spec_of(1); slow.timing.resume_wait = 6 * slow.timing.peer_wait; CHECK(rl::Engine::validate(slow) == Cause::config);
        Sim h(1, {}); h.edit(1, [](rl::NodeSpec& n) { n.stores[0].config.tombstone_seconds = 40; n.stores[0].config.sweep_grace = 1; });   // half of 40 s is under the 23 s the default timings need
        h.start(1); CHECK(h.state(1) == State::failed && h.engine(1).reason(0) == Cause::config);
        Sim edge(1, {});                            // 23 s is not enough and a second more is
        edge.edit(1, [](rl::NodeSpec& n) { n.stores[0].config.tombstone_seconds = 46; n.stores[0].config.sweep_grace = 1; });
        edge.edit(2, [](rl::NodeSpec& n) { n.stores[0].config.tombstone_seconds = 47; n.stores[0].config.sweep_grace = 1; });
        edge.start(1); edge.start(2); CHECK(edge.state(1) == State::failed && edge.state(2) == State::joining);
        Sim c(1, {}); c.edit(2, [](rl::NodeSpec& n) { n.chunk_bytes = 32768; }); c.start(1); c.start(2); c.run(2000);
        CHECK(c.engine(1).reason(0) == Cause::setting && c.frames(1, 2, rl::Type::store_hello) == 0);
    }
    {   // every way a frame can be wrong for the moment it arrives in
        const auto dropped_for = [](const std::string& frame, uint64_t after_ms) {
            Sim s(1, {}); s.start(1); s.start(2); s.run(after_ms);
            inject(s, 2, 1, frame); s.run(10);
            return last_down(s, 1) == Cause::bad_frame && s.count(1, Event::dropped_frame) == 1 &&
                   s.count(1, Event::link_refused) == 0;
        };
        CHECK(dropped_for(ping_frame(Sim::wall_base), 0));                  // anything before the hello
        CHECK(dropped_for(std::string(1, '\x40'), 0));                      // a hello cut short
        CHECK(dropped_for(std::string(), 100));                             // an empty frame
        CHECK(dropped_for(std::string(1, '\x01'), 100));                    // an unknown type
        CHECK(dropped_for(std::string(65601, '\x42'), 100));                // longer than the frame limit
        CHECK(dropped_for(ping_frame(Sim::wall_base) + "x", 100));          // trailing bytes
        Sim s(1, {}); s.start(1); s.start(2); s.run(100);
        CHECK(dropped_for(encoded(hello_of(s, 2)), 100));                   // a second hello
        rl::Msg m; m.type = rl::Type::store_hello; m.round = 1; m.name = "s"; m.code = 1;
        CHECK(dropped_for(encoded(m), 100));                                // a store hello nobody announced
        m = rl::Msg{}; m.type = rl::Type::store_refuse; m.store = 1; m.code = 1;
        CHECK(dropped_for(encoded(m), 100));                                // a store the peer did not announce
        m = rl::Msg{}; m.type = rl::Type::key_offer;
        CHECK(dropped_for(encoded(m), 100));                                // the transport's own messages
        m.type = rl::Type::key_ack;
        CHECK(dropped_for(encoded(m), 100));
        m = rl::Msg{}; m.type = rl::Type::store_refuse; m.store = 0; m.code = 1;
        SimOptions three; three.nodes = 3;          // the third member is never started, so the stores stay Joining
        Sim r(1, three); r.start(1); r.start(2); r.run(100);
        inject(r, 2, 1, encoded(m)); r.run(10);                             // of a store it did announce: taken
        CHECK(r.count(1, Event::dropped_frame) == 0 && r.linked(1, 2) && r.engine(1).reason(0) == Cause::absent);
    }
    {   // store hellos that lie about their place: out of sequence, a later round, the same name twice
        const auto dropped_for = [](void (*change)(rl::Msg&)) {
            SimOptions o; o.stores = {plain("s"), plain("t")};
            Sim s(1, o); s.start(1); s.start(2);
            s.hold_type(2, 1, rl::Type::store_hello, true); s.run(5);       // node 1 has the hello and waits for two stores
            rl::Msg m; m.type = rl::Type::store_hello; m.round = 1; m.name = "s"; m.code = 1;
            m.shape = rl::shape_of(plain("s").config);
            inject(s, 2, 1, encoded(m));
            CHECK(s.count(1, Event::dropped_frame) == 0);
            m.store = 1; m.name = "t"; m.shape = rl::shape_of(plain("t").config);
            change(m);
            inject(s, 2, 1, encoded(m));
            return s.count(1, Event::dropped_frame) == 1 && last_down(s, 1) == Cause::bad_frame;
        };
        CHECK(!dropped_for([](rl::Msg&) {}));
        CHECK(dropped_for([](rl::Msg& m) { m.store = 0; }));
        CHECK(dropped_for([](rl::Msg& m) { m.store = 2; }));
        CHECK(dropped_for([](rl::Msg& m) { m.round = 2; }));
        CHECK(dropped_for([](rl::Msg& m) { m.name = "s"; }));
        CHECK(!dropped_for([](rl::Msg& m) { m.name = "elsewhere"; }));
    }
    {   // a clock that drifts apart after the hello is caught by the keepalive
        // by the node whose clock is behind, to which the other reads ahead
        for (unsigned behind : {1u, 2u}) {
            const unsigned ahead = 3 - behind;
            SimOptions three; three.nodes = 3;      // the third member is never started, so the stores stay Joining
            Sim s(1, three); s.start(1); s.start(2); s.run(100); s.skew(2, behind == 1 ? 6001 : -6001); s.run(4910);
            CHECK(downs(s, behind, Cause::clock) == 1 && s.count(behind, Event::link_down) == 1);
            CHECK(downs(s, ahead, Cause::clock) == 0 && downs(s, ahead, Cause::closed) == 1 && s.count(ahead, Event::link_down) == 1);
            CHECK(s.count(1, Event::link_refused) == 0 && s.count(2, Event::link_refused) == 0);
            CHECK(s.engine(1).reason(0) == Cause::start);                   // a drop is not a refusal until a hello is refused
            s.run(1000);                                                    // which the next one is, by both
            CHECK(s.count(1, Event::link_refused) >= 1 && s.engine(1).reason(0) == Cause::clock);
            CHECK(s.count(2, Event::link_refused) >= 1 && s.engine(2).reason(0) == Cause::clock);
        }
    }
    {   // a peer that says hello and then nothing is dropped, not waited for
        Sim s(1, {}); s.start(1); s.start(2); s.hold_type(2, 1, rl::Type::store_hello, true); s.run(2000);
        CHECK(downs(s, 1, Cause::hello_timeout) >= 1);
        Sim q(1, {}); q.start(1); q.start(2); q.stall(2, 1, true); q.run(800);   // nor one that never says hello
        CHECK(downs(q, 1, Cause::hello_timeout) == 1 && q.count(1, Event::link_up) == 0);
        Sim d(1, {}); d.delay(1, 2, 500, 500); d.start(1); d.start(2); d.run(2000);   // the store hellos have a wait of their own
        CHECK(d.linked(1, 2) && d.count(1, Event::link_down) == 0 && d.count(2, Event::link_down) == 0);
    }
    {   // a peer that floods and never reads cannot make the node queue more than one answer of a kind
        Sim s(1, {}); s.start(1); s.start(2); s.run(100); s.stall(1, 2, true);
        size_t pongs = s.frames(1, 2, rl::Type::pong);
        for (int i = 0; i < 100000; ++i) inject(s, 2, 1, ping_frame(wall_of(s, 2)));
        s.run(10);
        auto u = s.engine(1).link_usage(0);
        CHECK(u.used == 0 && u.fixed + u.peak <= u.allowance);
        s.stall(1, 2, false); s.run(10); CHECK(s.frames(1, 2, rl::Type::pong) == pongs + 1);
    }
    {   // two nodes that each refuse more stores than a peer may have answers waiting still finish their hellos:
        // a store refusal is owed, not queued, so neither stops reading the other
        SimOptions o; o.stores.clear();
        for (int i = 0; i < 70; ++i) o.stores.push_back(plain("s" + std::to_string(i)));
        Sim s(1, o);
        s.edit(2, [](rl::NodeSpec& n) { for (rl::StoreSpec& store : n.stores) store.config.binding += "x"; });
        s.start(1); s.start(2); s.run(1);           // both hellos are through
        s.stall(1, 2, true); s.run(99);             // node 1 goes on reading, and sends nothing
        CHECK(s.engine(1).can_receive(2) && s.frames(2, 1, rl::Type::store_hello) == 70 && !s.engine(1).idle());
        CHECK(s.count(1, Event::store_refused, 69) == 1 && s.frames(1, 2, rl::Type::store_refuse) == 0);
        rl::LinkUsage held = s.engine(1).link_usage(3);
        CHECK(held.used > 0 && held.used == held.peak);                     // its store hello waits, and is paid for
        s.stall(1, 2, false); s.run(300);
        CHECK(s.frames(1, 2, rl::Type::store_refuse) == 70 && s.frames(2, 1, rl::Type::store_refuse) == 70);
        CHECK(s.linked(1, 2) && s.engine(1).reason(69) == Cause::shape_binding && s.engine(2).reason(69) == Cause::shape_binding);
        CHECK(s.count(1, Event::link_down) == 0 && s.count(2, Event::link_down) == 0 && s.settle());
        CHECK(s.engine(1).link_usage(3).used == 0 && s.unannounced() == 0);
    }
}

}  // namespace

int main() {
    clean_pair();
    link_refusals();
    clocks();
    dropped_links();
    held_back();
    refusal_rules();
    engine_alone();
    link_memory();
    store_refusals();
    configuration();
    hostile_frames();
    CHECK(rl::backoff_ms(0, rl::Timing{}, 0) == 100 && rl::backoff_ms(0, rl::Timing{}, 100) == 200);
    CHECK(rl::backoff_ms(40, rl::Timing{}, 0) == 2500 && rl::backoff_ms(40, rl::Timing{}, 2500) == 5000);
    rl::Timing wide; wide.backoff_min = 0x80000000u; wide.backoff_max = 0xffffffffu;
    CHECK(rl::backoff_ms(16, wide, 0) == 0x7fffffffu && rl::backoff_ms(1, wide, 0xffffffffull) <= 0xffffffffu);
    return 0;
}
