// SPDX-License-Identifier: Apache-2.0
// Losing the peer in each two-node setting, Frozen and its thaw, serve_alone,
// the planned leave, and the two-server limit.
#include <string>

#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rl_sim.hpp"
#include "rs_check.hpp"

namespace {

using rl::Cause;
using rl::Event;
using rl::State;

// The case to run, or every case when empty.
std::string only;
bool wanted(const char* name) { return only.empty() || only == name; }

std::string bye_ack_frame() {
    rl::Msg m;
    m.type = rl::Type::bye_ack;
    std::string out;
    rl::encode(m, out);
    return out;
}

unsigned drops_of(const Sim& s, unsigned node) {
    unsigned total = 0;
    for (const std::string& call : s.calls(node))
        if (call == "drop") ++total;
    return total;
}

void loss() {
    if (wanted("available_crash")) {   // Available: a crash of the peer leaves the survivor serving
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 10); s.kill(2); s.run(12000);
        CHECK(s.state(1) == State::serving && s.count(1, Event::peer_lost) == 1 && s.create(1, "c", "n", "v").result == rl::Result::ok);
        CHECK(last_of(s, 1, Event::peer_lost).peer == 2);
    }
    if (wanted("strict_crash")) {   // Strict: the survivor freezes and keeps its copy; the returning node takes it and both serve
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 10); s.kill(2); s.run(12000);
        CHECK(s.state(1) == State::frozen && last_cause(s, 1) == Cause::peer_lost && s.read(1, "c", "k0").result == rl::Result::unavailable);
        CHECK(s.create(1, "c", "n", "v").result == rl::Result::unavailable && s.store(1).records() == 10);
        CHECK(s.touch(1, "c", 600) == rl::Result::unavailable);
        s.start(2); CHECK(s.settle() && s.state(1) == State::serving && s.state(2) == State::serving && same(s, 1, 2));
        CHECK(s.store(2).records() == 10);
    }
    if (wanted("strict_split")) {   // Strict split: both freeze; on heal both relink, merge and serve
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 5);
        s.cut(1, 2); s.run(12000); CHECK(s.state(1) == State::frozen && s.state(2) == State::frozen);
        s.heal(1, 2); CHECK(s.settle() && s.state(1) == State::serving && s.count(1, Event::copy_discarded) == 0 && same(s, 1, 2));
    }
    if (wanted("relinked")) {   // a Frozen store becomes Joining with cause relinked before its store hello, and never times out
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.cut(1, 2); s.run(120000); CHECK(s.state(1) == State::frozen && s.state(2) == State::frozen);
        s.hold_type(2, 1, rl::Type::xbegin, true); s.heal(1, 2); s.run(100);
        CHECK(s.linked(1, 2) && s.state(1) == State::joining && last_cause(s, 1) == Cause::relinked);
        CHECK(s.read(1, "c", "k").result == rl::Result::unavailable);
        s.hold_type(2, 1, rl::Type::xbegin, false); CHECK(s.settle() && s.state(1) == State::serving);
    }
}

void leaving() {
    if (wanted("planned_leave")) {   // planned leave: the last writes and the bye reach the peer, which stays serving even when strict
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        for (int i = 0; i < 20; ++i) s.create(1, "c", "k" + std::to_string(i), "v");
        s.remove(1, "c", "k0"); s.engine(1).leave(s.now_of(1)); CHECK(s.run_until([&] { return s.engine(1).left(); }));
        CHECK(last_of(s, 1, Event::left).a == 1 && last_of(s, 1, Event::left).b == 1 && s.kept(1, 0) == 0);
        s.kill(1); s.run(12000); CHECK(s.state(2) == State::serving && s.count(2, Event::peer_left) == 1 && s.count(2, Event::peer_lost) == 0);
        CHECK(s.store(2).records() == 19 && s.read(2, "c", "k0").result == rl::Result::missing);
        CHECK(last_of(s, 2, Event::peer_left).peer == 1);
    }
    if (wanted("lost_bye_ack")) {   // a bye_ack that never comes: the leave ends within its setting, entries stay, the peer sees a loss
        SimOptions o; o.timing.leave = 4000; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.hold_type(2, 1, rl::Type::bye_ack, true); s.hold_type(1, 2, rl::Type::bye, true); s.hold_type(1, 2, rl::Type::write, true);
        s.remove(1, "c", "k"); s.engine(1).leave(s.now_of(1)); s.run(3999); CHECK(!s.engine(1).left()); s.run(1);
        CHECK(s.engine(1).left() && last_of(s, 1, Event::left).a == 0 && s.kept(1, 0) == 1);
        CHECK(s.count(1, Event::left) == 1);
        s.kill(1); s.run(12000); CHECK(s.count(2, Event::peer_lost) == 1);
    }
    if (wanted("no_link")) {   // a leave with no link up ends at once, and the node takes no new link
        Sim s(1, {}); s.start(1); s.run(31000); s.engine(1).leave(s.now_of(1)); CHECK(s.engine(1).left() && last_of(s, 1, Event::left).b == 0);
        CHECK(s.create(1, "c", "k", "v").result == rl::Result::unavailable);
        CHECK(s.touch(1, "c", 600) == rl::Result::unavailable && s.state(1) == State::serving);
        s.start(2); s.run(3000);
        CHECK(s.count(1, Event::link_up) == 0 && downs(s, 1, Cause::planned) >= 1 && s.count(1, Event::left) == 1);
    }
    if (wanted("sim_leave")) {   // Sim::leave waits for the engine to have left; the peer keeps serving, Available
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 3); s.touch(1, "c", 600);
        const int64_t expires = s.read(1, "c", "k0").expires;
        s.leave(1); s.run(12000);
        CHECK(s.state(2) == State::serving && s.count(2, Event::peer_left) == 1 && s.count(2, Event::peer_lost) == 0);
        CHECK(s.read(2, "c", "k0").expires == expires && s.store(2).records() == 3);
    }
    if (wanted("planned_close")) {   // the close that follows a leave, reported as planned, is no loss: Strict stays Serving
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.engine(1).leave(s.now_of(1)); CHECK(s.run_until([&] { return s.engine(1).left(); }));
        s.engine(1).link_down(2, Cause::planned, s.now_of(1));
        CHECK(s.state(1) == State::serving && s.count(1, Event::peer_lost) == 0);
    }
    if (wanted("leave_in_handshake")) {   // a leave while the link is still being made waits for it, and the peer sees a planned leave
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.cut(1, 2); s.run(100); s.engine(2).serve_alone(s.now_of(2)); CHECK(s.state(2) == State::serving);
        s.hold_type(2, 1, rl::Type::store_hello, true); s.heal(1, 2); s.run(5);   // node 1 is in the middle of the store hellos
        const unsigned lost = s.count(2, Event::peer_lost);                          // the cut's
        s.engine(1).leave(s.now_of(1)); CHECK(!s.engine(1).left());
        s.hold_type(2, 1, rl::Type::store_hello, false); CHECK(s.run_until([&] { return s.engine(1).left(); }));
        CHECK(last_of(s, 1, Event::left).a == 1 && s.count(2, Event::peer_left) == 1);
        s.kill(1); s.run(12000); CHECK(s.state(2) == State::serving && s.count(2, Event::peer_lost) == lost);
    }
    if (wanted("bye_ack_unasked")) {   // a bye_ack with no bye sent drops the link with bad_frame and acknowledges nothing
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.hold_type(1, 2, rl::Type::write, true); s.remove(1, "c", "k"); s.run(10);
        CHECK(s.kept(1, 0) == 1);
        s.inject(2, 1, bye_ack_frame()); s.run(10);
        CHECK(last_down(s, 1) == Cause::bad_frame && s.count(1, Event::dropped_frame) == 1);
        CHECK(s.kept(1, 0) == 1 && drops_of(s, 1) == 0 && s.count(1, Event::deletes_acked) == 0);
    }
}

void operator_and_limit() {
    if (wanted("serve_alone")) {   // Strict start with the peer silent: Joining until serve_alone, then Serving and empty
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.run(31000); CHECK(s.state(1) == State::joining);
        s.engine(1).serve_alone(s.now_of(1)); CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::by_operator && s.count(1, Event::started_empty) == 1);
        CHECK(s.count(1, Event::by_operator) == 1 && s.create(1, "c", "k", "v").result == rl::Result::ok);
    }
    if (wanted("serve_alone_frozen")) {   // serve_alone thaws a Frozen store too, with what it holds
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 4); s.kill(2); s.run(100);
        CHECK(s.state(1) == State::frozen);
        s.engine(1).serve_alone(s.now_of(1));
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::by_operator && s.read(1, "c", "k3").result == rl::Result::ok);
        CHECK(s.count(1, Event::by_operator) == 1 && s.count(1, Event::started_empty) == 1);   // the one at the start only
    }
    if (wanted("too_many_members")) {   // three or more members are refused at start
        SimOptions o; o.nodes = 3; CHECK(rl::Engine::validate(spec_of(1, o)) == Cause::too_many_members);
        Sim s(1, o); s.start(1); s.run(1000); CHECK(s.state(1) == State::failed && s.engine(1).reason(0) == Cause::too_many_members);
        CHECK(last_cause(s, 1) == Cause::too_many_members);
        s.start(2); s.run(1000);                       // and every link is refused with that cause
        CHECK(s.count(1, Event::link_up) == 0 && s.count(1, Event::link_refused) >= 1);
        CHECK(last_of(s, 1, Event::link_refused).cause == Cause::too_many_members);
    }
}

}  // namespace

// With no argument every case is run; with one, the case of that name.
int main(int argc, char** argv) {
    if (argc > 1) only = argv[1];
    loss();
    leaving();
    operator_and_limit();
    return 0;
}
