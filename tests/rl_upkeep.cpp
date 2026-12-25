// SPDX-License-Identifier: Apache-2.0
// The planned re-handshake: link refresh and key rotation, the gap that keeps
// batches and sequence numbers, and the resume.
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

rl::Now now_of(const Sim& s, unsigned node) { return s.now_of(node); }

// Rounds that ended, over both nodes.
unsigned exchanges(const Sim& s) { return s.count(1, Event::exchange_end) + s.count(2, Event::exchange_end); }

// Links that went down, over both nodes. A planned gap reports none.
unsigned link_downs(const Sim& s) { return s.count(1, Event::link_down) + s.count(2, Event::link_down); }

std::string rehandshake_frame() {
    rl::Msg m;
    m.type = rl::Type::rehandshake;
    m.code = 1;
    std::string out;
    rl::encode(m, out);
    return out;
}

void brief() {
    if (wanted("refresh_under_load")) {   // refresh under load: no state change, no round, no failed write, writes made in the gap delivered
        SimOptions o; o.timing.refresh = 2000; o.timing.refresh_stagger = 100;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); auto before = exchanges(s); int bad = 0;
        for (int i = 0; i < 600; ++i) { bad += s.create(1 + i % 2, "c" + std::to_string(i % 2), "k" + std::to_string(i), "v").result != rl::Result::ok;
                                        s.touch(1 + i % 2, "c" + std::to_string(i % 2), 900); s.run(20); }
        CHECK(s.settle() && bad == 0 && s.count(1, Event::rehandshake_end) >= 4 && exchanges(s) == before && link_downs(s) == 0);
        CHECK(count_states(s, 1, State::joining) == 1 && same(s, 1, 2));
    }
    if (wanted("no_resume")) {   // a re-handshake that does not come back is a loss like any other
        SimOptions o; o.strict = true; o.timing.refresh = 2000; o.timing.refresh_stagger = 1; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.run(1990); s.cut_after_next(1, 2, rl::Type::rehandshake_ack); s.run(4000);
        CHECK(last_down(s, 1) == Cause::resume_failed && s.state(1) == State::frozen);
    }
    if (wanted("both_ask")) {   // both ends ask at the same instant: one re-handshake, and no loss
        SimOptions o; o.strict = true; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle()); auto before = exchanges(s);
        s.engine(1).request_rehandshake(2, 2, now_of(s, 1)); s.engine(2).request_rehandshake(1, 2, now_of(s, 2));
        CHECK(s.create(2, "c", "k", "v").result == rl::Result::ok && s.settle());
        for (unsigned n : {1u, 2u}) CHECK(s.count(n, Event::rehandshake_end) == 1 && s.state(n) == State::serving);
        CHECK(link_downs(s) == 0 && exchanges(s) == before && s.read(1, "c", "k").value == "v");
    }
    if (wanted("peer_restarted")) {   // the peer restarted during the gap: the resume fails and the same connection carries a fresh join
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); fill(s, 1, 10);
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1)); s.restart_after_next(2, rl::Type::rehandshake_ack);
        CHECK(s.settle() && downs(s, 1, Cause::resume_failed) == 1 && s.state(2) == State::serving && same(s, 1, 2));
    }
}

void directed() {
    if (wanted("silence_then_go")) {   // no answer within 2 * peer_wait: the start is given up and the batches go; a late go is honoured
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.hold_type(2, 1, rl::Type::rehandshake_ack, true);
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1)); CHECK(s.create(1, "c", "k", "v").result == rl::Result::ok);
        s.run(1000); CHECK(s.read(2, "c", "k").result == rl::Result::missing);   // the batch waits while node 1 asks
        s.run(1000); CHECK(s.read(2, "c", "k").result == rl::Result::ok && s.count(1, Event::rehandshake_begin) == 0);
        s.hold_type(2, 1, rl::Type::rehandshake_ack, false); CHECK(s.settle());
        for (unsigned n : {1u, 2u}) CHECK(s.count(n, Event::rehandshake_end) == 1 && last_of(s, n, Event::rehandshake_end).a == 1);
        CHECK(link_downs(s) == 0 && s.count(1, Event::peer_lost) == 0);
        CHECK(s.create(1, "c", "k2", "v").result == rl::Result::ok && s.settle() && same(s, 1, 2));   // seq goes on
    }
    if (wanted("delete_in_gap")) {   // a delete made while the link is quiet goes after the resume, and its ack forgets the entry
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1)); CHECK(s.remove(1, "c", "k").result == rl::Result::ok && s.kept(1) == 1);
        CHECK(s.settle() && s.count(1, Event::rehandshake_end) == 1 && link_downs(s) == 0);
        CHECK(s.kept(1) == 0 && s.read(2, "c", "k").result == rl::Result::missing && same(s, 1, 2));
    }
    if (wanted("go_after_not_now")) {   // a go that follows a not now still queued goes behind every write sealed before it
        SimOptions o; o.timing.refresh_stagger = 1; Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.cut(1, 2); s.hold_type(1, 2, rl::Type::xend, true); s.heal(1, 2); s.run(200);   // node 2's round stays open
        const unsigned before = link_downs(s);
        s.stall(2, 1, true);
        for (int i = 0; i < 3; ++i) { CHECK(s.create(2, "c", "a" + std::to_string(i), "v").result == rl::Result::ok); s.run(150); }
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1));   // its rehandshake waits behind the held xend
        s.inject(1, 2, rehandshake_frame()); s.run(5);         // an earlier ask, answered not now behind node 2's writes
        CHECK(s.create(2, "c", "b", "v").result == rl::Result::ok);   // still open when the go seals it
        s.run(1); s.hold_type(1, 2, rl::Type::xend, false); s.run(10); s.stall(2, 1, false);
        CHECK(s.settle() && s.count(1, Event::rehandshake_end) == 1);
        CHECK(s.create(2, "c", "d", "v").result == rl::Result::ok && s.settle());   // the seq after the gap
        CHECK(link_downs(s) == before && downs(s, 1, Cause::bad_frame) == 0 && same(s, 1, 2));
    }
    if (wanted("either_end_starts")) {   // the dialer redials at once whichever end starts: a back-off would outlast the resume
        for (unsigned starter : {1u, 2u}) {
            SimOptions o; o.listener = 1;
            o.timing.backoff_min = 4000; o.timing.backoff_max = 20000; o.timing.resume_wait = 1500;
            Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
            const unsigned other = 3 - starter;
            s.engine(starter).request_rehandshake(static_cast<uint16_t>(other), 1, now_of(s, starter));
            CHECK(s.settle());
            for (unsigned n : {1u, 2u}) CHECK(s.count(n, Event::rehandshake_end) == 1);
            CHECK(link_downs(s) == 0 && downs(s, 1, Cause::resume_failed) + downs(s, 2, Cause::resume_failed) == 0);
        }
    }
    if (wanted("waits_for_round")) {   // a due start waits while a round with the peer is open
        Sim s(1, {}); s.start(1); s.start(2); s.hold_type(1, 2, rl::Type::xend, true); s.run(200);
        s.engine(2).request_rehandshake(1, 2, now_of(s, 2)); s.run(200);
        CHECK(s.frames(2, 1, rl::Type::rehandshake) == 0);
        s.hold_type(1, 2, rl::Type::xend, false); CHECK(s.settle());
        CHECK(s.frames(2, 1, rl::Type::rehandshake) == 1 && s.count(2, Event::rehandshake_end) == 1);
        CHECK(last_of(s, 1, Event::rehandshake_end).a == 2 && link_downs(s) == 0);
    }
    // A start asked for while the connection is made but its hello not yet accepted, as after a key rotation
    // that completed meanwhile, stays due once the hello is accepted, at either end: the connection may
    // predate what the start was asked for.
    for (unsigned asker : {1u, 2u}) {
        if (!wanted(asker == 1 ? "asked_before_hello_lower" : "asked_before_hello_higher")) continue;
        const unsigned other = 3 - asker;
        Sim s(1, {}); s.hold_type(other, asker, rl::Type::hello, true); s.start(1); s.start(2); s.run(100);
        CHECK(s.count(asker, Event::link_up) == 0);                         // connected, the peer's hello held
        s.engine(asker).request_rehandshake(static_cast<uint16_t>(other), 2, now_of(s, asker));
        s.hold_type(other, asker, rl::Type::hello, false);
        CHECK(s.settle());
        CHECK(s.count(asker, Event::rehandshake_end) == 1 && last_of(s, asker, Event::rehandshake_end).a == 2);
        CHECK(s.count(other, Event::rehandshake_end) == 1 && link_downs(s) == 0);
        s.run(5000);
        CHECK(s.count(asker, Event::rehandshake_end) == 1);                 // and it was asked for once
    }
    // A requested start that was sent, and whose link was lost before any answer, ends with that
    // connection: the next connection postdates the request. The lower node's own refresh is due again
    // from the next hello (refresh 20 s here: two or more in 60 s), at either asker.
    for (unsigned asker : {1u, 2u}) {
        if (!wanted(asker == 1 ? "asked_then_lost_lower" : "asked_then_lost_higher")) continue;
        const unsigned other = 3 - asker;
        SimOptions o; o.timing.refresh = 20000; o.timing.refresh_stagger = 2000;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.hold_type(asker, other, rl::Type::rehandshake, true);
        s.engine(asker).request_rehandshake(static_cast<uint16_t>(other), 2, now_of(s, asker));
        s.run(50);
        s.cut(1, 2); s.run(12000);
        s.hold_type(asker, other, rl::Type::rehandshake, false);
        s.heal(1, 2); CHECK(s.settle());
        const unsigned before1 = s.count(1, Event::rehandshake_end), before2 = s.count(2, Event::rehandshake_end);
        s.run(60000);
        CHECK(s.count(1, Event::rehandshake_end) >= before1 + 2 && s.count(2, Event::rehandshake_end) >= before2 + 2);
    }
    // A requested re-handshake completes; the lower node's own refresh is due again after it (refresh 20 s:
    // two or more in 60 s), whichever node asked.
    for (unsigned asker : {1u, 2u}) {
        if (!wanted(asker == 1 ? "refresh_after_request_lower" : "refresh_after_request_higher")) continue;
        const unsigned other = 3 - asker;
        SimOptions o; o.timing.refresh = 20000; o.timing.refresh_stagger = 2000;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.engine(asker).request_rehandshake(static_cast<uint16_t>(other), 2, now_of(s, asker));
        CHECK(s.settle());
        const unsigned before = s.count(1, Event::rehandshake_end);
        CHECK(before >= 1);
        s.run(60000);
        CHECK(s.count(1, Event::rehandshake_end) >= before + 2);
    }
    if (wanted("asked_in_gap")) {   // a start asked for during a planned gap is made after the resume
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.hold_type(2, 1, rl::Type::hello, true);
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1));
        CHECK(s.run_until([&] { return s.count(1, Event::rehandshake_begin) == 1; }, 5000));
        s.engine(1).request_rehandshake(2, 2, now_of(s, 1));
        s.hold_type(2, 1, rl::Type::hello, false);
        CHECK(s.settle());
        s.run(5000); CHECK(s.settle());
        CHECK(s.count(1, Event::rehandshake_end) == 2 && last_of(s, 1, Event::rehandshake_end).a == 2);
    }
    // A start asked for on the connection made after a planned gap, before the peer's hello, when that
    // hello shows the peer restarted: the resume fails, but the same connection goes on as a new link and
    // may predate the request, so the start is still made.
    if (wanted("asked_then_resume_failed")) {
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.hold_type(2, 1, rl::Type::hello, true);
        s.engine(1).request_rehandshake(2, 1, now_of(s, 1)); s.restart_after_next(2, rl::Type::rehandshake_ack);
        CHECK(s.run_until([&] { return s.count(1, Event::rehandshake_begin) == 1; }, 5000));
        s.run(200);                                                          // the new connection is made
        s.engine(1).request_rehandshake(2, 2, now_of(s, 1));
        s.hold_type(2, 1, rl::Type::hello, false);
        CHECK(s.settle() && downs(s, 1, Cause::resume_failed) == 1);
        s.run(5000); CHECK(s.settle());
        CHECK(s.count(1, Event::rehandshake_end) == 1 && last_of(s, 1, Event::rehandshake_end).a == 2);
    }
}

}  // namespace

// With no argument every case is run; with one, the case of that name.
int main(int argc, char** argv) {
    if (argc > 1) only = argv[1];
    brief();
    directed();
    return 0;
}
