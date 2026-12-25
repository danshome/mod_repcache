// SPDX-License-Identifier: Apache-2.0
// Losing the peer in each two-node setting, Frozen and its thaw, serve_alone,
// the planned leave, a store failed while running, and the two-server limit.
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

std::string bye_frame(uint8_t code) {
    rl::Msg m;
    m.type = rl::Type::bye;
    m.code = code;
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

// The sweeps of the vanish cases: the grid steps and records. At least three quarters of the planned
// points must be tried (the store still Joining when the peer vanishes), so that a change of merge
// pacing that moves a few points out does not fail the case.
constexpr unsigned vanish_two_k = 6, vanish_two_d = 23;
constexpr int vanish_two_records = 600;
constexpr unsigned vanish_slow_d = 79;
constexpr int vanish_slow_records = 1500;

// Available, chunks of 1024 bytes, and a back-off of 35 s or more (backoff_min 70 s, backoff_max 80 s):
// no redial comes within startup_wait, and a drop that is an answer waits backoff_max.
SimOptions long_backoff() {
    SimOptions o;
    o.chunk_bytes = 1024;
    o.timing.backoff_min = 70000;
    o.timing.backoff_max = 80000;
    return o;
}

// Links the pair, then restarts node 1 behind node 2, which serves `records` records of `store` alone,
// over a link that takes min_ms to max_ms each way. Node 1 has never served and starts to merge.
void restart_behind(Sim& s, int records, uint32_t min_ms, uint32_t max_ms, unsigned store = 0) {
    s.start(1); s.start(2); CHECK(s.settle());
    s.kill(1); s.run(100); s.engine(2).serve_alone(s.now_of(2));
    fill(s, 2, records, store);
    s.delay(1, 2, min_ms, max_ms);
    s.start(1);
}

// restart_behind with 300 records over a 20 ms link, until node 1, still Joining, has taken 3 xchunks.
void merging_behind(Sim& s) {
    restart_behind(s, 300, 20, 20);
    CHECK(s.run_until([&] { return s.frames(2, 1, rl::Type::xchunk) >= 3; }) && s.state(1) == State::joining);
}

// After node 1's drop that is an answer: node 2 is gone, node 1 stays Joining with reason `why` until
// backoff_max (80 s) has passed, then serves alone.
void alone_after_answer(Sim& s, Cause why) {
    s.kill(2); s.run(79000);
    CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == why);
    s.run(2000);
    CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone);
}

// Node 2's redial merges: node 1 serves by the merge, on its second link, with node 2's copy.
void merges_on_next_link(Sim& s) {
    CHECK(s.run_until([&] { return s.state(1) == State::serving; }, 60000));
    CHECK(last_cause(s, 1) != Cause::alone && s.count(1, Event::link_up) == 2 && same(s, 1, 2));
}

// Node 2 vanishes without closing: every frame both ways is held until node 1 ends the link, and node 2
// never comes back. Whether node 1 serves `store` `ms` later.
bool vanished_then_serves(Sim& s, unsigned store, uint64_t ms) {
    const unsigned before = s.count(1, Event::link_down);
    s.stall(1, 2, true); s.stall(2, 1, true);
    CHECK(s.run_until([&] { return s.count(1, Event::link_down) > before; }, 30000));
    s.kill(2); s.run(ms);
    return s.state(1, store) == State::serving;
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
    if (wanted("leaving_peer")) {   // a peer that closes without a hello is no first contact: Available serves alone after startup_wait
        Sim s(1, {}); s.start(2); s.run(31000); CHECK(s.state(2) == State::serving);
        s.engine(2).leave(s.now_of(2)); s.start(1); s.run(2000);
        CHECK(s.count(1, Event::link_up) == 0 && s.state(1) == State::joining);   // connected, closed, never answered
        s.kill(2); s.run(31000);
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone && s.count(1, Event::started_empty) == 1);
    }
    if (wanted("refused_pin")) {   // a key refused before any hello is an answer: the node stays Joining past startup_wait
        Sim s(1, {}); s.start(1); s.engine(1).link_down(2, Cause::pin, s.now_of(1)); s.run(31000);
        CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::pin);
    }
    if (wanted("refused_after_hello")) {   // a refusal sent after this side took the peer's hello is an answer, not a loss
        // Node 1 is 5300 ms ahead and each frame takes 600 ms: node 1 reads node 2's hello 5900 ms behind and
        // refuses; node 2 reads node 1's 4700 ms ahead, takes it, then gets the refuse. The back-off outlasts
        // startup_wait, so no later link answers for it.
        SimOptions o; o.timing.backoff_min = 30000; o.timing.backoff_max = 40000;
        Sim s(1, o); s.delay(1, 2, 600, 600); s.skew(1, 5300); s.start(1); s.start(2);
        s.run(10000);
        CHECK(s.count(2, Event::link_up) >= 1 && s.count(2, Event::link_refused) >= 1 && s.count(1, Event::link_up) == 0);
        s.run(30000);
        CHECK(s.state(2) == State::joining && s.engine(2).reason(0) == Cause::clock);   // node 1 up and refusing
        s.kill(1); s.run(40000);
        CHECK(s.state(2) == State::joining && s.engine(2).reason(0) == Cause::clock);   // and after it is gone
    }
    // A never-served node mid-merge drops the link itself because the peer's clock reads ahead: in a ping,
    // in a pong, or in an item the peer stamped after its clock stepped ahead. The peer answered, so that is
    // no plain loss: the node waits the longer of startup_wait and backoff_max (80 s) from the drop, and
    // stays Joining, with reason clock, while the back-off (35 s or more) keeps the next link away. A clock
    // that is right again lets that link merge. _killed: the peer is gone after the drop, and the node
    // serves alone once the 80 s are up.
    for (const char* how : {"ping", "pong", "item"})
    for (const bool killed : {false, true}) {
        if (!wanted((std::string("clock_mid_merge_") + how + (killed ? "_killed" : "")).c_str())) continue;
        Sim s(1, long_backoff());
        merging_behind(s);
        const std::string mine(how);
        if (mine == "item") {
            s.skew(2, 8000);
            CHECK(s.create(2, "c", "ahead", "v").result == rl::Result::ok);
        } else {
            s.inject(2, 1, clock_frame(mine == "ping" ? rl::Type::ping : rl::Type::pong, s.wall(1) + 8000));
        }
        CHECK(s.run_until([&] { return downs(s, 1, Cause::clock) == 1; }, 5000));
        if (killed) {
            alone_after_answer(s, Cause::clock);
            continue;
        }
        s.run(31000);
        CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::clock && s.count(1, Event::link_up) == 1);
        CHECK(s.state(2) == State::serving);
        if (mine == "item") continue;   // node 2 still reads ahead: its next hello is refused
        merges_on_next_link(s);
    }
    // A never-served node mid-merge whose peer stops sending its round. Node 1's exchange_stall (4 s) is
    // shorter than its keepalive bound (10 s), so the stall ends the link; node 2's stall bound is long, so
    // node 2 does not end it first, and the back-off (35 s or more) keeps the next link away past
    // startup_wait. heard: node 2's pings still arrive, so the stall is an answer and node 1 stays Joining
    // for the longer of startup_wait and backoff_max (80 s); the peer's redial comes first and merges.
    // heard_killed: the peer is gone after the drop, and node 1 serves alone once the 80 s are up.
    // silent: nothing at all arrives after the last round frame, as from a peer that vanished without
    // closing, so the stall is a plain loss and node 1 serves alone after startup_wait.
    // heard_pong: as heard, but what still comes are pongs, the answer to this node's own pings.
    for (const char* name : {"stall_heard", "stall_heard_pong", "stall_heard_killed", "stall_silent"}) {
        if (!wanted(name)) continue;
        const bool heard = std::string(name) != "stall_silent", killed = std::string(name) == "stall_heard_killed";
        Sim s(1, long_backoff());
        s.edit(1, [](rl::NodeSpec& n) { n.timing.exchange_stall = 4000; });
        s.edit(2, [](rl::NodeSpec& n) { n.timing.exchange_stall = 60000; });
        merging_behind(s);
        s.stall(2, 1, true);
        if (!heard) s.stall(1, 2, true);
        for (int i = 0; i < 100 && downs(s, 1, Cause::exchange_stalled) == 0; ++i) {
            const rl::Type type = std::string(name) == "stall_heard_pong" ? rl::Type::pong : rl::Type::ping;
            if (heard) s.inject(2, 1, clock_frame(type, s.wall(2)));   // frames that bypass the stall
            s.run(100);
        }
        CHECK(downs(s, 1, Cause::exchange_stalled) == 1 && downs(s, 1, Cause::keepalive) == 0);
        s.stall(2, 1, false); s.stall(1, 2, false);
        if (killed) {
            alone_after_answer(s, Cause::exchange_stalled);
            continue;
        }
        s.run(31000);
        CHECK(s.count(1, Event::link_up) == 1 && s.state(2) == State::serving);
        if (heard) {
            CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::exchange_stalled);
            merges_on_next_link(s);
        } else {
            CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone);
        }
    }
    // The peer vanishes without closing (both directions held) at many points of a never-served store's
    // merge, and never comes back. Whatever ends the link, the store serves alone in the end: no point may
    // leave it Joining. two_stores: store s already serves and node 2 writes to it every 20 ms, so node 1
    // takes frames of s that are no round frame of t; default timing. slow_link: one store of
    // vanish_slow_records records over a 100-300 ms link, default stall, back-off up to 80 s, so a stall
    // taken as an answer waits 80 s.
    // At the defaults backoff_max (5 s) is shorter than startup_wait (30 s): after a clock drop, with
    // the peer gone, the store waits the longer, startup_wait.
    if (wanted("clock_default_backoff")) {
        SimOptions o; o.chunk_bytes = 1024;
        Sim s(1, o);
        merging_behind(s);
        s.inject(2, 1, clock_frame(rl::Type::ping, s.wall(1) + 8000));
        CHECK(s.run_until([&] { return downs(s, 1, Cause::clock) == 1; }, 5000));
        s.kill(2); s.run(28000);
        CHECK(s.state(1) == State::joining && s.engine(1).reason(0) == Cause::clock);
        s.run(3000);
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone);
    }
    // A ping taken more than keepalive before the stall is no evidence the peer is there: a plain loss,
    // and the store serves alone after startup_wait although the back-off is 80 s.
    if (wanted("stall_old_ping")) {
        Sim s(1, long_backoff());
        s.edit(1, [](rl::NodeSpec& n) { n.timing.exchange_stall = 8000; });
        s.edit(2, [](rl::NodeSpec& n) { n.timing.exchange_stall = 60000; });
        merging_behind(s);
        s.inject(2, 1, clock_frame(rl::Type::ping, s.wall(2)));
        s.run(1);
        s.stall(2, 1, true); s.stall(1, 2, true);
        CHECK(s.run_until([&] { return downs(s, 1, Cause::exchange_stalled) == 1; }, 20000));
        CHECK(downs(s, 1, Cause::keepalive) == 0);
        s.stall(2, 1, false); s.stall(1, 2, false);
        s.run(31000);
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone);
    }
    // A plain loss mid-merge sets the serve-alone deadline; the peer redials at once and its slow merge
    // runs past that deadline. The accepted hello is an answer and cancels it: the store serves by the
    // merge, with the peer's copy, not alone with part of it.
    if (wanted("answer_clears_deadline")) {
        SimOptions o; o.chunk_bytes = 1024;
        Sim s(1, o);
        restart_behind(s, 4000, 200, 400);
        CHECK(s.run_until([&] { return s.frames(2, 1, rl::Type::xchunk) >= 2; }));
        s.cut(1, 2); s.run(50); s.heal(1, 2);
        const uint64_t healed = s.now();
        CHECK(s.run_until([&] { return s.state(1) == State::serving; }, 600000));
        CHECK(s.now() - healed > 30000);                                      // past the deadline
        CHECK(last_cause(s, 1) != Cause::alone && same(s, 1, 2));
    }
    if (wanted("vanish_two_stores")) {
        unsigned planned = 0, tried = 0, stuck = 0, serial = 0;
        for (unsigned k = 1; k <= 40; k += vanish_two_k) {
            for (unsigned d = 0; d < 300; d += vanish_two_d) {
                ++planned;
                SimOptions o; o.chunk_bytes = 1024; o.stores = {plain("s"), plain("t")};
                Sim s(1, o);
                restart_behind(s, vanish_two_records, 5, 60, 1);
                const auto traffic = [&](unsigned ms) {   // node 2 writes to store s every 20 ms
                    for (unsigned t = 0; t < ms; t += 20) {
                        if (s.state(2, 0) == State::serving) s.create(2, "c", "w" + std::to_string(serial++), "v", 900, 0);
                        s.run(20);
                    }
                };
                bool started = false;
                for (int i = 0; i < 3000 && !started; ++i) {
                    started = s.state(1, 0) == State::serving && s.frames(2, 1, rl::Type::xchunk) >= k;
                    if (!started) traffic(20);
                }
                if (!started) continue;
                traffic(d);
                if (s.state(1, 1) != State::joining) continue;
                ++tried;
                if (!vanished_then_serves(s, 1, 60000)) ++stuck;
            }
        }
        CHECK(4 * tried >= 3 * planned && stuck == 0);
    }
    if (wanted("vanish_slow_link")) {
        unsigned planned = 0, tried = 0, stuck = 0;
        for (unsigned d = 0; d < 20000; d += vanish_slow_d) {
            ++planned;
            Sim s(1, long_backoff());
            restart_behind(s, vanish_slow_records, 100, 300);
            if (!s.run_until([&] { return s.frames(2, 1, rl::Type::xchunk) >= 1; })) continue;
            s.run(d);
            if (s.state(1) != State::joining) continue;
            ++tried;
            if (!vanished_then_serves(s, 0, 90000)) ++stuck;
        }
        CHECK(4 * tried >= 3 * planned && stuck == 0);
    }
    if (wanted("merge_lost_per_store")) {   // a store that already serves does not hold back one whose merge was lost
        SimOptions o; o.chunk_bytes = 1024; o.stores = {plain("s"), plain("t")};
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.kill(1); s.run(100); s.engine(2).serve_alone(s.now_of(2));
        fill(s, 2, 100, 1);                                                    // store t is large, store s empty
        s.start(1);
        CHECK(s.run_until([&] { return s.state(1, 0) == State::serving && s.frames(2, 1, rl::Type::xchunk) >= 3; }));
        CHECK(s.state(1, 1) == State::joining);
        s.kill(2); s.run(29000);
        CHECK(s.state(1, 0) == State::serving && s.state(1, 1) == State::joining);
        s.run(2000);
        CHECK(s.state(1, 1) == State::serving && s.engine(1).reason(1) == Cause::alone && s.store(1, 1).records() > 0);
    }
    // A node that has never served takes its copy from node 2. A first link is cut after part of the records,
    // and node 2 then deletes a record node 1 holds. The next link is lost after its covers and part of its
    // records, and node 2 stays down. Available: the wait starts again from the loss, and the node then serves
    // with what it took; the deleted record stays deleted. Strict: it stays Joining.
    for (const bool strict : {false, true}) {
        if (!wanted(strict ? "merge_lost_strict" : "merge_lost")) continue;
        SimOptions o; o.strict = strict; o.chunk_bytes = 1024;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        s.kill(1); s.run(100); s.engine(2).serve_alone(s.now_of(2)); CHECK(s.state(2) == State::serving);
        fill(s, 2, 100);
        for (int i = 0; i < 10; ++i) CHECK(s.remove(2, "c", "k" + std::to_string(i)).result == rl::Result::ok);
        const auto holds = [&](const std::string& key) {
            return s.store(1).read("c", key, static_cast<int64_t>(s.now_of(1).wall_ms / 1000)).status == rs::Status::ok;
        };
        s.start(1);
        CHECK(s.run_until([&] { return s.frames(2, 1, rl::Type::xchunk) >= 3; }));
        s.cut(1, 2);
        std::string held;
        for (int i = 10; i < 100 && held.empty(); ++i)
            if (holds("k" + std::to_string(i))) held = "k" + std::to_string(i);
        CHECK(!held.empty());                                                    // node 1 holds it
        if (strict) s.engine(2).serve_alone(s.now_of(2));                       // node 2 froze at the cut
        CHECK(s.remove(2, "c", held).result == rl::Result::ok);                 // and node 2 deletes it
        const size_t before = s.frames(2, 1, rl::Type::xchunk);
        s.heal(1, 2);
        CHECK(s.run_until([&] { return s.frames(2, 1, rl::Type::xchunk) >= before + 3; }));   // the covers, then records
        s.kill(2);
        CHECK(!holds(held));
        const uint64_t lost_at = s.now();
        CHECK(s.state(1) == State::joining && s.store(1).records() > 0 && s.store(1).records() < 90);
        s.run(29000); CHECK(s.state(1) == State::joining);
        s.run(2000);
        if (strict) {
            CHECK(s.state(1) == State::joining);
            continue;
        }
        CHECK(s.state(1) == State::serving && last_cause(s, 1) == Cause::alone && s.now() - lost_at >= 30000);
        CHECK(s.count(1, Event::started_empty) == 0 && s.count(1, Event::recovered) == 1);
        unsigned present = 0;
        for (int i = 0; i < 100; ++i) {
            const rl::Read r = s.read(1, "c", "k" + std::to_string(i));
            if (i < 10 || "k" + std::to_string(i) == held) CHECK(r.result == rl::Result::missing);   // deleted on node 2: absent here
            if (r.result == rl::Result::ok) { CHECK(r.value == "v" + std::to_string(i)); ++present; }
        }
        CHECK(present == s.store(1).records() && present > 0 && present < 90);   // what was taken, and only that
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
    if (wanted("bye_error")) {   // a bye that says protocol error is dropped as a bad frame: written, and an unexplained loss
        for (uint8_t code : {uint8_t{2}, uint8_t{3}}) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
            s.inject(2, 1, bye_frame(code)); s.run(10);
            CHECK(last_down(s, 1) == Cause::bad_frame && s.count(1, Event::dropped_frame) == 1);
            CHECK(last_of(s, 1, Event::dropped_frame).a == static_cast<uint64_t>(rl::Type::bye));
            CHECK(last_of(s, 1, Event::link_down).b == 1 && s.count(1, Event::peer_lost) == 1 && s.count(1, Event::peer_left) == 0);
        }
    }
    if (wanted("bye_ack_acks")) {   // the bye_ack acknowledges every kept entry, with no ack for them
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle()); s.create(1, "c", "k", "v"); CHECK(s.settle());
        s.hold_type(2, 1, rl::Type::ack, true); s.hold_type(2, 1, rl::Type::bye_ack, true);   // nothing from node 2 arrives
        s.remove(1, "c", "k"); s.run(500);
        CHECK(s.kept(1, 0) == 1 && s.read(2, "c", "k").result == rl::Result::missing);   // the peer took the delete
        const unsigned acked = s.count(1, Event::deletes_acked);
        s.engine(1).leave(s.now_of(1));
        CHECK(s.run_until([&] { return s.frames(1, 2, rl::Type::bye) == 1; }) && !s.engine(1).left());
        s.inject(2, 1, bye_ack_frame());
        CHECK(s.run_until([&] { return s.engine(1).left(); }));
        CHECK(s.kept(1, 0) == 0 && s.count(1, Event::deletes_acked) == acked + 1 && last_of(s, 1, Event::left).a == 1);
    }
}

// Two stores, a then b, so that the one failed is not the link's only store.
SimOptions two_stores(bool strict) {
    SimOptions o;
    o.strict = strict;
    o.stores = {plain("a"), plain("b")};
    return o;
}

// Counts the store hellos for store `name` that `from` gives to `to` from
// now on, delivered or not.
struct HelloTap {
    unsigned named = 0, other = 0;
    HelloTap(Sim& s, unsigned from, unsigned to, const std::string& name) {
        s.on_frame = [this, from, to, name](unsigned f, unsigned t, const std::string& frame, bool delivered) {
            if (delivered || f != from || t != to) return;
            rl::Msg m;
            if (!rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), 1 << 20, m) ||
                m.type != rl::Type::store_hello)
                return;
            ++(m.name == name ? named : other);
        };
    }
};

void failed_while_running() {
    if (wanted("fail_available")) {   // Engine::fail: the store serves and links nothing; the link closes as a loss; the peer serves on
        Sim s(1, two_stores(false)); s.start(1); s.start(2); CHECK(s.settle());
        fill(s, 1, 5, 0); fill(s, 1, 5, 1); CHECK(s.settle());
        const unsigned lost_a = s.count(2, Event::peer_lost, 0), lost_b = s.count(2, Event::peer_lost, 1);
        const unsigned joined = count_states(s, 1, State::joining, 0), refused = s.count(2, Event::store_refused, 0);
        HelloTap tap(s, 1, 2, "a");
        s.engine(1).fail(0, Cause::deletion_file, s.now_of(1));
        CHECK(s.state(1, 0) == State::failed && last_cause(s, 1, 0) == Cause::deletion_file);
        CHECK(s.engine(1).reason(0) == Cause::deletion_file && last_down(s, 1) == Cause::deletion_file);
        CHECK(s.read(1, "c", "k0", 0).result == rl::Result::unavailable);
        CHECK(s.create(1, "c", "n", "v", 0).result == rl::Result::unavailable);
        CHECK(s.remove(1, "c", "k0", 0).result == rl::Result::unavailable);
        CHECK(s.touch(1, "c", 600, 0) == rl::Result::unavailable);
        // The failed store reports no peer_lost of its own loss.
        CHECK(s.count(1, Event::peer_lost, 0) == 0);
        // The peer saw an unexplained loss: Available, both its stores serve on.
        CHECK(s.run_until([&] { return s.count(2, Event::peer_lost, 0) == lost_a + 1; }));
        CHECK(s.count(2, Event::peer_lost, 1) == lost_b + 1 && s.count(2, Event::peer_left) == 0);
        CHECK(s.state(2, 0) == State::serving && s.state(2, 1) == State::serving);
        CHECK(s.read(2, "c", "k0", 0).result == rl::Result::ok);
        // The next link holds b only: the peer finds a absent, and a stays Failed.
        CHECK(s.settle() && s.linked(1, 2));
        CHECK(s.count(2, Event::store_refused, 0) == refused + 1);
        CHECK(last_of(s, 2, Event::store_refused, 0).a == static_cast<uint64_t>(Cause::absent));
        CHECK(tap.named == 0 && tap.other >= 1);
        s.create(1, "c", "late", "v", 1); CHECK(s.settle() && same(s, 1, 2, 1));
        s.cut(1, 2); s.run(12000); s.heal(1, 2); CHECK(s.settle() && s.linked(1, 2));   // and after a heal
        s.run(60000);
        CHECK(tap.named == 0 && s.state(1, 0) == State::failed && count_states(s, 1, State::joining, 0) == joined);
        CHECK(s.read(1, "c", "k0", 0).result == rl::Result::unavailable && s.state(1, 1) == State::serving);
        s.engine(1).fail(0, Cause::deletion_file, s.now_of(1));   // a second call changes nothing
        CHECK(count_states(s, 1, State::failed, 0) == 1);
        s.on_frame = nullptr;
    }
    if (wanted("fail_strict")) {   // Strict: the peer takes the loss as any loss and freezes, then rejoins without the failed store
        Sim s(1, two_stores(true)); s.start(1); s.start(2); CHECK(s.settle());
        fill(s, 1, 3, 0); fill(s, 1, 3, 1); CHECK(s.settle());
        HelloTap tap(s, 1, 2, "a");
        s.hold_type(1, 2, rl::Type::hello, true);   // keep the next link from forming, to see the peer's loss
        s.engine(1).fail(0, Cause::deletion_file, s.now_of(1));
        CHECK(s.state(1, 0) == State::failed && s.count(1, Event::peer_lost, 0) == 0);
        CHECK(s.run_until([&] { return s.state(2, 0) == State::frozen && s.state(2, 1) == State::frozen; }));
        CHECK(last_cause(s, 2, 0) == Cause::peer_lost && last_cause(s, 2, 1) == Cause::peer_lost);
        CHECK(s.state(1, 1) == State::frozen && last_cause(s, 1, 1) == Cause::peer_lost);   // this side's loss too
        s.hold_type(1, 2, rl::Type::hello, false);
        CHECK(s.run_until([&] { return s.state(1, 1) == State::serving && s.state(2, 1) == State::serving; }));
        CHECK(same(s, 1, 2, 1) && s.state(1, 0) == State::failed && tap.named == 0);
        CHECK(last_of(s, 2, Event::store_refused, 0).a == static_cast<uint64_t>(Cause::absent));
        s.run(60000);
        CHECK(s.state(1, 0) == State::failed && tap.named == 0);
        s.on_frame = nullptr;
    }
    // The link closed by fail, in both roles of the failing node. As the
    // dialer it redials at once, without the back-off. As the listener its
    // reconnect_now is the carrier's to drop: the peer sees a closed link and
    // redials after its first back-off step, between half of backoff_min and
    // backoff_min.
    for (const unsigned listener : {2u, 1u}) {
        if (!wanted("fail_strict_relink")) break;
        const bool dials = listener != 1;
        SimOptions o = two_stores(true);
        o.listener = listener;
        o.timing.backoff_min = 4000;      // any back-off waits 2 s or more
        o.timing.backoff_max = 20000;
        Sim s(1, o); s.start(1); s.start(2); CHECK(s.settle());
        fill(s, 1, 3, 1); CHECK(s.settle());
        s.run(o.timing.backoff_max);      // the link has lasted long enough for the first back-off step
        const unsigned ups = s.count(1, Event::link_up), frozen1 = count_states(s, 1, State::frozen, 1),
                       frozen2 = count_states(s, 2, State::frozen, 1);
        const uint64_t at = s.now_of(1).mono_ms;
        s.engine(1).fail(0, Cause::deletion_file, s.now_of(1));
        CHECK(s.run_until([&] { return s.count(1, Event::link_up) == ups + 1 && s.linked(1, 2); }));
        const uint64_t took = s.now_of(1).mono_ms - at;
        if (dials) {
            CHECK(took < o.timing.backoff_min / 2);
        } else {
            CHECK(took >= o.timing.backoff_min / 2 && took <= o.timing.backoff_min + 100);
        }
        // Both servers' other store took the loss once, froze, and serves again after the merge.
        CHECK(s.run_until([&] { return s.state(1, 1) == State::serving && s.state(2, 1) == State::serving; }));
        CHECK(count_states(s, 1, State::frozen, 1) == frozen1 + 1 && count_states(s, 2, State::frozen, 1) == frozen2 + 1);
        CHECK(s.count(2, Event::peer_lost, 1) >= 1 && same(s, 1, 2, 1) && s.state(1, 0) == State::failed);
    }
    if (wanted("fail_in_gap")) {   // a fail in a planned gap: the link does not resume, and the peer sees resume_failed
        Sim s(1, two_stores(false)); s.start(1); s.start(2); CHECK(s.settle());
        const unsigned lost = s.count(2, Event::peer_lost, 1);
        s.hold_type(2, 1, rl::Type::hello, true);
        s.engine(1).request_rehandshake(2, 1, s.now_of(1));
        CHECK(s.run_until([&] { return s.count(1, Event::rehandshake_begin) == 1 && !s.linked(1, 2); }));
        s.engine(1).fail(0, Cause::deletion_file, s.now_of(1));
        CHECK(s.state(1, 0) == State::failed && last_down(s, 1) == Cause::resume_failed);
        s.hold_type(2, 1, rl::Type::hello, false);
        CHECK(s.settle() && s.linked(1, 2) && s.count(1, Event::rehandshake_end) == 0);
        CHECK(s.count(2, Event::peer_lost, 1) == lost + 1 && s.state(2, 1) == State::serving);
        CHECK(s.state(1, 0) == State::failed && s.state(1, 1) == State::serving && same(s, 1, 2, 1));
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
// The node's last link_down: its b says whether the end was an unexplained loss.
uint64_t last_loss(const Sim& s, unsigned node) { return last_of(s, node, Event::link_down).b; }

void loss_flag() {
    if (wanted("flag_cut_serving")) {   // a cut while Serving is a loss
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.cut(1, 2); s.run(10);
        CHECK(s.count(1, Event::link_down) == 1 && last_loss(s, 1) == 1 && last_loss(s, 2) == 1);
    }
    if (wanted("flag_cut_joining")) {   // a cut while Joining is a loss too, though no store reports peer_lost
        Sim s(1, {}); s.start(1); s.start(2); s.hold_type(2, 1, rl::Type::xend, true);
        CHECK(s.run_until([&] { return s.linked(1, 2) && s.frames(1, 2, rl::Type::xend) == 1; }));
        CHECK(s.state(1) == State::joining);
        s.cut(1, 2); s.run(10);
        CHECK(s.count(1, Event::link_down) == 1 && last_loss(s, 1) == 1 && s.count(1, Event::peer_lost) == 0);
    }
    if (wanted("flag_planned")) {   // a close the carrier reports as planned is none
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.engine(1).link_down(2, Cause::planned, s.now_of(1));
        CHECK(last_down(s, 1) == Cause::planned && last_loss(s, 1) == 0 && s.count(1, Event::peer_lost) == 0);
    }
    if (wanted("flag_bye")) {   // the end of a link whose peer said bye is none
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.leave(2); s.run(10);
        CHECK(s.count(1, Event::peer_left) == 1 && s.count(1, Event::link_down) == 1 && last_loss(s, 1) == 0);
        CHECK(s.count(1, Event::peer_lost) == 0);
    }
    if (wanted("flag_leaving")) {   // nor is the end of a link of a node that leaves
        Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
        s.engine(1).leave(s.now_of(1)); s.cut(1, 2); s.run(10);
        CHECK(s.count(1, Event::link_down) == 1 && last_loss(s, 1) == 0 && s.count(1, Event::peer_lost) == 0);
    }
    if (wanted("flag_no_resume")) {   // no resume within resume_wait: a loss, but none for a node that leaves meanwhile
        for (bool leave : {false, true}) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
            s.cut_after_next(1, 2, rl::Type::rehandshake_ack);
            s.engine(1).request_rehandshake(2, 1, s.now_of(1));
            CHECK(s.run_until([&] { return s.count(1, Event::rehandshake_begin) == 1; }));
            if (leave) s.engine(1).leave(s.now_of(1));
            CHECK(s.run_until([&] { return downs(s, 1, Cause::resume_failed) == 1; }));
            CHECK(last_loss(s, 1) == (leave ? 0u : 1u) && s.count(1, Event::peer_lost) == (leave ? 0u : 1u));
        }
    }
    if (wanted("flag_restarted")) {   // the peer restarted in the gap: a loss, but none for a node that leaves meanwhile
        for (bool leave : {false, true}) {
            Sim s(1, {}); s.start(1); s.start(2); CHECK(s.settle());
            s.hold_type(2, 1, rl::Type::hello, true);
            s.restart_after_next(2, rl::Type::rehandshake_ack);
            s.engine(1).request_rehandshake(2, 1, s.now_of(1));
            // Node 1 has the new connection, and the restarted peer's hello waits.
            CHECK(s.run_until([&] { return s.count(1, Event::rehandshake_begin) == 1 && s.frames(1, 2, rl::Type::hello) >= 2; }));
            if (leave) s.engine(1).leave(s.now_of(1));
            s.hold_type(2, 1, rl::Type::hello, false);
            CHECK(s.run_until([&] { return downs(s, 1, Cause::resume_failed) == 1; }, 2000));
            CHECK(last_loss(s, 1) == (leave ? 0u : 1u) && s.count(1, Event::peer_lost) == (leave ? 0u : 1u));
        }
    }
}

int main(int argc, char** argv) {
    if (argc > 1) only = argv[1];
    loss();
    leaving();
    failed_while_running();
    operator_and_limit();
    loss_flag();
    return 0;
}
