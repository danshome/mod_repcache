// SPDX-License-Identifier: Apache-2.0
// Losing the peer in each two-node setting, Frozen and its thaw, serve_alone,
// a store failed while running, and the planned leave: bye, bye_ack and the
// leave's bound.
#include "rl_impl.hpp"

namespace rl {
namespace {

// The reason a bye gives for a planned leave; 3 is a protocol error, and 2,
// kept for later, is taken as 3.
constexpr uint8_t bye_planned = 1;

}  // namespace

bool Impl::unexplained(const Peer& p) const {
    // A node that leaves expects its links to end.
    return !leaving && (p.phase == Phase::stores || p.phase == Phase::up) && !p.bye_got;
}

void Impl::peer_lost(Peer& p, Now now) {
    for (int i : by_wire) {
        const size_t store = static_cast<size_t>(i);
        if (stores[store].state != State::serving) continue;
        host.event(Event::peer_lost, static_cast<unsigned>(store), p.node, 0, 0);
        // Strict: what the peer may have written meanwhile cannot be known,
        // so the store serves nothing until it is in step again.
        if (spec.strict) set_state(store, State::frozen, Cause::peer_lost, now);
    }
}

void Impl::thaw(Now now) {
    for (int i : by_wire) {
        const size_t store = static_cast<size_t>(i);
        // Still held: the round table merges it, or makes it keep or take.
        if (stores[store].state == State::frozen) set_state(store, State::joining, Cause::relinked, now);
    }
}

void Impl::serve_alone(Now now) {
    host.event(Event::by_operator, 0, 0, 0, 0);
    for (int i : by_wire) {
        const size_t store = static_cast<size_t>(i);
        Hosted& s = stores[store];
        if (s.state != State::joining && s.state != State::frozen) continue;
        const bool empty = s.state == State::joining && s.store->records() == 0 && !s.merged;
        s.seeded = true;
        set_state(store, State::serving, Cause::by_operator, now);
        s.wait_until = never;
        if (empty) host.event(Event::started_empty, static_cast<unsigned>(store), 0, 0, 0);
        s.sweep_now = true;
    }
}

void Impl::fail(size_t store, Cause cause, Now now) {
    Hosted& s = stores[store];
    // Failed before the links close, so that their loss reports no
    // peer_lost for this store and changes its state no further.
    s.state = State::failed;
    s.cause = cause;
    // Every link closes as a loss, without a bye: the peer handles it as any
    // loss in its setting. A link in a planned gap does not resume, because
    // the hellos of the next link no longer hold this store, and then waits
    // for the back-off with the connection open. Every other store of the
    // link takes that loss too, so a live link is dropped with
    // reconnect_now: a carrier that dials makes the next link at once; one
    // that listens drops the flag, and the peer redials after its back-off:
    // backoff_min when the link had lasted backoff_max or longer, a later
    // step up to backoff_max otherwise.
    for (Peer& p : peers) {
        if (p.upkeep == Upkeep::gap)
            resume_failed(p, now);
        else if (live(p.phase))
            drop(p, cause, now, true);
    }
    unhost(store, cause);
    host.store(static_cast<unsigned>(store), nullptr);
    host.state(static_cast<unsigned>(store), State::failed, cause, 0);
}

void Impl::leave(Now now) {
    if (leaving) return;
    leaving = true;
    leave_at = now.mono_ms;
    for (Peer& p : peers) {
        // A link still being made may be accepted by the peer already: it is
        // owed a bye too, which goes once the link is up.
        if (!live(p.phase)) continue;
        // The batches go first, then the touches, then the bye.
        seal_all(p, now);
        for (int i : by_wire) {
            StoreLink& l = stores[static_cast<size_t>(i)].links[slot(p)];
            if (!l.dirty.empty()) l.touches_due = true;
        }
        p.bye_owed = true;
        host.ready(p.node);
    }
}

bool Impl::on_bye(Peer& p, const Msg& m, Now now) {
    if (p.bye_got) return false;   // one per link
    // A protocol error: the peer closes, and its loss is unexplained. This
    // node takes it as it takes any frame it does not act on, as a bad frame:
    // dropped_frame names it, and the link drops now with cause bad_frame.
    if (m.code != bye_planned) return false;
    p.bye_got = true;
    // After everything queued already. The bye came after every frame the
    // peer sent before it, so this also says each of its writes was merged.
    Msg ack;
    ack.type = Type::bye_ack;
    send_link(p, ack, now);
    host.event(Event::peer_left, 0, p.node, 0, 0);
    return true;
}

bool Impl::on_bye_ack(Peer& p, Now) {
    if (!p.bye_sent || p.bye_acked) return false;
    p.bye_acked = true;
    ++byes_acked;
    // Every entry was given out before the leave, and went before the bye,
    // in a write or in a round's covers: the peer holds each of them.
    for (int i : by_wire) {
        const size_t store = static_cast<size_t>(i);
        if (accepted(stores[store], p)) acknowledge_through(store, stores[store].entries);
    }
    return true;
}

bool Impl::bye_frame(Peer& p, std::string& out) {
    if (!p.bye_owed || p.bye_sent || p.phase != Phase::up || !p.queue.empty() || p.owed != 0) return false;
    for (int i : by_wire) {
        const Hosted& s = stores[static_cast<size_t>(i)];
        if (!engaged(s, p)) continue;
        const StoreLink& l = s.links[slot(p)];
        const Round& r = l.round;
        // A round still to open, or one whose stream this node has not sent
        // to its end, may carry a delete the bye's answer would acknowledge.
        if (l.reopen || l.batch_count != 0 || !l.dirty.empty() || !r.hello_got ||
            (r.mode != Mode::none && !r.end_sent))
            return false;
    }
    Msg m;
    m.type = Type::bye;
    m.code = bye_planned;
    out.clear();
    encode(m, out);
    p.bye_sent = true;
    ++byes_sent;
    return true;
}

void Impl::check_left(Now now) {
    if (!leaving || left) return;
    bool waiting = false;
    for (const Peer& p : peers)
        if (p.bye_owed && !p.bye_acked && live(p.phase)) waiting = true;
    if (waiting && now.mono_ms < leave_at + spec.timing.leave) return;
    left = true;
    host.event(Event::left, 0, 0, byes_acked, byes_sent);
}

uint64_t Impl::leave_deadline() const { return leaving && !left ? leave_at + spec.timing.leave : never; }

}  // namespace rl
