// SPDX-License-Identifier: Apache-2.0
// The planned re-handshake: link refresh and key rotation. The
// link is closed and made again without counting as a loss, and what it held
// of its stores waits through the gap and is sent once it resumes.
//
// - When. The lower node starts a refresh `refresh` after the peer's hello
//   was last accepted; request_rehandshake makes a start due at once at
//   either end, and it stays due across a hello accepted before it starts,
//   until a go or a connection that ends or starts outside a gap.
//   Two nodes have one link, so there is nothing to stagger.
// - Starting. A due start waits while a round with the peer is open. Then the
//   starter seals its batches and queues rehandshake. From then on the link
//   is quiet: local writes land in new batches, and store frames are held.
// - Answering. Of two starts that cross, the lower node's stands. With a round
//   open the answer is "not now". Otherwise the answerer seals its batches,
//   queues "go" and is quiet from then on.
// - Not now, or no answer within 2 * peer_wait. The starter gives up, its
//   link is no longer quiet, and the start is due again refresh_stagger
//   later. A go that comes after that is still honoured.
// - The gap. On go the starter reports rehandshake_begin and drops the link,
//   planned, to reconnect at once. The answerer takes the end of that
//   connection, lost or closed, as the gap, reports rehandshake_begin and asks
//   the carrier to reconnect at once. Neither reports link_down. Both keep
//   their queued store frames, open batches, dirty touches, sequence numbers,
//   frame-to-entry records and the in-step state of every store. Link frames
//   are given up, and the keepalive stands still.
// - Resuming. Each sends its next hello with the resume bit. When the peer's
//   hello has it too, with the generation of before, the link is up again at
//   once, without store hellos or a round: link_up and rehandshake_end are
//   reported and what was kept goes, in order, sequence numbers continuing.
//   A hello without the resume bit or with another generation means the peer
//   restarted, and no hello within resume_wait of the go means it is gone:
//   either way what was kept is given up, link_down is reported with cause
//   resume_failed, and the end is an unexplained loss.
#include <algorithm>
#include <utility>

#include "rl_impl.hpp"

namespace rl {
namespace {

// The answers of a rehandshake_ack.
constexpr uint8_t answer_go = 0, answer_not_now = 1;

}  // namespace

bool Impl::round_open(const Peer& p) const {
    // Two nodes: a store's rounds are all with this peer.
    for (int i : by_wire) {
        const Hosted& s = stores[static_cast<size_t>(i)];
        if (s.links[slot(p)].reopen || any_open(s)) return true;
    }
    return false;
}

bool Impl::carries(const Hosted& s, const Peer& p) const {
    if (p.upkeep != Upkeep::gap) return accepted(s, p);
    const StoreLink& l = s.links[slot(p)];
    return l.refused == Cause::none && l.round.number != 0 && l.announced;
}

bool Impl::can_start(const Peer& p) const {
    return p.upkeep == Upkeep::none && p.phase == Phase::up && !leaving && p.due_at != never && !round_open(p);
}

void Impl::due_after_hello(Peer& p, Now now) {
    if (p.requested) return;
    p.due_at = spec.node < p.node ? now.mono_ms + spec.timing.refresh : never;
    p.due_reason = reason_refresh;
}

void Impl::start_rehandshake(Peer& p, Now now) {
    Msg m;
    m.type = Type::rehandshake;
    m.code = p.due_reason;
    // Seals every batch before the rehandshake; the link is quiet after it.
    send_link(p, m, now);
    p.upkeep = Upkeep::asking;
    p.asked = true;
    p.asked_at = now.mono_ms;
    p.reason = p.due_reason;
    p.due_at = never;
}

void Impl::give_up_start(Peer& p, Now now) {
    p.upkeep = Upkeep::none;
    release_held(p);
    p.due_at = now.mono_ms + spec.timing.refresh_stagger;
}

void Impl::release_held(Peer& p) {
    if (p.held.empty()) return;
    for (Frame& f : p.held) p.queue.push_back(std::move(f));
    p.held.clear();
    host.ready(p.node);
}

bool Impl::on_rehandshake(Peer& p, const Msg& m, Now now) {
    // Asked again, as by a starter that gave up and asked once more: the go
    // already sent answers both.
    if (p.upkeep == Upkeep::answered) return true;
    // Two starts crossed: the lower node's stands.
    if (p.upkeep == Upkeep::asking && spec.node < p.node) return true;
    Msg answer;
    answer.type = Type::rehandshake_ack;
    // A link whose store hellos are still coming has its rounds open too.
    if (leaving || p.phase != Phase::up || round_open(p)) {
        answer.code = answer_not_now;
        // A start of this node's own, withdrawn: due again later.
        if (p.upkeep == Upkeep::asking) give_up_start(p, now);
        send_link(p, answer, now);
        return true;
    }
    // This node's own start, if any, is withdrawn: the go answers both.
    // What it held goes ahead of the batches sealed now.
    p.upkeep = Upkeep::none;
    release_held(p);
    answer.code = answer_go;
    // Seals every batch before the go; nothing of a store follows it.
    send_link(p, answer, now);
    p.upkeep = Upkeep::answered;
    p.reason = m.code;
    p.gap_at = now.mono_ms;
    p.due_at = never;
    p.requested = false;   // the connection after this gap is made after the request
    return true;
}

bool Impl::on_rehandshake_ack(Peer& p, const Msg& m, Now now) {
    if (!p.asked) return false;   // nothing was asked on this connection
    p.asked = false;
    // A node that leaves takes no new link, so it does not honour a go.
    if (m.code == answer_not_now || leaving) {
        if (p.upkeep == Upkeep::asking) give_up_start(p, now);
        return true;
    }
    // Go, honoured also after the start was given up.
    host.event(Event::rehandshake_begin, 0, p.node, p.reason, 0);
    p.upkeep = Upkeep::gap;
    p.gap_at = now.mono_ms;
    p.requested = false;   // the connection after this gap is made after the request
    lose(p, false);
    p.phase = Phase::dropped;
    host.drop(p.node, Cause::planned, true);
    return true;
}

bool Impl::planned_gap(Peer& p, Cause cause, Now) {
    // The real carrier reports every end it did not ask for as lost.
    if (p.upkeep != Upkeep::answered || !live(p.phase) || leaving || p.bye_got ||
        (cause != Cause::lost && cause != Cause::closed))
        return false;
    host.event(Event::rehandshake_begin, 0, p.node, p.reason, 0);
    p.upkeep = Upkeep::gap;
    lose(p, false);
    p.phase = Phase::down;
    return true;
}

bool Impl::resume(Peer& p, const Msg& m, Now now) {
    p.upkeep = Upkeep::none;
    if ((m.flags & hello_resume) == 0 || m.generation != p.generation || m.stores != p.announced) {
        // The peer restarted. What was kept is given up, as for a loss; the
        // hello of this node that may still wait for the far end stays. A
        // node that leaves expects its links to end: no loss then, as in
        // resume_failed. The connection goes on as a new link and may
        // predate a start requested on it, so that request stays.
        host.event(Event::link_down, 0, p.node, static_cast<uint64_t>(Cause::resume_failed), !leaving);
        const bool requested = p.requested;
        lose(p, true);
        p.requested = requested;
        if (!leaving) peer_lost(p, now);
        return false;
    }
    p.refusal = Cause::none;
    p.phase = Phase::up;
    p.taken_at = now.mono_ms;
    p.stream_at = now.mono_ms;
    due_after_hello(p, now);
    host.event(Event::link_up, 0, p.node, m.stores, 0);
    host.event(Event::rehandshake_end, 0, p.node, p.reason, 0);
    release_held(p);
    host.ready(p.node);
    return true;
}

void Impl::resume_failed(Peer& p, Now now) {
    const bool connected = live(p.phase);
    p.upkeep = Upkeep::none;
    host.event(Event::link_down, 0, p.node, static_cast<uint64_t>(Cause::resume_failed), !leaving);
    lose(p, connected);
    if (connected) {
        // The connection still open is the old one, or a new one whose hello
        // had the resume bit; the next carries none.
        p.phase = Phase::dropped;
        host.drop(p.node, Cause::resume_failed, false);
    }
    if (!leaving) peer_lost(p, now);
}

void Impl::upkeep_tick(Now now) {
    for (Peer& p : peers) {
        switch (p.upkeep) {
            case Upkeep::none:
                if (can_start(p) && now.mono_ms >= p.due_at) start_rehandshake(p, now);
                break;
            case Upkeep::asking:
                if (now.mono_ms >= p.asked_at + 2 * uint64_t{spec.timing.peer_wait}) give_up_start(p, now);
                break;
            case Upkeep::answered:
            case Upkeep::gap:
                if (now.mono_ms < p.gap_at + spec.timing.resume_wait) break;
                if (p.upkeep == Upkeep::answered && p.bye_got) {
                    // The starter left instead of closing: its link ends as a leave.
                    p.upkeep = Upkeep::none;
                    release_held(p);
                } else {
                    resume_failed(p, now);
                }
                break;
        }
    }
}

uint64_t Impl::upkeep_deadline() const {
    uint64_t earliest = never;
    for (const Peer& p : peers) {
        switch (p.upkeep) {
            case Upkeep::none:
                // A start that waits for a round counts again once the round
                // has closed, which an engine call does.
                if (can_start(p)) earliest = std::min(earliest, p.due_at);
                break;
            case Upkeep::asking:
                earliest = std::min(earliest, p.asked_at + 2 * uint64_t{spec.timing.peer_wait});
                break;
            case Upkeep::answered:
            case Upkeep::gap:
                earliest = std::min(earliest, p.gap_at + spec.timing.resume_wait);
                break;
        }
    }
    return earliest;
}

void Engine::request_rehandshake(uint16_t peer, uint8_t reason, Now now) {
    Impl& e = *impl_;
    e.at = now;
    Peer* p = e.find(peer);
    if (!p || (reason != reason_refresh && reason != reason_rotation)) return;
    // Due at once, and still due when a hello is accepted before it starts:
    // a connection being made now may have been made before what the start
    // was asked for, such as a rotated key. A go sent or received, or a
    // connection that ends or starts outside a gap, ends the request
    // (Peer::requested); at worst one re-handshake more than needed is made.
    p->due_at = now.mono_ms;
    p->due_reason = reason;
    p->requested = true;
    e.upkeep_tick(now);
    e.review(now);
}

}  // namespace rl
