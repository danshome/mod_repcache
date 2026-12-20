// SPDX-License-Identifier: Apache-2.0
// Joining: the rounds in which two nodes exchange what a store holds, the
// rule that decides between merging and taking a copy, the step from Joining
// to Serving, and the sweep.
#include <algorithm>
#include <utility>

#include "rl_impl.hpp"
#include "rs_wire.hpp"

namespace rl {
namespace {

constexpr uint8_t joining = static_cast<uint8_t>(State::joining);
constexpr uint8_t serving = static_cast<uint8_t>(State::serving);
constexpr uint8_t frozen = static_cast<uint8_t>(State::frozen);
// The modes an xbegin names.
constexpr uint8_t mode_merge = 1, mode_keep = 2, mode_take = 3;
// The most times one call looks again at a store whose state it changed.
constexpr int review_passes = 8;

uint64_t since(Now now, uint64_t then) { return now.mono_ms > then ? now.mono_ms - then : 0; }

bool streams(const Round& r) { return r.mode == Mode::merge || r.mode == Mode::copy; }

// Both sides have said all they will say in the round.
bool over(const Round& r) {
    if (!r.hello_sent || !r.hello_got) return false;
    if (r.mode == Mode::none) return true;
    return (r.end_sent || r.fail_sent) && (r.end_got || r.fail_got);
}

// A hello is current when its store is Serving, or was and has not been out
// of step for too long. It is stale when its store was Serving once, has been
// out of step for too long and is not Serving now: such a copy may hold
// records whose deletes every other node has forgotten.
bool current(uint8_t state, uint8_t flags) {
    return state == serving || ((flags & flag_seeded) && (flags & flag_fresh));
}
bool stale(uint8_t state, uint8_t flags) {
    return (flags & flag_seeded) && !(flags & flag_fresh) && state != serving;
}

// How the round is run. Both sides decide from the same two hellos, so they
// decide alike; the first rule that applies wins.
void decide(Round& r, uint16_t me, uint16_t peer) {
    const uint8_t mine = r.my_flags, theirs = r.peer_flags;
    r.keeper = false;
    r.sourced = false;
    if (r.my_state == frozen || r.peer_state == frozen) {
        r.mode = Mode::none;
    } else if ((mine & flag_source) && stale(r.peer_state, theirs)) {
        r.mode = Mode::none;
        r.sourced = true;
    } else if ((theirs & flag_source) && stale(r.my_state, mine)) {
        r.mode = Mode::none;
    } else if (((mine | theirs) & flag_force) ||
               ((mine & flag_tainted) && current(r.peer_state, theirs)) ||
               ((theirs & flag_tainted) && current(r.my_state, mine)) ||
               ((mine & flag_seeded) && (theirs & flag_seeded) && !(mine & theirs & flag_fresh) &&
                !((mine | theirs) & flag_never))) {
        r.mode = Mode::copy;
        // The copy that is kept is the one being served if only one is,
        // else the one that was served if only one was, else the lower node's.
        const bool my_serving = r.my_state == serving, their_serving = r.peer_state == serving;
        const bool my_seeded = (mine & flag_seeded) != 0, their_seeded = (theirs & flag_seeded) != 0;
        if (my_serving != their_serving)
            r.keeper = my_serving;
        else if (my_seeded != their_seeded)
            r.keeper = my_seeded;
        else
            r.keeper = me < peer;
    } else {
        r.mode = Mode::merge;
    }
}

uint8_t mode_code(const Round& r) {
    if (r.mode == Mode::merge) return mode_merge;
    return r.keeper ? mode_keep : mode_take;
}

// Where a frame of an exchange belongs: nowhere, in a round that is past, or
// in the present one.
enum class Place { refused, passed, present };

// Finds the round a frame of an exchange speaks of. A frame of an earlier
// round was on its way when the present one was opened and is passed over.
Place place_of(const Impl& e, const Peer& p, const Msg& m, int& mine) {
    mine = e.exchanged_store(p, m);
    if (mine == no_store) return Place::refused;
    const Round& r = e.stores[static_cast<size_t>(mine)].links[e.slot(p)].round;
    if (m.round < r.number) return Place::passed;
    if (m.round > r.number || !streams(r)) return Place::refused;
    return Place::present;
}

// The chunk rule: the items of a frame, each with its four bytes of length,
// fit the chunk size, or the frame holds one item.
bool chunk_rule(const Msg& m, uint32_t chunk_bytes) {
    if (m.items.size() <= 1) return true;
    uint64_t total = 0;
    for (const std::string& item : m.items) total += 4 + item.size();
    return total <= chunk_bytes;
}

}  // namespace

bool Impl::engaged(const Hosted& s, const Peer& p) const {
    const StoreLink& l = s.links[slot(p)];
    return live(p.phase) && l.refused == Cause::none && l.round.number != 0;
}

bool Impl::accepted(const Hosted& s, const Peer& p) const {
    return engaged(s, p) && s.links[slot(p)].announced;
}

int Impl::exchanged_store(const Peer& p, const Msg& m) const {
    if (m.store >= p.theirs.size()) return no_store;
    const int mine = p.theirs[m.store];
    if (mine == no_store || !accepted(stores[static_cast<size_t>(mine)], p)) return no_store;
    return mine;
}

uint64_t Impl::gap(const Hosted& s, const Peer& p) const {
    if (s.links[slot(p)].synced) return 0;
    const uint64_t last = s.synced_at[slot(p)];
    return at.mono_ms > last ? at.mono_ms - last : 0;
}

uint8_t Impl::flags_of(size_t store, const Peer& p, bool force) const {
    const Hosted& s = stores[store];
    const rs::Config& c = spec.stores[store].config;
    uint8_t flags = 0;
    if (s.seeded) flags |= flag_seeded;
    // Half the tombstone retention, in milliseconds.
    if (gap(s, p) <= 500 * static_cast<uint64_t>(c.tombstone_seconds)) flags |= flag_fresh;
    if (force) flags |= flag_force;
    if (!s.exchanged) flags |= flag_never;
    if (s.tainted) flags |= flag_tainted;
    if (s.state == State::joining && !s.seeded) {
        for (const Peer& other : peers) {
            if (&other == &p || !accepted(s, other)) continue;
            const StoreLink& l = s.links[slot(other)];
            if (current(l.peer_state, l.peer_flags)) flags |= flag_source;
        }
    }
    return flags;
}

bool Impl::hello_fits(size_t store) const {
    const Hosted& s = stores[store];
    Msg m;
    m.type = Type::store_hello;
    m.name = spec.stores[store].name;
    std::string bytes;
    encode(m, bytes);
    return bytes.size() <= s.usage.allowance - s.usage.fixed - s.usage.used;
}

void Impl::parted(Hosted& s, const StoreLink& l) {
    if (l.gave && !s.exchanged && s.adrift_at == never) s.adrift_at = at.mono_ms;
}

bool Impl::adrift(size_t store, Now now) const {
    const Hosted& s = stores[store];
    if (s.exchanged || s.adrift_at == never) return false;
    return since(now, s.adrift_at) > 500 * static_cast<uint64_t>(spec.stores[store].config.tombstone_seconds);
}

bool Impl::send_store_hello(size_t store, Peer& p, bool force, Now now) {
    Hosted& s = stores[store];
    Round& r = s.links[slot(p)].round;
    Msg m;
    m.type = Type::store_hello;
    m.store = static_cast<uint16_t>(s.wire);
    m.round = r.number;
    m.name = spec.stores[store].name;
    m.shape = s.shape;
    m.code = static_cast<uint8_t>(s.state);
    m.flags = flags_of(store, p, force);
    m.count = s.store->records();
    Frame f;
    f.type = Type::store_hello;
    encode(m, f.bytes);
    f.store = static_cast<int>(store);
    f.charged = f.bytes.size();
    if (!charge(s, f.charged)) {
        drop(p, Cause::queue_full, now);
        return false;
    }
    r.hello_sent = true;
    r.my_state = m.code;
    r.my_flags = m.flags;
    send(p, std::move(f), now);
    return true;
}

bool Impl::start_round(size_t store, Peer& p, Now now) {
    StoreLink& l = stores[store].links[slot(p)];
    if (l.round.number == UINT32_MAX) {
        // No number is left for another round; the next link starts at 1.
        drop(p, Cause::exchange_stalled, now);
        return false;
    }
    const bool force = take_force(store, p);
    const uint32_t number = l.round.number + 1;
    l.reopen = false;
    l.late = false;
    l.revoked = false;
    l.round = Round{};
    l.round.number = number;
    l.round.in_at = now.mono_ms;
    return send_store_hello(store, p, force, now);
}

bool Impl::take_force(size_t store, const Peer& p) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    bool force = l.force;
    l.force = false;
    // A peer that has still to take this store's copy is asked for a copy
    // round once the copy is whole and served: then this side keeps.
    uint8_t& follow = s.follow[slot(p)];
    if (follow != follow_none && s.state == State::serving && !taking(s)) {
        follow = follow_told;
        force = true;
    }
    return force;
}

bool Impl::taking(const Hosted& s) const {
    for (const StoreLink& l : s.links) {
        const Round& r = l.round;
        if (r.number != 0 && r.mode == Mode::copy && !r.keeper && !over(r)) return true;
    }
    return false;
}

void Impl::heard(Peer& p, Round& r, Now now) {
    r.in_at = now.mono_ms;
    p.stream_at = now.mono_ms;
}

void Impl::got_hello(size_t store, Peer& p, const Msg& m, Now now) {
    StoreLink& l = stores[store].links[slot(p)];
    l.peer_state = m.code;
    l.peer_flags = m.flags;
    l.round.hello_got = true;
    l.round.peer_state = m.code;
    l.round.peer_flags = m.flags;
    heard(p, l.round, now);
    if (l.round.hello_sent) begin_round(store, p, now);
}

void Impl::begin_round(size_t store, Peer& p, Now now) {
    Hosted& s = stores[store];
    Round& r = s.links[slot(p)].round;
    decide(r, spec.node, p.node);
    if (r.mode == Mode::none) {
        // A copy round the peer was asked for did not come about; it is
        // asked for again.
        if (s.follow[slot(p)] == follow_told) s.follow[slot(p)] = follow_due;
        return;
    }
    // A store that has completed no round says so, and is merged whatever
    // the gaps are, because it is taken to hold only what was written here.
    // One that holds a part of a peer's copy from a round that was cut short
    // holds more than that, and once the part has been out of step for too
    // long it may hold records whose deletes the peer has forgotten. Against
    // a copy that was served and has been exchanged, it gives up what it
    // holds before any item of the round is merged and starts again from
    // that copy, in a round of its own: the peer's stream of that round
    // begins after everything this store sent while it still served.
    if (r.mode == Mode::merge && adrift(store, now) && (r.peer_flags & flag_seeded) &&
        !(r.peer_flags & flag_never)) {
        discard_copy(store, p, now);
        s.links[slot(p)].reopen = true;
        return;
    }
    // A store that was never Serving and is about to merge a copy that has
    // been out of step too long must not serve the result if a current copy
    // can be had instead. It is marked before any item of the round is
    // merged.
    if (r.mode == Mode::merge && !s.seeded && stale(r.peer_state, r.peer_flags)) s.tainted = true;
    if (r.mode == Mode::copy && !r.keeper) discard_copy(store, p, now);
    host.event(Event::exchange_begin, static_cast<unsigned>(store), p.node, r.number, mode_code(r));
    r.out = Out::begin;
    r.out_at = now.mono_ms;
    r.in_at = now.mono_ms;
    host.ready(p.node);
}

void Impl::discard_copy(size_t store, Peer& p, Now now) {
    Hosted& s = stores[store];
    const bool served = s.seeded;
    if (s.state == State::serving) set_state(store, State::joining, Cause::stale_copy, now);
    host.event(Event::copy_discarded, static_cast<unsigned>(store), p.node, s.store->records(), 0);
    s.store = std::make_shared<rs::Store>(spec.stores[store].config);
    host.store(static_cast<unsigned>(store), s.store);
    s.seeded = false;
    s.tainted = false;
    s.exchanged = false;
    s.merged = false;
    s.adrift_at = never;
    for (StoreLink& l : s.links) l.gave = false;
    s.reset_at = now.mono_ms;
    s.wait_until = now.mono_ms + spec.timing.startup_wait;
    // The peer whose copy is taken has nothing to take from this store.
    s.follow[slot(p)] = follow_none;
    for (Peer& other : peers) {
        if (&other == &p || !engaged(s, other)) continue;
        StoreLink& l = s.links[slot(other)];
        const Round& r = l.round;
        // A peer that exchanged with the served copy given up here holds
        // what that copy held, and is no fitter to be merged with the copy
        // taken in its place: merged, it would bring back records whose
        // deletes the keeper has forgotten. It has to take the new copy too.
        // Between two stores that serve, the lower node keeps, so only a
        // higher node can be made to; a lower one, if its copy is as unfit,
        // takes the keeper's itself and then makes this node take again.
        const bool shared = served && l.announced && r.hello_got && streams(r) &&
                            !(r.mode == Mode::copy && !r.keeper) && l.peer_state != frozen;
        if (shared && other.node > spec.node && s.follow[slot(other)] == follow_none)
            s.follow[slot(other)] = follow_due;
        // What the peer was told of the store no longer holds. The round
        // that follows still brings the deletes of a peer that has to take
        // the copy, which are as good as any.
        l.reopen = true;
    }
}

void Impl::forget(size_t store, Peer& p) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    if (l.synced) s.synced_at[slot(p)] = at.mono_ms;
    parted(s, l);
    if (l.owe_state) --p.owed;
    StoreLink kept;
    kept.announced = l.announced;
    kept.refused = l.refused;
    kept.owed = l.owed;
    l = std::move(kept);
}

bool Impl::on_round_hello(Peer& p, const Msg& m, Now now) {
    const int mine = exchanged_store(p, m);
    if (mine == no_store) return false;
    const size_t store = static_cast<size_t>(mine);
    Hosted& s = stores[store];
    if (m.code == static_cast<uint8_t>(State::failed) || m.name != spec.stores[store].name || m.shape != s.shape)
        return false;
    StoreLink& l = s.links[slot(p)];
    if (m.round == l.round.number) {
        // The answer to the round this node opened.
        if (l.round.hello_got) return false;
        got_hello(store, p, m, now);
        return true;
    }
    // The peer opens the next round, which it may once the two hellos of the
    // current one have crossed. Whatever was left of the current one is
    // given up.
    if (!l.round.hello_sent || !l.round.hello_got || l.round.number == UINT32_MAX ||
        m.round != l.round.number + 1)
        return false;
    const bool force = take_force(store, p);
    l.reopen = false;
    l.late = false;
    l.revoked = false;
    l.round = Round{};
    l.round.number = m.round;
    if (!send_store_hello(store, p, force, now)) return true;
    got_hello(store, p, m, now);
    return true;
}

bool Impl::on_store_state(Peer& p, const Msg& m, Now) {
    if (m.store >= p.theirs.size() || m.code == static_cast<uint8_t>(State::failed)) return false;
    // A peer tells every node it has said hello to, and may not know yet
    // that the two do not exchange this store.
    const int mine = exchanged_store(p, m);
    if (mine != no_store) stores[static_cast<size_t>(mine)].links[slot(p)].peer_state = m.code;
    return true;
}

bool Impl::on_xbegin(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    // The peer names the mode from its own side.
    const uint8_t expected = r.mode == Mode::merge ? mode_merge : (r.keeper ? mode_take : mode_keep);
    if (r.begin_got || m.code != expected) return false;
    r.begin_got = true;
    heard(p, r, now);
    // A peer that takes this store's copy has given its own up by now.
    if (r.mode == Mode::copy && r.keeper) stores[static_cast<size_t>(mine)].follow[slot(p)] = follow_none;
    return true;
}

bool Impl::on_xchunk(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    if (!r.begin_got || r.end_got || r.fail_got) return false;
    // The side that takes the copy sends nothing, and a chunk without items
    // would let a peer hold a round open for ever.
    if ((r.mode == Mode::copy && r.keeper) || m.items.empty()) return false;
    if (!chunk_rule(m, spec.chunk_bytes)) return false;
    r.got += m.items.size();
    heard(p, r, now);
    merge_items(static_cast<size_t>(mine), p, m.items, true, now);
    return true;
}

bool Impl::on_xend(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    StoreLink& l = stores[static_cast<size_t>(mine)].links[slot(p)];
    Round& r = l.round;
    if (!r.begin_got || r.end_got || r.fail_got || m.count != r.got) return false;
    r.end_got = true;
    r.provisional_got = (m.flags & 0x01) != 0;
    heard(p, r, now);
    l.ended = true;
    finish(static_cast<size_t>(mine), p, now);
    return true;
}

bool Impl::on_xfail(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    // Only a merge can fail for want of room: the side that takes a copy
    // starts empty.
    if (r.mode != Mode::merge || !r.begin_got || r.fail_got) return false;
    r.fail_got = true;
    heard(p, r, now);
    fail_round(static_cast<size_t>(mine), p, false, now);
    return true;
}

bool Impl::on_write(Peer& p, const Msg& m, Now now) {
    const int mine = exchanged_store(p, m);
    if (mine == no_store || m.items.empty() || !chunk_rule(m, spec.chunk_bytes)) return false;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    // What the peer writes while its stream is on its way is part of what
    // it sends.
    if (streams(r) && !over(r)) heard(p, r, now);
    // The side that takes a copy gives up all it holds, and with it what it
    // wrote before it learned that it takes one. Those writes come after its
    // store hello of the round and before its xbegin. They are passed over
    // here: this node's stream may be past their place already, and merged
    // they would be held by the copy that is kept and missing from the one
    // made of it. What came before that store hello was merged before this
    // node's stream began, and is sent with it.
    if (r.mode == Mode::copy && r.keeper && !r.begin_got) return true;
    merge_items(static_cast<size_t>(mine), p, m.items, false, now);
    return true;
}

bool Impl::merge_items(size_t store, Peer& p, const std::vector<std::string>& items, bool stream, Now now) {
    Hosted& s = stores[store];
    const rs::Config& c = spec.stores[store].config;
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    const uint64_t tolerance = static_cast<uint64_t>(c.clock_tolerance) * 1000 + 999;
    bool noted = false;
    for (const std::string& bytes : items) {
        rs::Item item;
        size_t used = 0;
        const rs::Status read = rs::decode(c.binding, reinterpret_cast<const unsigned char*>(bytes.data()),
                                           bytes.size(), item, used);
        if (read == rs::Status::corrupt) {
            drop(p, Cause::corrupt_item, now);
            return false;
        }
        if (read != rs::Status::ok || used != bytes.size() ||
            !clock.observe(item.stamp, now.wall_ms, tolerance) ||
            !clock.observe(item.incarnation, now.wall_ms, tolerance)) {
            drop(p, Cause::bad_item, now);
            return false;
        }
        // Of a round that has failed only the deletes are still wanted: the
        // side that keeps its copy in the round that follows must have them
        // all, and whatever else the other side holds is given up there.
        const Round& round = s.links[slot(p)].round;
        if (round.failed && streams(round) && !over(round) &&
            (item.kind == rs::Item::record || item.kind == rs::Item::touch))
            continue;
        // Nor are the records a peer streams that has still to take this
        // store's copy: they are of the copy that was given up. What such a
        // peer writes meanwhile is stored, as it is by every other node the
        // peer sends it to.
        if (stream && s.follow[slot(p)] != follow_none &&
            (item.kind == rs::Item::record || item.kind == rs::Item::touch))
            continue;
        const rs::Status merged = s.store->merge(item, seconds);
        if (merged == rs::Status::ok) {
            if (!noted) stored_from(store, p);
            noted = true;
            s.merged = true;
            s.links[slot(p)].gave = true;
            continue;
        }
        if (merged != rs::Status::no_room) {
            drop(p, Cause::bad_item, now);
            return false;
        }
        StoreLink& l = s.links[slot(p)];
        Round& r = l.round;
        const bool running = streams(r) && !over(r);
        if (running && r.mode == Mode::copy) {
            // A copy is taken into an empty store of the same shape, and the
            // side that keeps its copy is sent nothing.
            drop(p, Cause::bad_item, now);
            return false;
        }
        if (running) {
            fail_round(store, p, true, now);
        } else if (!l.force) {
            // No round is running to fail: the two stores are put in step
            // again by a copy.
            host.event(Event::exchange_failed, static_cast<unsigned>(store), p.node, r.number, 0);
            l.force = true;
            l.reopen = true;
        }
    }
    return true;
}

void Impl::stored_from(size_t store, const Peer& from) {
    Hosted& s = stores[store];
    // Only what a Serving peer sends counts here. Between stores that are
    // all Joining the rule would never come to rest: every round stores
    // something, were it only a delete both sides hold already.
    if (s.state != State::joining || s.links[slot(from)].peer_state != serving) return;
    // A peer that is not Serving may become so on this node's word alone,
    // once this node serves, with what the round between the two gave it. A
    // stream that has ended lacks the item, and one that is on its way may
    // be past its place: either is made provisional, and the round is run
    // again when no more can come. A peer that was told that all was sent
    // may be acting on it already, and would serve what it holds as soon as
    // this node says that it serves, so that round is run again at once and
    // not when the peer's own stream has ended: the store hello of the new
    // round is then ahead of anything this node says of its state.
    //
    // A peer that serves is sent what its other peers hold by them, with
    // one exception: the peer whose copy this
    // store is taking, when the item comes from a lower node. That round
    // sends the keeper nothing, the keeper may have passed over what the
    // sender streams, and between stores that serve the lower node's copy
    // is the one that is kept, so the keeper is to hold what it holds. What
    // a higher node sent is not passed back: its copy may be one the keeper
    // was right to pass over.
    for (const Peer& other : peers) {
        if (&other == &from || !accepted(s, other)) continue;
        StoreLink& l = s.links[slot(other)];
        if (!streams(l.round)) continue;
        const bool taken_from = l.round.mode == Mode::copy && !l.round.keeper && from.node < other.node;
        if (l.peer_state == serving && !taken_from) continue;
        if (l.round.end_sent) {
            if (!l.provisional && l.peer_state != serving) l.revoked = true;
            l.provisional = true;
        } else if (l.round.out != Out::begin)   // a stream that has not begun will carry the item
            l.late = true;
    }
}

void Impl::fail_round(size_t store, Peer& p, bool here, Now) {
    Round& r = stores[store].links[slot(p)].round;
    // The side that found no room reports it; the other is told by xfail.
    if (!r.failed && here) host.event(Event::exchange_failed, static_cast<unsigned>(store), p.node, r.number, 0);
    r.failed = true;
    // This node's stream goes on to the end of its covers and then ends with
    // xfail. A stream already past them ends with it at once, and one that
    // has ended says it after its xend when the failure is this node's.
    if (r.out == Out::records || r.out == Out::end || (r.out == Out::done && here && !r.fail_sent))
        r.out = Out::fail;
    host.ready(p.node);
}

void Impl::finish(size_t store, Peer& p, Now) {
    Hosted& s = stores[store];
    Round& r = s.links[slot(p)].round;
    if (r.finished || r.failed || !streams(r) || !r.end_sent || !r.end_got) return;
    r.finished = true;
    s.exchanged = true;
    s.adrift_at = never;
    s.sweep_now = true;
    host.event(Event::exchange_end, static_cast<unsigned>(store), p.node, r.got, mode_code(r));
}

bool Impl::awaiting_other(size_t store, const Peer& p) const {
    const Hosted& s = stores[store];
    for (const Peer& other : peers) {
        if (&other == &p || !live(other.phase)) continue;
        // Its hello or its store hello may still be on its way.
        if (other.phase == Phase::hello) return true;
        const StoreLink& l = s.links[slot(other)];
        if (l.refused != Cause::none) continue;
        if (!l.announced) {
            if (other.phase == Phase::stores) return true;
            continue;
        }
        if (l.peer_state == frozen || l.round.mode == Mode::none) continue;
        if (!l.ended) return true;
    }
    return false;
}

bool Impl::store_frame(size_t store, Peer& p, std::string& out, Now now) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    Msg m;
    m.store = static_cast<uint16_t>(s.wire);
    if (l.owe_state) {
        l.owe_state = false;
        --p.owed;
        m.type = Type::store_state;
        m.code = static_cast<uint8_t>(s.state);
        out.clear();
        encode(m, out);
        return true;
    }
    if (!accepted(s, p)) return false;
    Round& r = l.round;
    m.round = r.number;
    for (;;) {
        switch (r.out) {
            case Out::idle:
            case Out::done:
                return false;
            case Out::begin:
                m.type = Type::xbegin;
                m.code = mode_code(r);
                // The side that takes the copy has nothing to send.
                r.out = r.mode == Mode::copy && !r.keeper ? Out::end : Out::covers;
                r.cursor = rs::Cursor{};
                break;
            case Out::covers:
            case Out::records: {
                const bool covers = r.out == Out::covers;
                packed.clear();
                const size_t count = s.store->export_some(
                    r.cursor, covers ? rs::Export::covers : rs::Export::records, spec.chunk_bytes, packed);
                if (r.cursor.done || count == 0) {
                    r.cursor = rs::Cursor{};
                    r.out = covers ? (r.failed ? Out::fail : Out::records) : Out::end;
                }
                if (count == 0) continue;
                m.type = Type::xchunk;
                m.packed.swap(packed);
                m.packed_count = static_cast<uint32_t>(count);
                r.sent += count;
                break;
            }
            case Out::end:
                m.type = Type::xend;
                m.count = r.sent;
                // More may still reach this node over another link; the peer
                // must not take what it was sent for all there is.
                l.provisional = l.late || (s.state == State::joining && awaiting_other(store, p));
                l.late = false;
                m.flags = l.provisional ? 0x01 : 0x00;
                r.end_sent = true;
                r.out = Out::done;
                break;
            case Out::fail:
                m.type = Type::xfail;
                m.code = 1;
                r.fail_sent = true;
                r.out = Out::done;
                break;
        }
        out.clear();
        encode(m, out);
        if (m.type == Type::xchunk) packed.swap(m.packed);   // keeps its room for the next chunk
        if (m.type == Type::xend) finish(store, p, now);
        return true;
    }
}

bool Impl::any_open(const Hosted& s) const {
    for (const StoreLink& l : s.links)
        if (l.round.number != 0 && !over(l.round)) return true;
    return false;
}

void Impl::set_state(size_t store, State state, Cause cause, Now now) {
    Hosted& s = stores[store];
    const bool thawed = s.state == State::frozen && state != State::frozen;
    s.state = state;
    s.cause = cause;
    if (thawed) {
        s.thawed_at = now.mono_ms;
        s.wait_until = now.mono_ms + spec.timing.startup_wait;
    }
    host.state(static_cast<unsigned>(store), state, cause, s.store->records());
    for (Peer& p : peers) {
        if (!engaged(s, p)) continue;
        StoreLink& l = s.links[slot(p)];
        if (!l.owe_state) {
            l.owe_state = true;
            ++p.owed;
        }
        // A round that carried nothing because this store was Frozen is
        // opened again by this side.
        if (thawed && l.round.mode == Mode::none && !l.round.sourced) l.reopen = true;
        host.ready(p.node);
    }
}

bool Impl::promote(size_t store, Now now) {
    Hosted& s = stores[store];
    size_t in_step = 0, serving_peers = 0, joining_peers = 0, largest = members.size();
    bool link_refused = false, serving_done = true, joining_done = true;
    for (size_t k = 0; k < peers.size(); ++k) {
        const Peer& p = peers[k];
        if (p.refusal != Cause::none) link_refused = true;
        // Its hello or a store hello has still to come.
        if (p.phase == Phase::hello || p.phase == Phase::stores) return false;
        if (p.phase != Phase::up) continue;
        largest = std::max(largest, p.members);
        const StoreLink& l = s.links[k];
        if (l.refused != Cause::none) return false;
        if (!l.announced) continue;
        ++in_step;
        const Round& r = l.round;
        const bool done = r.finished && !r.provisional_got;
        if (l.peer_state == serving) {
            ++serving_peers;
            if (!done) serving_done = false;
        } else if (l.peer_state == joining) {
            ++joining_peers;
            // A round without streams counts for the side that left a stale
            // copy aside because it has a source, and never for the other.
            if (!done && !(over(r) && r.mode == Mode::none && r.sourced)) joining_done = false;
        }
    }
    Cause cause = Cause::none;
    if (serving_peers != 0) {
        // A refusal remembered for some other member does not count here:
        // one member with a bad clock or key must not keep a node that has
        // merged with a serving peer out of service.
        if (!serving_done) return false;
        cause = Cause::merged;
    } else {
        if (link_refused || !joining_done) return false;
        const uint64_t wait = spec.timing.startup_wait;
        if (members.size() <= 2) {
            if (in_step != 0)
                cause = Cause::quorum;
            else if (!spec.strict && !linked_once && since(now, started) >= wait)
                cause = Cause::alone;
            else
                return false;
        } else {
            if (2 * (1 + joining_peers) <= largest) return false;
            // A member that holds a current copy may still be on its way.
            const uint64_t from = std::max(started, std::max(s.reset_at, s.thawed_at));
            if (joining_peers != peers.size() && since(now, from) < wait) return false;
            cause = Cause::quorum;
        }
    }
    const uint64_t records = s.store->records();
    const bool empty = records == 0 && !s.merged;
    s.seeded = true;
    s.tainted = false;
    s.wait_until = never;
    set_state(store, State::serving, cause, now);
    host.event(empty ? Event::started_empty : Event::recovered, static_cast<unsigned>(store), 0,
               empty ? 0 : records, 0);
    // A stale copy that was left aside is now made to take this one.
    for (StoreLink& l : s.links)
        if (l.round.mode == Mode::none && l.round.sourced) l.reopen = true;
    s.sweep_now = true;
    return true;
}

void Impl::sweep(size_t store, Now now) {
    Hosted& s = stores[store];
    // Only while every other member is linked and in step does this store
    // know what its peers hold.
    bool peers_current = true;
    for (const Peer& p : peers)
        if (p.phase != Phase::up || !accepted(s, p) || !s.links[slot(p)].synced) peers_current = false;
    s.store->sweep(static_cast<int64_t>(now.wall_ms / 1000), peers_current);
    s.swept_at = now.mono_ms;
    host.event(Event::swept, static_cast<unsigned>(store), 0, peers_current ? 1 : 0, 0);
}

void Impl::review(Now now) {
    for (int wire : by_wire) {
        const size_t store = static_cast<size_t>(wire);
        Hosted& s = stores[store];
        for (int pass = 0; pass < review_passes; ++pass) {
            bool again = false;
            for (size_t k = 0; k < peers.size(); ++k) {
                StoreLink& l = s.links[k];
                const Round& r = l.round;
                const bool synced = accepted(s, peers[k]) && s.state != State::frozen &&
                                    l.peer_state != frozen && r.finished;
                if (l.synced && !synced) s.synced_at[k] = now.mono_ms;
                l.synced = synced;
            }
            if (s.state == State::joining && promote(store, now)) again = true;
            for (size_t k = 0; k < peers.size(); ++k) {
                Peer& p = peers[k];
                if (!engaged(s, p)) continue;
                StoreLink& l = s.links[k];
                const Round& r = l.round;
                // A round in which a merge found no room is followed by a
                // copy, once both sides have sent every delete they hold.
                if (r.failed && over(r)) {
                    l.force = true;
                    l.reopen = true;
                }
                // A tainted store takes the copy of every current peer.
                if (s.tainted && l.announced && r.hello_sent && !(r.my_flags & flag_tainted) &&
                    current(l.peer_state, l.peer_flags))
                    l.reopen = true;
                // What was sent as provisional is sent again once nothing
                // more can reach this node over another link, and what was
                // sent as all there is and no longer is, at once.
                if (l.revoked || (l.provisional && r.finished && !awaiting_other(store, p))) l.reopen = true;
                // A peer that has still to take this store's copy is asked
                // to, now that the copy is whole and served. A Frozen one
                // opens a round itself when it has thawed.
                if (s.follow[k] == follow_due && s.state == State::serving && l.announced &&
                    l.peer_state != frozen && !taking(s))
                    l.reopen = true;
                // A round this node opens of its own accord waits until its
                // store hello fits the link allowance, which it does as the
                // carrier takes what is queued. Only a store hello that has
                // to be sent now, the first of a link or the answer to the
                // peer's, drops the link when it does not fit.
                if (l.reopen && r.hello_sent && r.hello_got && hello_fits(store)) {
                    start_round(store, p, now);
                    again = true;
                }
            }
            if (!again) break;
        }
        if (s.sweep_now) {
            s.sweep_now = false;
            if (s.state == State::serving && !any_open(s)) sweep(store, now);
        }
    }
}

void Impl::join_tick(Now now) {
    const uint64_t stall = spec.timing.exchange_stall;
    for (int wire : by_wire) {
        Hosted& s = stores[static_cast<size_t>(wire)];
        if (s.wait_until <= now.mono_ms) s.wait_until = never;
        for (size_t k = 0; k < peers.size(); ++k) {
            Peer& p = peers[k];
            const Round& r = s.links[k].round;
            if (!live(p.phase) || r.number == 0 || over(r)) continue;
            bool stalled = false;
            // What the peer still owes this round is waited for as long as
            // it sends something of any round on the link: it sends the
            // streams of its stores one after the other, so a round whose
            // turn has not come hears nothing of its own meanwhile.
            const uint64_t heard_at = std::max(r.in_at, p.stream_at);
            if (!r.hello_got) {
                // The answer to round 1 has the wait for store hellos.
                stalled = r.number > 1 && since(now, heard_at) >= stall;
            } else if (streams(r)) {
                if (!r.end_got && !r.fail_got && since(now, heard_at) >= stall) stalled = true;
                if (!r.end_sent && !r.fail_sent && since(now, std::max(r.out_at, p.pulled_at)) >= stall)
                    stalled = true;
            }
            if (stalled) drop(p, Cause::exchange_stalled, now);
        }
        if (s.state == State::serving && !any_open(s) && since(now, s.swept_at) >= spec.timing.sweep)
            s.sweep_now = true;
    }
}

uint64_t Impl::join_deadline() const {
    const uint64_t stall = spec.timing.exchange_stall;
    uint64_t earliest = never;
    for (int wire : by_wire) {
        const Hosted& s = stores[static_cast<size_t>(wire)];
        if (s.state == State::joining) earliest = std::min(earliest, s.wait_until);
        bool open = false;
        for (size_t k = 0; k < peers.size(); ++k) {
            const Peer& p = peers[k];
            const Round& r = s.links[k].round;
            if (r.number == 0 || over(r)) continue;
            open = true;
            if (!live(p.phase)) continue;
            const uint64_t heard_at = std::max(r.in_at, p.stream_at);
            if (!r.hello_got) {
                if (r.number > 1) earliest = std::min(earliest, heard_at + stall);
            } else if (streams(r)) {
                if (!r.end_got && !r.fail_got) earliest = std::min(earliest, heard_at + stall);
                if (!r.end_sent && !r.fail_sent)
                    earliest = std::min(earliest, std::max(r.out_at, p.pulled_at) + stall);
            }
        }
        if (s.state == State::serving && !open) earliest = std::min(earliest, s.swept_at + spec.timing.sweep);
    }
    return earliest;
}

bool Impl::rounds_closed() const {
    for (int wire : by_wire)
        if (any_open(stores[static_cast<size_t>(wire)])) return false;
    return true;
}

void Impl::submit(size_t store, rs::Op op, Done done, Now now) {
    Hosted& s = stores[store];
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    op.stamp = clock.next(now.wall_ms);
    // The write is charged while it is in hand.
    const uint64_t cost = static_cast<uint64_t>(op.context.size()) + op.key.size() + op.value.size() + 64;
    if (!charge(s, cost)) {
        if (done) done(Result::no_room, 0);
        return;
    }
    rs::Prepared prepared = s.store->prepare(op, seconds);
    rs::Status status = prepared.status;
    if (status == rs::Status::ok) {
        for (const rs::Item& item : prepared.items) {
            status = s.store->commit(item, prepared.hold, seconds);
            if (status != rs::Status::ok) break;
        }
    }
    s.store->release(prepared.hold);
    release(s, cost);
    if (status == rs::Status::ok) {
        const rs::Config& c = spec.stores[store].config;
        for (const rs::Item& item : prepared.items) {
            Msg m;
            m.type = Type::write;
            m.store = static_cast<uint16_t>(s.wire);
            m.items.emplace_back();
            rs::encode(c.binding, item, m.items.back());
            for (Peer& p : peers) {
                if (!accepted(s, p)) continue;
                StoreLink& l = s.links[slot(p)];
                // Every peer the store is exchanged with is sent every
                // write, whatever it last said of itself and wherever its
                // round stands. A stream may already be past the place, and
                // a peer whose round is over becomes Serving on that round
                // without another, at a moment this node learns of only
                // later. A peer whose store hello has still to come is sent
                // it by the stream, which begins after that hello. Only a
                // Frozen peer is left out: by its own account it is out of
                // step, and it is put in step by a round once it has thawed.
                if (l.peer_state == frozen) continue;
                Frame f;
                f.type = Type::write;
                encode(m, f.bytes);
                f.store = static_cast<int>(store);
                f.charged = f.bytes.size();
                if (!charge(s, f.charged)) {
                    // What cannot wait in the queue is sent by a new round,
                    // opened as soon as its store hello fits.
                    l.reopen = true;
                    continue;
                }
                send(p, std::move(f), now);
            }
        }
    }
    if (done) done(result_of(status), status == rs::Status::ok ? prepared.version : 0);
}

Result Impl::touch(size_t store, std::string_view context, int64_t expires, Now now) {
    Hosted& s = stores[store];
    rs::Op op;
    op.kind = rs::Op::touch;
    op.context = std::string(context);
    op.expires = expires;
    op.stamp = clock.next(now.wall_ms);
    return result_of(s.store->apply(op, static_cast<int64_t>(now.wall_ms / 1000)));
}

}  // namespace rl
