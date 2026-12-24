// SPDX-License-Identifier: Apache-2.0
// Joining: the rounds in which two servers exchange what a store holds, the
// round table that decides between merging and taking a copy, the step from
// Joining to Serving, and the sweep.
#include <algorithm>
#include <utility>

#include "rl_impl.hpp"
#include "rs_wire.hpp"

namespace rl {
namespace {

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
    return r.end_sent && r.end_got;
}

// The round table. Both sides decide from the same two store hellos, so they
// decide alike; the first row that applies wins. Held is the seeded flag.
//
//   this side            peer        mode
//   Frozen               any         none
//   any                  Frozen      none
//   not held             held        copy; the peer keeps
//   held                 not held    copy; this side keeps
//   not held             not held    merge
//   held, both fresh     held        merge
//   held, either stale   held        copy; the lower node number keeps
void decide(Round& r, uint16_t me, uint16_t peer) {
    r.keeper = false;
    // A guard only: a store leaves Frozen for Joining before it says hello,
    // so no store hello says Frozen, and nothing is sent from a Frozen copy
    // (spec 4.7).
    if (r.my_state == frozen || r.peer_state == frozen) {
        r.mode = Mode::none;
        return;
    }
    const bool my_held = (r.my_flags & flag_seeded) != 0, their_held = (r.peer_flags & flag_seeded) != 0;
    if (my_held != their_held) {
        r.mode = Mode::copy;
        r.keeper = my_held;
    } else if (!my_held || (r.my_flags & r.peer_flags & flag_fresh)) {
        r.mode = Mode::merge;
    } else {
        r.mode = Mode::copy;
        r.keeper = me < peer;
    }
}

uint8_t mode_code(const Round& r) {
    if (r.mode == Mode::merge) return mode_merge;
    return r.keeper ? mode_keep : mode_take;
}

// The items a covers pass carries: whatever removes or hides a record.
bool is_cover(rs::Item::Kind kind) {
    return kind == rs::Item::tombstone || kind == rs::Item::context_tombstone || kind == rs::Item::husk;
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
    const uint64_t last = std::max(s.synced_at[slot(p)], s.reset_at);
    return at.mono_ms > last ? at.mono_ms - last : 0;
}

uint8_t Impl::flags_of(size_t store, const Peer& p) const {
    const Hosted& s = stores[store];
    const rs::Config& c = spec.stores[store].config;
    uint8_t flags = 0;
    if (s.seeded) flags |= flag_seeded;
    // Half the tombstone retention, in milliseconds.
    if (gap(s, p) <= 500 * static_cast<uint64_t>(c.tombstone_seconds)) flags |= flag_fresh;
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

bool Impl::send_store_hello(size_t store, Peer& p, Now now) {
    Hosted& s = stores[store];
    Round& r = s.links[slot(p)].round;
    Msg m;
    m.type = Type::store_hello;
    m.store = static_cast<uint16_t>(s.wire);
    m.round = r.number;
    m.name = spec.stores[store].name;
    m.shape = s.shape;
    m.code = static_cast<uint8_t>(s.state);
    m.flags = flags_of(store, p);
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
    const uint32_t number = l.round.number + 1;
    l.reopen = false;
    l.round = Round{};
    l.round.number = number;
    l.round.in_at = now.mono_ms;
    return send_store_hello(store, p, now);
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
    if (r.mode == Mode::none) return;
    // The side that takes a copy gives its own up before any item of the
    // round is merged.
    if (r.mode == Mode::copy && !r.keeper) discard_copy(store, p, now);
    host.event(Event::exchange_begin, static_cast<unsigned>(store), p.node, r.number, mode_code(r));
    r.out = Out::begin;
    r.out_at = now.mono_ms;
    r.in_at = now.mono_ms;
    host.ready(p.node);
}

void Impl::discard_copy(size_t store, Peer& p, Now now) {
    Hosted& s = stores[store];
    const uint64_t records = s.store->records();
    // A store that was never held and holds no record gives nothing up.
    const bool gives_up = s.seeded || records != 0;
    if (s.state == State::serving) set_state(store, State::joining, Cause::stale_copy, now);
    if (gives_up) host.event(Event::copy_discarded, static_cast<unsigned>(store), p.node, records, 0);
    // Its deletes still in force are kept and sent to the keeper, so nothing
    // it deleted returns (spec 4.5 rule 6). Husks, touches and records go.
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    auto empty = std::make_shared<rs::Store>(spec.stores[store].config);
    s.store->for_each_item([&](const rs::Item& item) {
        const bool kept = item.kind == rs::Item::tombstone || item.kind == rs::Item::context_tombstone;
        if (kept && item.keep_until > seconds) empty->merge(item, seconds);
    });
    s.store = std::move(empty);
    host.store(static_cast<unsigned>(store), s.store);
    s.seeded = false;
    s.merged = false;
    s.reset_at = now.mono_ms;
    std::fill(s.synced_at.begin(), s.synced_at.end(), now.mono_ms);
    s.wait_until = now.mono_ms + spec.timing.startup_wait;
}

void Impl::forget(size_t store, Peer& p) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    if (l.synced) s.synced_at[slot(p)] = at.mono_ms;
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
    l.reopen = false;
    l.round = Round{};
    l.round.number = m.round;
    if (!send_store_hello(store, p, now)) return true;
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
    return true;
}

bool Impl::on_xchunk(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    if (!r.begin_got || r.end_got) return false;
    // A chunk without items would let a peer hold a round open for ever.
    if (m.items.empty() || !chunk_rule(m, spec.chunk_bytes)) return false;
    r.got += m.items.size();
    heard(p, r, now);
    // The side that takes this store's copy sends its covers only.
    const bool from_taker = r.mode == Mode::copy && r.keeper;
    merge_items(static_cast<size_t>(mine), p, m.items, true, from_taker, now);
    return true;
}

bool Impl::on_xend(Peer& p, const Msg& m, Now now) {
    int mine = no_store;
    const Place place = place_of(*this, p, m, mine);
    if (place != Place::present) return place == Place::passed;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    if (!r.begin_got || r.end_got || m.count != r.got) return false;
    r.end_got = true;
    heard(p, r, now);
    finish(static_cast<size_t>(mine), p, now);
    return true;
}

bool Impl::on_write(Peer& p, const Msg& m, Now now) {
    const int mine = exchanged_store(p, m);
    if (mine == no_store || m.items.empty() || !chunk_rule(m, spec.chunk_bytes)) return false;
    Round& r = stores[static_cast<size_t>(mine)].links[slot(p)].round;
    // What the peer writes while its stream is on its way is part of what
    // it sends.
    if (streams(r) && !over(r)) heard(p, r, now);
    // The side that takes this store's copy gives up all it holds but its
    // deletes, and with it what it wrote before it learned that it takes
    // one. Those writes come after its store hello of the round and before
    // its xbegin. Their records and touches are passed over here: this
    // node's stream may be past their place already, and merged they would
    // be held by the copy that is kept and missing from the one made of it.
    // Their covers are merged, as the taker keeps them. What came before
    // that store hello was merged before this node's stream began, and is
    // sent with it.
    const bool covers_only = r.mode == Mode::copy && r.keeper && !r.begin_got;
    merge_items(static_cast<size_t>(mine), p, m.items, false, covers_only, now);
    return true;
}

bool Impl::merge_items(size_t store, Peer& p, const std::vector<std::string>& items, bool stream,
                       bool covers_only, Now now) {
    Hosted& s = stores[store];
    const rs::Config& c = spec.stores[store].config;
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    const uint64_t tolerance = static_cast<uint64_t>(c.clock_tolerance) * 1000 + 999;
    const uint64_t where = stream ? 1 : 0;
    for (const std::string& bytes : items) {
        rs::Item item;
        size_t used = 0;
        const rs::Status read = rs::decode(c.binding, reinterpret_cast<const unsigned char*>(bytes.data()),
                                           bytes.size(), item, used);
        // An item that fails its integrity check is dropped and counted; the
        // link and the round go on (spec 4.5 rule 8).
        if (read == rs::Status::corrupt) {
            host.event(Event::item_refused, static_cast<unsigned>(store), p.node, 2, where);
            continue;
        }
        if (read != rs::Status::ok || used != bytes.size() ||
            !clock.observe(item.stamp, now.wall_ms, tolerance) ||
            !clock.observe(item.incarnation, now.wall_ms, tolerance)) {
            drop(p, Cause::bad_item, now);
            return false;
        }
        if (covers_only && !is_cover(item.kind)) {
            // A taker's stream is its covers pass; anything else in it is a lie.
            if (stream) {
                drop(p, Cause::bad_item, now);
                return false;
            }
            continue;
        }
        const rs::Status merged = s.store->merge(item, seconds);
        if (merged == rs::Status::ok) {
            s.merged = true;
            continue;
        }
        // An item the store has no room for is missing here until a later
        // change or round brings it (spec 4.4 rule 4).
        if (merged == rs::Status::no_room) {
            host.event(Event::item_refused, static_cast<unsigned>(store), p.node, 1, where);
            continue;
        }
        drop(p, Cause::bad_item, now);
        return false;
    }
    return true;
}

void Impl::finish(size_t store, Peer& p, Now) {
    Hosted& s = stores[store];
    Round& r = s.links[slot(p)].round;
    if (r.finished || !streams(r) || !r.end_sent || !r.end_got) return;
    r.finished = true;
    s.sweep_now = true;
    host.event(Event::exchange_end, static_cast<unsigned>(store), p.node, r.got, mode_code(r));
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
    // A merge stream and the keeper's run three passes: covers, touches,
    // records. The taker's is its covers only.
    const bool taker = r.mode == Mode::copy && !r.keeper;
    for (;;) {
        switch (r.out) {
            case Out::idle:
            case Out::done:
                return false;
            case Out::begin:
                m.type = Type::xbegin;
                m.code = mode_code(r);
                r.out = Out::covers;
                r.cursor = rs::Cursor{};
                break;
            case Out::covers:
            case Out::touches:
            case Out::records: {
                const Out pass = r.out;
                const rs::Export what = pass == Out::covers    ? rs::Export::covers
                                        : pass == Out::touches ? rs::Export::touches
                                                               : rs::Export::records;
                packed.clear();
                const size_t count = s.store->export_some(r.cursor, what, spec.chunk_bytes, packed);
                if (r.cursor.done || count == 0) {
                    r.cursor = rs::Cursor{};
                    if (pass == Out::covers)
                        r.out = taker ? Out::end : Out::touches;
                    else
                        r.out = pass == Out::touches ? Out::records : Out::end;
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
                r.end_sent = true;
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
        if (thawed && l.round.mode == Mode::none) l.reopen = true;
        host.ready(p.node);
    }
}

bool Impl::promote(size_t store, Now now) {
    Hosted& s = stores[store];
    // (a) The current round with the peer has finished, and had streams.
    bool done = !peers.empty(), peer_serving = false;
    for (size_t k = 0; k < peers.size() && done; ++k) {
        const StoreLink& l = s.links[k];
        if (peers[k].phase != Phase::up || !accepted(s, peers[k]) || !l.round.finished) done = false;
        if (l.peer_state == serving) peer_serving = true;
    }
    Cause cause = Cause::none;
    if (done)
        cause = peer_serving ? Cause::merged : Cause::quorum;
    else if (!spec.strict && !linked_once && since(now, started) >= spec.timing.startup_wait)
        cause = Cause::alone;   // (b) a node that never linked
    else
        return false;
    const uint64_t records = s.store->records();
    const bool empty = records == 0 && !s.merged;
    s.seeded = true;
    s.wait_until = never;
    set_state(store, State::serving, cause, now);
    host.event(empty ? Event::started_empty : Event::recovered, static_cast<unsigned>(store), 0,
               empty ? 0 : records, 0);
    s.sweep_now = true;
    return true;
}

void Impl::sweep(size_t store, Now now) {
    Hosted& s = stores[store];
    // Only while the peer is linked and in step does this store know what
    // it holds.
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
                const bool synced = accepted(s, peers[k]) && s.state != State::frozen &&
                                    l.peer_state != frozen && l.round.finished;
                if (l.synced && !synced) s.synced_at[k] = now.mono_ms;
                l.synced = synced;
            }
            if (s.state == State::joining && promote(store, now)) again = true;
            for (size_t k = 0; k < peers.size(); ++k) {
                Peer& p = peers[k];
                if (!engaged(s, p)) continue;
                const StoreLink& l = s.links[k];
                // A round this node opens of its own accord waits until its
                // store hello fits the link allowance, which it does as the
                // carrier takes what is queued. Only a store hello that has
                // to be sent now, the first of a link or the answer to the
                // peer's, drops the link when it does not fit.
                if (l.reopen && l.round.hello_sent && l.round.hello_got && hello_fits(store)) {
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
                if (!r.end_got && since(now, heard_at) >= stall) stalled = true;
                if (!r.end_sent && since(now, std::max(r.out_at, p.pulled_at)) >= stall) stalled = true;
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
                if (!r.end_got) earliest = std::min(earliest, heard_at + stall);
                if (!r.end_sent) earliest = std::min(earliest, std::max(r.out_at, p.pulled_at) + stall);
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
                // The peer the store is exchanged with is sent every write,
                // whatever it last said of itself and wherever its round
                // stands. A stream may already be past the place, and a peer
                // whose round is over becomes Serving on that round without
                // another, at a moment this node learns of only later. A peer
                // whose store hello has still to come is sent it by the
                // stream, which begins after that hello. Only a Frozen peer is
                // left out: by its own account it is out of step, and it is
                // put in step by a round once it has thawed.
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
