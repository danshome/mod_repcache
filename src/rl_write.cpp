// SPDX-License-Identifier: Apache-2.0
// The background send: local writes and touches, applied and answered at
// once; the batches that carry them to the peer within the send interval;
// sequence numbers and acknowledgements; and the deletion entries that keep
// every delete until the peer holds it.
#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include "rl_impl.hpp"
#include "rs_wire.hpp"

namespace rl {
namespace {

constexpr uint8_t frozen = static_cast<uint8_t>(State::frozen);

uint64_t wire_size(std::string_view item) { return 4 + item.size(); }

}  // namespace

Written Impl::submit(size_t store, rs::Op op, Now now) {
    Hosted& s = stores[store];
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    op.stamp = clock.next(now.wall_ms);
    // The write is charged while it is in hand.
    const uint64_t cost = static_cast<uint64_t>(op.context.size()) + op.key.size() + op.value.size() + 64;
    if (!charge(s, cost)) return Written{Result::no_room, 0};
    rs::Prepared prepared = s.store->prepare(op, seconds);
    rs::Status status = prepared.status;
    const bool deletes = op.kind == rs::Op::remove || op.kind == rs::Op::remove_context;
    uint64_t entry = 0;
    // A delete the store would apply is kept before it is applied and
    // answered, on a node that has a peer, linked or not (docs/store-link.md,
    // "The deletion file").
    if (status == rs::Status::ok && deletes && !peers.empty() && !prepared.items.empty()) {
        entry = s.entries + 1;
        if (!host.keep_delete(static_cast<unsigned>(store), entry, prepared.items.front())) {
            s.store->release(prepared.hold);
            release(s, cost);
            host.event(Event::delete_unsaved, static_cast<unsigned>(store), 0, 0, 0);
            return Written{Result::no_room, 0};
        }
        s.entries = entry;
    }
    if (status == rs::Status::ok) {
        for (const rs::Item& item : prepared.items) {
            status = s.store->commit(item, prepared.hold, seconds);
            if (status != rs::Status::ok) break;
        }
    }
    s.store->release(prepared.hold);
    release(s, cost);
    // Encoded only when some peer is to be sent them.
    if (status == rs::Status::ok && carried(s)) {
        const rs::Config& c = spec.stores[store].config;
        for (const rs::Item& item : prepared.items) {
            std::string bytes;
            rs::encode(c.binding, item, bytes);
            if (deletes)
                queue_delete(store, bytes, entry, now);
            else
                queue_item(store, bytes, now);
        }
    }
    return Written{result_of(status), status == rs::Status::ok ? prepared.version : 0};
}

Result Impl::touch(size_t store, std::string_view context, int64_t expires, Now now) {
    Hosted& s = stores[store];
    rs::Op op;
    op.kind = rs::Op::touch;
    op.context = std::string(context);
    op.expires = expires;
    op.stamp = clock.next(now.wall_ms);
    bool stored = false;
    const rs::Status status = s.store->apply(op, static_cast<int64_t>(now.wall_ms / 1000), nullptr, &stored);
    // A touch the store did not keep changed nothing here, and is not sent.
    if (status == rs::Status::ok && stored) {
        // Every husk the context holds goes ahead of the touch: the ones the
        // touch just left, and the ones held before it, such as a sweep's.
        // It is the set the round's touches pass sends. They go in a batch
        // sealed now, before any touches or round frame is built, so a peer
        // that still holds one of those records unswept takes its husk
        // first, and the touch does not make it readable again there. The
        // touch itself goes with the touches, below.
        // With no peer to carry them there is nothing to send.
        if (!carried(s)) return result_of(status);
        rs::Cursor cursor;
        cursor.context = op.context;
        std::string packed;
        bool queued = false;
        while (!cursor.done) {
            packed.clear();
            s.store->export_touch(cursor, spec.chunk_bytes, packed);
            size_t at = 0;
            std::string_view item;
            // The store's own export: its first byte is the kind (rs_wire.cpp).
            while (rs::next_prefixed(packed, at, item)) {
                if (item.empty() || static_cast<uint8_t>(item[0]) != rs::Item::husk) continue;
                queue_item(store, item, now);
                queued = true;
            }
        }
        if (queued)
            for (Peer& p : peers)
                if (carries(s, p)) seal(store, p, now);
        rs::Item item;
        item.kind = rs::Item::touch;
        item.context = op.context;
        item.expires = expires;
        item.stamp = op.stamp;
        queue_touch(store, item, queued, now);
    }
    return result_of(status);
}

// The peer the store is exchanged with is sent every change, whatever it
// last said of itself and wherever its round stands. A stream may already be
// past the place, and a peer whose round is over becomes Serving on that round
// without another, at a moment this node learns of only later. A peer whose
// store hello has still to come is sent it by the stream, which begins after
// that hello. Only a Frozen peer is left out: by its own account it is out of
// step, and it is put in step by a round once it has thawed.
bool Impl::carried(const Hosted& s) const {
    for (const Peer& p : peers)
        if (carries(s, p)) return true;
    return false;
}

void Impl::queue_item(size_t store, std::string_view item, Now now) {
    Hosted& s = stores[store];
    for (Peer& p : peers) {
        if (!carries(s, p)) continue;
        StoreLink& l = s.links[slot(p)];
        if (l.peer_state == frozen) continue;
        // The chunk rule, and the most items a write frame can count.
        if (l.batch_count != 0 &&
            (l.batch.size() + wire_size(item) > spec.chunk_bytes || l.batch_count == max_write_items))
            seal(store, p, now);
        const uint64_t cost = wire_size(item) + (l.batch_count == 0 ? write_head : 0);
        if (!charge(s, cost)) {
            cannot_queue(store, p);
            continue;
        }
        if (l.batch_count == 0) l.batch_at = now.mono_ms;
        rs::append_prefixed(l.batch, item);
        ++l.batch_count;
        l.batch_charge += cost;
    }
}

void Impl::queue_delete(size_t store, const std::string& item, uint64_t entry, Now now) {
    Hosted& s = stores[store];
    for (Peer& p : peers) {
        if (!carries(s, p)) continue;
        StoreLink& l = s.links[slot(p)];
        if (l.peer_state == frozen) continue;
        // In order with the writes before it.
        seal(store, p, now);
        Msg m;
        m.type = Type::write;
        m.store = static_cast<uint16_t>(s.wire);
        m.seq = l.sent_seq + 1;
        m.items = {item};
        Frame f;
        f.type = Type::write;
        encode(m, f.bytes);
        f.store = static_cast<int>(store);
        f.charged = f.bytes.size();
        if (!charge(s, f.charged)) {
            cannot_queue(store, p);
            continue;
        }
        l.sent_seq = m.seq;
        if (entry != 0) l.carried.emplace_back(m.seq, entry);
        send(p, std::move(f), now);
    }
}

void Impl::queue_touch(size_t store, const rs::Item& touch, bool after_husks, Now now) {
    Hosted& s = stores[store];
    for (Peer& p : peers) {
        if (!carries(s, p)) continue;
        StoreLink& l = s.links[slot(p)];
        // A husk that found no room gave up the batch and set reopen. Sent
        // alone, the touch could reach the peer before the round brings the
        // husk, and lift the record there; the round carries both.
        if (after_husks && l.reopen) continue;
        auto found = l.dirty.find(touch.context);
        if (found == l.dirty.end()) {
            if (!charge(s, touch.context.size() + dirty_cost)) {
                cannot_queue(store, p);
                continue;
            }
            if (l.dirty.empty()) l.dirty_at = now.mono_ms;
            found = l.dirty.emplace(touch.context, DirtyTouch{}).first;
        }
        found->second.expires = touch.expires;
        found->second.stamp = touch.stamp;
    }
}

void Impl::seal(size_t store, Peer& p, Now now) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    if (l.batch_count == 0) return;
    Msg m;
    m.type = Type::write;
    m.store = static_cast<uint16_t>(s.wire);
    m.seq = ++l.sent_seq;
    m.packed.swap(l.batch);
    m.packed_count = l.batch_count;
    Frame f;
    f.type = Type::write;
    encode(m, f.bytes);
    f.store = static_cast<int>(store);
    f.charged = l.batch_charge;   // what the batch was charged is the frame's size
    l.batch.clear();
    l.batch_count = 0;
    l.batch_charge = 0;
    send(p, std::move(f), now);
}

void Impl::seal_all(Peer& p, Now now) {
    for (int i : by_wire) seal(static_cast<size_t>(i), p, now);
}

void Impl::give_up(size_t store, Peer& p) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    release(s, l.batch_charge);
    std::string().swap(l.batch);
    l.batch_count = 0;
    l.batch_charge = 0;
    for (const auto& entry : l.dirty) release(s, entry.first.size() + dirty_cost);
    l.dirty.clear();
    l.touches_due = false;
}

void Impl::cannot_queue(size_t store, Peer& p) {
    // Nothing is dropped while the link is up: the round's streams carry
    // every kind of item the store holds. It opens as soon
    // as its store hello fits.
    give_up(store, p);
    stores[store].links[slot(p)].reopen = true;
}

bool Impl::took_write(size_t store, Peer& p, uint64_t seq) {
    StoreLink& l = stores[store].links[slot(p)];
    if (seq != l.got_seq + 1) return false;
    l.got_seq = seq;
    return true;
}

bool Impl::on_ack(Peer& p, const Msg& m, Now) {
    const int mine = exchanged_store(p, m);
    if (mine == no_store) return false;
    const size_t store = static_cast<size_t>(mine);
    StoreLink& l = stores[store].links[slot(p)];
    // Never below what it acknowledged already, never past what was sent.
    if (m.seq < l.acked_seq || m.seq > l.sent_seq) return false;
    l.acked_seq = m.seq;
    // Every entry the ack covers joins the held set first, so the prefix
    // grows, and the file is rewritten, once for the whole ack.
    Hosted& s = stores[store];
    bool covered = false;
    while (!l.carried.empty() && l.carried.front().first <= m.seq) {
        const uint64_t entry = l.carried.front().second;
        l.carried.pop_front();
        if (entry > s.acked) s.acked_above.insert(entry);
        covered = true;
    }
    if (covered) acknowledge_through(store, s.acked);
    return true;
}

bool Impl::write_frame(size_t store, Peer& p, std::string& out) {
    Hosted& s = stores[store];
    StoreLink& l = s.links[slot(p)];
    Msg m;
    m.store = static_cast<uint16_t>(s.wire);
    if (l.owe_ack) {
        l.owe_ack = false;
        m.type = Type::ack;
        m.seq = l.got_seq;
        out.clear();
        encode(m, out);
        return true;
    }
    if (!l.touches_due) return false;
    // The touches go out in frames under the chunk rule, each context giving
    // back its charge as it goes.
    const std::string& binding = spec.stores[store].config.binding;
    m.type = Type::touches;
    packed.clear();
    uint64_t total = 0;
    uint32_t count = 0;
    std::string bytes;
    while (!l.dirty.empty()) {
        auto first = l.dirty.begin();
        rs::Item item;
        item.kind = rs::Item::touch;
        item.context = first->first;
        item.expires = first->second.expires;
        item.stamp = first->second.stamp;
        bytes.clear();
        rs::encode(binding, item, bytes);
        if (count != 0 && total + wire_size(bytes) > spec.chunk_bytes) break;
        rs::append_prefixed(packed, bytes);
        total += wire_size(bytes);
        ++count;
        release(s, first->first.size() + dirty_cost);
        l.dirty.erase(first);
    }
    if (l.dirty.empty()) l.touches_due = false;
    m.packed.swap(packed);
    m.packed_count = count;
    out.clear();
    encode(m, out);
    packed.swap(m.packed);   // keeps its room for the next frame
    return true;
}

void Impl::acknowledge_through(size_t store, uint64_t through) {
    Hosted& s = stores[store];
    uint64_t prefix = std::max(s.acked, through);
    // What was held above the old prefix joins it as far as it runs on.
    while (!s.acked_above.empty() && *s.acked_above.begin() <= prefix + 1) {
        prefix = std::max(prefix, *s.acked_above.begin());
        s.acked_above.erase(s.acked_above.begin());
    }
    if (prefix == s.acked) return;
    s.acked = prefix;
    host.drop_deletes(static_cast<unsigned>(store), prefix);
    host.event(Event::deletes_acked, static_cast<unsigned>(store), 0, prefix, 0);
}

void Impl::write_tick(Now now) {
    const uint64_t interval = spec.timing.send_interval;
    for (Peer& p : peers) {
        // A link in re-handshake seals nothing until it resumes.
        if (p.phase != Phase::up || p.upkeep != Upkeep::none) continue;
        for (int i : by_wire) {
            const size_t store = static_cast<size_t>(i);
            StoreLink& l = stores[store].links[slot(p)];
            if (l.batch_count != 0 && now.mono_ms >= l.batch_at + interval) seal(store, p, now);
            if (!l.dirty.empty() && !l.touches_due && now.mono_ms >= l.dirty_at + interval) {
                // The touches follow every write made before them.
                seal(store, p, now);
                l.touches_due = true;
                host.ready(p.node);
            }
        }
    }
}

uint64_t Impl::write_deadline() const {
    const uint64_t interval = spec.timing.send_interval;
    uint64_t earliest = never;
    for (const Peer& p : peers) {
        if (p.phase != Phase::up || p.upkeep != Upkeep::none) continue;
        for (int i : by_wire) {
            const StoreLink& l = stores[static_cast<size_t>(i)].links[slot(p)];
            if (l.batch_count != 0) earliest = std::min(earliest, l.batch_at + interval);
            if (!l.dirty.empty() && !l.touches_due) earliest = std::min(earliest, l.dirty_at + interval);
        }
    }
    return earliest;
}

bool Impl::sending() const {
    for (const Peer& p : peers) {
        if (p.phase != Phase::up) continue;
        for (int i : by_wire) {
            const StoreLink& l = stores[static_cast<size_t>(i)].links[slot(p)];
            if (l.batch_count != 0 || !l.dirty.empty() || l.owe_ack || l.round.owe_done) return true;
        }
    }
    return false;
}

Cause Impl::load_deletes(size_t store, Now now) {
    Hosted& s = stores[store];
    const rs::Config& c = spec.stores[store].config;
    const int64_t seconds = static_cast<int64_t>(now.wall_ms / 1000);
    const uint64_t tolerance = static_cast<uint64_t>(c.clock_tolerance) * 1000 + 999;
    const auto refused = [&](uint64_t id, Cause cause) {
        host.event(Event::kept_refused, static_cast<unsigned>(store), 0, id, static_cast<uint64_t>(cause));
        return cause;
    };
    for (const auto& entry : spec.stores[store].kept_deletes) {
        // An entry past its keep_until merges as nothing, as a tombstone
        // would be dropped. Any other refusal fails the whole load. The file
        // passed its check, so a refusal is the clock's, which stepped back
        // behind the stamp, or the settings', which no longer take the item.
        if (!clock.observe(entry.second.stamp, now.wall_ms, tolerance)) return refused(entry.first, Cause::clock);
        if (s.store->merge(entry.second, seconds) != rs::Status::ok)
            return refused(entry.first, Cause::deletion_setting);
        s.entries = std::max(s.entries, entry.first);
    }
    return Cause::none;
}

}  // namespace rl
