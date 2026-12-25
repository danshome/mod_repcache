// SPDX-License-Identifier: Apache-2.0
#pragma once
// An in-memory network and a set of nodes for the link engine tests. Nothing
// here reads a clock, starts a thread or opens a socket: time is a counter the
// test moves, and every random choice comes from one seeded generator, so a
// run is repeated exactly by its seed.
//
// The network gives each pair of nodes one ordered, reliable stream while its
// link is up. A link holds at most one frame in flight in each direction and
// asks the sending engine for the next only when that one has been handed
// over. A frame is handed over only while the receiving engine says it can
// take one.
//
// The harness keeps the engine's contract for dropping a link. When an engine
// asks for a link to be dropped, the frames it still gives are delivered in
// order with the link's delay, then the link is closed and the other engine is
// told the peer closed it, unless that one has dropped the link as well. The
// engine that dropped is never told. A drop whose last frames cannot be
// delivered, because they are stalled or the other side takes nothing, closes
// after drain_limit_ms without them.
//
// Things that fall on the same millisecond are handled in a fixed order: due
// timers by node number, then each pair in order of its lower and then its
// higher node number, and within a pair the direction from the lower node
// first. That is repeated until nothing more can happen at that time.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rs_check.hpp"
#include "rs_store.hpp"
#include "rs_wire.hpp"

// A budget of 1 MiB with values up to 4096 bytes, the name as binding.
inline rl::StoreSpec plain(const std::string& name) {
    rl::StoreSpec spec;
    spec.name = name;
    spec.config.binding = name;
    spec.config.budget = uint64_t{1} << 20;
    spec.config.max_value = 4096;
    spec.config.tombstone_seconds = 3600;
    return spec;
}

struct SimOptions {
    unsigned nodes = 2;
    bool strict = false;
    std::vector<rl::StoreSpec> stores = {plain("s")};
    rl::Timing timing;
    uint32_t chunk_bytes = 65536;
    // The node that listens on each of its links, as the primary of an
    // enrollment does (src/rl_net.cpp); the other end dials. 0: the lower
    // node of each pair.
    unsigned listener = 0;
};

// What the harness starts node `node` with, before any edit. The generation
// here is a placeholder: every start gives the engine a new one.
inline rl::NodeSpec spec_of(unsigned node, const SimOptions& options = SimOptions{}) {
    rl::NodeSpec spec;
    spec.node = static_cast<uint16_t>(node);
    for (unsigned i = 1; i <= options.nodes; ++i) spec.members.push_back(static_cast<uint16_t>(i));
    spec.strict = options.strict;
    spec.stores = options.stores;
    spec.timing = options.timing;
    spec.chunk_bytes = options.chunk_bytes;
    spec.generation = node;
    return spec;
}

// Nodes are numbered from 1. An engine is told about its peers by those
// numbers, whatever node number an edit gave the peer's own configuration.
class Sim {
public:
    // One call the engine made to its host. For a state change, a holds the
    // record count. For link_down, link_refused and store_refused, cause is
    // the cause the event carries in a.
    struct Seen {
        uint64_t at;
        bool is_state;
        rl::Event event;
        rl::State state;
        rl::Cause cause;
        unsigned store;
        uint16_t peer;
        uint64_t a, b;
    };

    static constexpr uint64_t wall_base = 1700000000000ull;
    static constexpr uint64_t drain_limit_ms = 1000;

    Sim(uint64_t seed, SimOptions options) : options_(std::move(options)), generator_(seed) {
        CHECK(options_.nodes >= 1 && options_.nodes <= 64);
        nodes_.resize(options_.nodes + 1);
        for (unsigned n = 1; n <= options_.nodes; ++n) {
            nodes_[n].host.sim = this;
            nodes_[n].host.node = n;
            nodes_[n].spec = spec_of(n, options_);
        }
        pairs_.resize(static_cast<size_t>(options_.nodes + 1) * (options_.nodes + 1));
    }
    Sim(const Sim&) = delete;
    Sim& operator=(const Sim&) = delete;

    // Changes what the node is started with. Before start(node).
    void edit(unsigned node, const std::function<void(rl::NodeSpec&)>& change) { change(at(node).spec); }

    // A new engine with a new generation and empty stores, given what the
    // node's deletion file holds. It links at once with every live node it is
    // not cut from.
    void start(unsigned node) {
        Node& n = at(node);
        CHECK(!n.engine);
        rl::NodeSpec spec = n.spec;
        spec.generation = generator_.next() | 1;
        for (size_t i = 0; i < spec.stores.size(); ++i) {
            if (i < n.deletes.size())
                for (const auto& entry : n.deletes[i]) spec.stores[i].kept_deletes.push_back(entry);
            spec.stores[i].deletes_damaged = n.damaged;
        }
        n.damaged = false;
        n.stores.clear();
        n.states.clear();
        n.seen.clear();
        n.calls.clear();
        n.leaving = false;
        n.engine = std::make_unique<rl::Engine>(std::move(spec), n.host, now_of(node));
        for (unsigned other = 1; other <= options_.nodes; ++other) {
            if (other == node || !nodes_[other].engine) continue;
            Pair& p = pair(node, other);
            if (!p.cut) p.relink_at = now_;
        }
    }

    // The engine is destroyed. Its peers are told the link was lost, and what
    // was in flight to or from it is gone.
    void kill(unsigned node) {
        Node& n = at(node);
        CHECK(n.engine);
        for (unsigned other = 1; other <= options_.nodes; ++other) {
            if (other == node) continue;
            Pair& p = pair(node, other);
            if (p.up) shut(node, other, rl::Cause::lost, node);
            p.relink_at = never;
        }
        n.engine.reset();
        n.leaving = false;
    }

    // A planned leave: the engine is asked to leave, time runs until it says
    // it has left, which its leave setting bounds, and then it is destroyed.
    // The node links with no one meanwhile.
    void leave(unsigned node) {
        Node& n = at(node);
        CHECK(n.engine);
        n.leaving = true;
        n.engine->leave(now_of(node));
        const uint64_t end = now_ + n.spec.timing.leave;
        for (;;) {
            pump();
            if (n.engine->left()) break;
            const uint64_t t = next_time();
            CHECK(t <= end);   // the leave is over by its setting at the latest
            now_ = t;
        }
        kill(node);
    }

    // Both ends lose the link now, with everything in flight, and the pair
    // does not link again until it is healed.
    void cut(unsigned a, unsigned b) {
        Pair& p = pair(a, b);
        p.cut = true;
        if (p.up) shut(a, b, rl::Cause::lost, 0);
        p.relink_at = never;
    }

    // The pair may link again, and does so after 1 ms.
    void heal(unsigned a, unsigned b) {
        Pair& p = pair(a, b);
        if (!p.cut) return;
        p.cut = false;
        p.attempt = 0;
        if (!p.up && can_link(a, b)) p.relink_at = now_ + 1;
    }

    // Right after the next frame of that type is delivered between the two,
    // in either direction, the pair is cut as cut() does.
    void cut_after_next(unsigned a, unsigned b, rl::Type type) {
        CHECK(peer_of(a, b));
        triggers_.push_back(Trigger{false, a, b, static_cast<uint8_t>(type)});
    }
    // Right after the next frame of that type is delivered to or from the
    // node, it is killed and started again.
    void restart_after_next(unsigned node, rl::Type type) {
        CHECK(node >= 1 && node <= options_.nodes);
        triggers_.push_back(Trigger{true, node, 0, static_cast<uint8_t>(type)});
    }

    // Frames from one node to the other are held, in order, and not lost.
    void stall(unsigned from, unsigned to, bool on) { dir(from, to).stalled = on; }

    // Frames of one type from one node to the other are held, and everything
    // behind them, as stall does.
    void hold_type(unsigned from, unsigned to, rl::Type type, bool on) {
        Dir& d = dir(from, to);
        if (on)
            d.held.insert(static_cast<uint8_t>(type));
        else
            d.held.erase(static_cast<uint8_t>(type));
    }

    // Each frame between the two takes a number of milliseconds drawn from
    // this range. The default is 1 to 1.
    void delay(unsigned a, unsigned b, uint32_t min_ms, uint32_t max_ms) {
        CHECK(min_ms <= max_ms);
        Pair& p = pair(a, b);
        p.delay_min = min_ms;
        p.delay_max = max_ms;
    }

    void skew(unsigned node, int64_t wall_offset_ms) { at(node).skew = wall_offset_ms; }

    // Flips the lowest bit of the last byte of the next frame of that type
    // sent from one node to the other.
    void corrupt_next(unsigned from, unsigned to, rl::Type type) {
        dir(from, to).corrupt.insert(static_cast<uint8_t>(type));
    }
    // Flips one byte inside the integrity tag of the first item of the next
    // frame of that type sent from one node to the other. The frame still
    // decodes; the item fails its check.
    void corrupt_next_item(unsigned from, unsigned to, rl::Type type) {
        dir(from, to).damage_tag.insert(static_cast<uint8_t>(type));
    }

    // Hands a raw frame to engine `to` at once, as if `from` had sent it, with
    // no delay. While the engine cannot take a frame it waits, in order, and is
    // handed over as soon as the engine can. It is not counted by frames(). A
    // frame for a pair whose link is not up is thrown away.
    void inject(unsigned from, unsigned to, std::string frame) {
        if (!pair(from, to).up) return;
        dir(from, to).injected.push_back(std::move(frame));
        hand_injected(from, to);
    }

    // Everything due in the next `ms` milliseconds, in order of time.
    void run(uint64_t ms) {
        const uint64_t end = now_ + ms;
        for (;;) {
            pump();
            const uint64_t t = next_time();
            if (t > end) break;
            now_ = t;
        }
        now_ = end;
    }

    // Runs until the predicate holds, checked after everything due at each
    // instant was done. True when it held within the limit.
    bool run_until(const std::function<bool()>& holds, uint64_t limit_ms = 60000) {
        const uint64_t end = now_ + limit_ms;
        for (;;) {
            pump();
            if (holds()) return true;
            const uint64_t t = next_time();
            if (t > end) {
                now_ = end;
                return false;
            }
            now_ = t;
        }
    }

    // Runs until, at one instant: no frame is in flight, held back or waiting
    // to be handed over; every pair of live nodes that is not cut is linked; no engine has a
    // frame to send; and every live engine is idle. False when that does not
    // happen within the limit.
    bool settle(uint64_t limit_ms = 120000) {
        const uint64_t end = now_ + limit_ms;
        for (;;) {
            pump();
            if (quiet()) return true;
            const uint64_t t = next_time();
            if (t > end) {
                now_ = end;
                return false;
            }
            now_ = t;
        }
    }

    // The pair's link is up, neither end has dropped it and both hellos were
    // accepted.
    bool linked(unsigned a, unsigned b) const {
        const Pair& p = pair(a, b);
        return p.up && p.accepted[0] && p.accepted[1] && !p.dropped[0] && !p.dropped[1];
    }

    // Virtual mono_ms.
    uint64_t now() const { return now_; }
    // The time the node's engine is called with now.
    rl::Now now_of(unsigned node) const { return rl::Now{wall(node), now_}; }
    // The node's wall_ms: wall_base + now() + the node's skew.
    uint64_t wall(unsigned node) const {
        return static_cast<uint64_t>(static_cast<int64_t>(wall_base + now_) + at(node).skew);
    }
    // The configuration the node is, or will be, started with, edits included.
    const rl::NodeSpec& spec(unsigned node) const { return at(node).spec; }

    // Local writes, answered when the call returns.
    rl::Written create(unsigned node, const std::string& ctx, const std::string& key, const std::string& value,
                       int64_t ttl = 900, unsigned store = 0) {
        rs::Op op;
        op.kind = rs::Op::create;
        op.context = ctx;
        op.key = key;
        op.value = value;
        op.expires = seconds(node) + ttl;
        return submit(node, store, std::move(op));
    }
    rl::Written update(unsigned node, const std::string& ctx, const std::string& key, const std::string& value,
                       int32_t expected = 0, int64_t ttl = 900, unsigned store = 0) {
        rs::Op op;
        op.kind = rs::Op::update;
        op.context = ctx;
        op.key = key;
        op.value = value;
        op.expected_version = expected;
        op.expires = seconds(node) + ttl;
        return submit(node, store, std::move(op));
    }
    rl::Written remove(unsigned node, const std::string& ctx, const std::string& key, unsigned store = 0) {
        rs::Op op;
        op.kind = rs::Op::remove;
        op.context = ctx;
        op.key = key;
        return submit(node, store, std::move(op));
    }
    rl::Written remove_context(unsigned node, const std::string& ctx, unsigned store = 0) {
        rs::Op op;
        op.kind = rs::Op::remove_context;
        op.context = ctx;
        return submit(node, store, std::move(op));
    }
    rl::Result touch(unsigned node, const std::string& ctx, int64_t ttl, unsigned store = 0) {
        return engine(node).touch(store, ctx, seconds(node) + ttl, now_of(node));
    }
    // A read as a reader outside the engine makes it: by the state and the
    // store the engine last gave its host.
    rl::Read read(unsigned node, const std::string& ctx, const std::string& key, unsigned store = 0) {
        const Node& n = at(node);
        CHECK(store < n.states.size() && store < n.stores.size());
        return rl::read_gated(n.states[store], n.stores[store].get(), ctx, key, seconds(node));
    }

    rl::Engine& engine(unsigned node) {
        Node& n = at(node);
        CHECK(n.engine);
        return *n.engine;
    }
    rl::State state(unsigned node, unsigned store = 0) const {
        const Node& n = at(node);
        CHECK(store < n.states.size());
        return n.states[store];
    }
    // The store last given through Host::store.
    rs::Store& store(unsigned node, unsigned store = 0) {
        Node& n = at(node);
        CHECK(store < n.stores.size() && n.stores[store]);
        return *n.stores[store];
    }
    // Everything the node's engine told its host since the node was last
    // started, oldest first.
    const std::vector<Seen>& seen(unsigned node) const { return at(node).seen; }
    // Events of one kind for one store. Events of a link carry store 0.
    unsigned count(unsigned node, rl::Event event, unsigned store = 0) const {
        unsigned total = 0;
        for (const Seen& s : at(node).seen)
            if (!s.is_state && s.event == event && s.store == store) ++total;
        return total;
    }
    // Frames of one type delivered so far from one node to the other.
    size_t frames(unsigned from, unsigned to, rl::Type type) const {
        const Dir& d = dir(from, to);
        const auto found = d.delivered.find(static_cast<uint8_t>(type));
        return found == d.delivered.end() ? 0 : found->second;
    }
    // Frames an engine had to send without having said so through
    // Host::ready. settle finds them by asking; a carrier that waits to be
    // told would have left them unsent.
    uint64_t unannounced() const { return unannounced_; }

    // Read-only taps for a test that follows what each frame carried. Neither
    // may call back into the Sim. on_frame is called with every frame an
    // engine gives, as it is put on its way (delivered false, after any
    // damage asked for), and with every frame handed to an engine, just
    // before it is (delivered true). Injected frames are not shown. on_seen
    // is called with each entry as seen() records it.
    std::function<void(unsigned from, unsigned to, const std::string& frame, bool delivered)> on_frame;
    std::function<void(unsigned node, const Seen&)> on_seen;

    // The node's deletion file, in memory. It lasts across kill and start.
    // How many entries it holds for the store.
    size_t kept(unsigned node, unsigned store = 0) const {
        const Node& n = at(node);
        return store < n.deletes.size() ? n.deletes[store].size() : 0;
    }
    // While set, keep_delete returns false and keeps nothing.
    void fail_deletes(unsigned node, bool on) { at(node).fail_deletes = on; }
    // The next start passes deletes_damaged for every store.
    void damage_deletes(unsigned node) { at(node).damaged = true; }
    // The node's calls of keep_delete ("keep") and drop_deletes ("drop"), and
    // the moments a local write returned ("answer"), oldest first, since the
    // node was last started.
    const std::vector<std::string>& calls(unsigned node) const { return at(node).calls; }

private:
    static constexpr uint64_t never = UINT64_MAX;

    struct Host : rl::Host {
        Sim* sim = nullptr;
        unsigned node = 0;
        void ready(uint16_t peer) override { sim->on_ready(node, peer); }
        void drop(uint16_t peer, rl::Cause, bool reconnect_now) override {
            sim->on_drop(node, peer, reconnect_now);
        }
        void state(unsigned store, rl::State state, rl::Cause cause, uint64_t records) override {
            Node& n = sim->nodes_[node];
            if (n.states.size() <= store) n.states.resize(store + 1, rl::State::failed);
            n.states[store] = state;
            n.seen.push_back(Seen{sim->now_, true, rl::Event{}, state, cause, store, 0, records, 0});
            if (sim->on_seen) sim->on_seen(node, n.seen.back());
        }
        void store(unsigned store, std::shared_ptr<rs::Store> held) override {
            Node& n = sim->nodes_[node];
            if (n.stores.size() <= store) n.stores.resize(store + 1);
            n.stores[store] = std::move(held);
        }
        void event(rl::Event event, unsigned store, uint16_t peer, uint64_t a, uint64_t b) override {
            Node& n = sim->nodes_[node];
            rl::Cause cause = rl::Cause::none;
            if (event == rl::Event::link_down || event == rl::Event::link_refused ||
                event == rl::Event::store_refused)
                cause = static_cast<rl::Cause>(a);
            n.seen.push_back(Seen{sim->now_, false, event, rl::State{}, cause, store, peer, a, b});
            if (sim->on_seen) sim->on_seen(node, n.seen.back());
            if (event == rl::Event::link_up && sim->peer_of(node, peer)) {
                Pair& p = sim->pair(node, peer);
                if (p.up) p.accepted[side(node, peer)] = true;
            }
        }
        bool keep_delete(unsigned store, uint64_t id, const rs::Item& item) override {
            Node& n = sim->nodes_[node];
            n.calls.push_back("keep");
            if (n.fail_deletes) return false;
            if (n.deletes.size() <= store) n.deletes.resize(store + 1);
            n.deletes[store][id] = item;
            return true;
        }
        void drop_deletes(unsigned store, uint64_t through) override {
            Node& n = sim->nodes_[node];
            n.calls.push_back("drop");
            if (store >= n.deletes.size()) return;
            auto& entries = n.deletes[store];
            entries.erase(entries.begin(), entries.upper_bound(through));
        }
    };

    struct Node {
        rl::NodeSpec spec;
        Host host;                               // outlives the engine that calls it
        std::unique_ptr<rl::Engine> engine;      // null while the node is not running
        std::vector<std::shared_ptr<rs::Store>> stores;
        std::vector<rl::State> states;
        std::vector<Seen> seen;
        std::vector<std::string> calls;
        std::vector<std::map<uint64_t, rs::Item>> deletes;   // the deletion file, by store
        bool fail_deletes = false, damaged = false;
        int64_t skew = 0;
        bool leaving = false;
    };

    // One direction of a pair.
    struct Dir {
        bool flying = false;                     // a frame is in flight
        std::string frame;
        uint64_t due = 0;
        bool want = false;                       // the sender may have a frame to give
        bool stalled = false;
        std::set<uint8_t> held, corrupt, damage_tag;
        std::deque<std::string> injected;
        std::map<uint8_t, size_t> delivered;
    };

    // The link of two nodes. Index 0 is the lower node number, or the
    // direction from it; index 1 the higher.
    struct Pair {
        bool up = false, cut = false;
        Dir dir[2];
        bool accepted[2] = {false, false};       // that end accepted the other's hello
        bool dropped[2] = {false, false};        // that end's engine asked for the link to be dropped
        uint64_t drop_limit[2] = {0, 0};
        bool reconnect_now = false;
        uint64_t up_at = 0, relink_at = never;
        unsigned attempt = 0;
        uint32_t delay_min = 1, delay_max = 1;
    };

    // What cut_after_next and restart_after_next wait for: a pair to cut, or
    // with `restart` node a to restart.
    struct Trigger {
        bool restart;
        unsigned a, b;
        uint8_t type;
    };

    Node& at(unsigned node) {
        CHECK(node >= 1 && node <= options_.nodes);
        return nodes_[node];
    }
    const Node& at(unsigned node) const {
        CHECK(node >= 1 && node <= options_.nodes);
        return nodes_[node];
    }
    bool peer_of(unsigned node, unsigned peer) const {
        return peer >= 1 && peer <= options_.nodes && peer != node;
    }
    size_t pair_index(unsigned a, unsigned b) const {
        CHECK(peer_of(a, b) && a >= 1 && a <= options_.nodes);
        const unsigned low = std::min(a, b), high = std::max(a, b);
        return static_cast<size_t>(low) * (options_.nodes + 1) + high;
    }
    Pair& pair(unsigned a, unsigned b) { return pairs_[pair_index(a, b)]; }
    const Pair& pair(unsigned a, unsigned b) const { return pairs_[pair_index(a, b)]; }
    // Which end of its pair with `other` the node is.
    static unsigned side(unsigned node, unsigned other) { return node < other ? 0 : 1; }
    Dir& dir(unsigned from, unsigned to) { return pair(from, to).dir[side(from, to)]; }
    const Dir& dir(unsigned from, unsigned to) const { return pair(from, to).dir[side(from, to)]; }

    int64_t seconds(unsigned node) const { return static_cast<int64_t>(wall(node) / 1000); }
    static const unsigned char* bytes(const std::string& s) {
        return reinterpret_cast<const unsigned char*>(s.data());
    }

    rl::Written submit(unsigned node, unsigned store, rs::Op op) {
        Node& n = at(node);
        CHECK(n.engine);
        const rl::Written written = n.engine->submit(store, std::move(op), now_of(node));
        n.calls.push_back("answer");
        return written;
    }

    void on_ready(unsigned node, unsigned peer) {
        if (!peer_of(node, peer)) return;
        if (pair(node, peer).up) dir(node, peer).want = true;
    }

    // Whether `node` dials its link to `peer`. Only the dialing end can make
    // the next connection at once: the carrier drops reconnect_now on the end
    // that listens (src/rl_net.cpp, schedule_after_failure and apply_control).
    bool dials(unsigned node, unsigned peer) const {
        const unsigned listener = options_.listener ? options_.listener : std::min(node, peer);
        return node != listener;
    }

    void on_drop(unsigned node, unsigned peer, bool reconnect_now) {
        if (!peer_of(node, peer)) return;
        Pair& p = pair(node, peer);
        reconnect_now = reconnect_now && dials(node, peer);
        if (!p.up) {
            // The connection is closed already: only the hurry is passed on.
            // A drop made from link_down inside shut() is kept for
            // finish_drops, which reads it after shut() as the carrier's
            // finish() does after link_down (src/rl_net.cpp).
            if (!reconnect_now) return;
            p.reconnect_now = true;
            if (p.relink_at != never) p.relink_at = std::min(p.relink_at, now_ + 1);
            return;
        }
        const unsigned s = side(node, peer);
        if (!p.dropped[s]) {
            p.dropped[s] = true;
            p.drop_limit[s] = now_ + drain_limit_ms;
        }
        p.dir[s].want = true;
        if (reconnect_now) p.reconnect_now = true;
    }

    bool can_link(unsigned a, unsigned b) const {
        const Node& x = at(a);
        const Node& y = at(b);
        return x.engine && y.engine && !x.leaving && !y.leaving && !pair(a, b).cut;
    }

    void bring_up(unsigned a, unsigned b) {
        Pair& p = pair(a, b);
        p.up = true;
        p.up_at = now_;
        p.relink_at = never;
        p.reconnect_now = false;
        for (unsigned s = 0; s < 2; ++s) {
            p.accepted[s] = false;
            p.dropped[s] = false;
            p.dir[s].flying = false;
            p.dir[s].frame.clear();
            p.dir[s].want = true;
            p.dir[s].injected.clear();
        }
        const unsigned low = std::min(a, b), high = std::max(a, b);
        nodes_[low].engine->link_up(static_cast<uint16_t>(high), now_of(low));
        nodes_[high].engine->link_up(static_cast<uint16_t>(low), now_of(high));
    }

    // Closes the pair's link with everything in flight. Each live end that
    // has not dropped the link itself is told with the cause, except `silent`.
    void shut(unsigned a, unsigned b, rl::Cause cause, unsigned silent) {
        Pair& p = pair(a, b);
        const bool told[2] = {!p.dropped[0], !p.dropped[1]};
        p.up = false;
        for (unsigned s = 0; s < 2; ++s) {
            p.accepted[s] = false;
            p.dropped[s] = false;
            p.dir[s].flying = false;
            p.dir[s].frame.clear();
            p.dir[s].want = false;
            p.dir[s].injected.clear();
        }
        const unsigned low = std::min(a, b), high = std::max(a, b);
        const unsigned ends[2] = {low, high};
        for (unsigned s = 0; s < 2; ++s) {
            const unsigned node = ends[s], other = ends[1 - s];
            if (!told[s] || node == silent || !nodes_[node].engine) continue;
            nodes_[node].engine->link_down(static_cast<uint16_t>(other), cause, now_of(node));
        }
    }

    // Hands over what was injected for this direction, as far as the
    // receiving engine takes it.
    bool hand_injected(unsigned from, unsigned to) {
        Pair& p = pair(from, to);
        Dir& d = p.dir[side(from, to)];
        bool progress = false;
        while (p.up && !d.injected.empty()) {
            if (p.dropped[side(to, from)]) {
                d.injected.clear();
                progress = true;
                break;
            }
            rl::Engine& receiver = *nodes_[to].engine;
            if (!receiver.can_receive(static_cast<uint16_t>(from))) break;
            const std::string frame = std::move(d.injected.front());
            d.injected.pop_front();
            receiver.received(static_cast<uint16_t>(from), bytes(frame), frame.size(), now_of(to));
            progress = true;
        }
        return progress;
    }

    bool blocked(const Dir& d) const {
        return d.stalled || (!d.frame.empty() && d.held.count(static_cast<uint8_t>(d.frame[0])) != 0);
    }

    // One direction of a link that is up: hands over what has arrived and
    // puts the sender's next frame in flight.
    bool move(unsigned from, unsigned to) {
        Pair& p = pair(from, to);
        Dir& d = p.dir[side(from, to)];
        bool progress = hand_injected(from, to);
        if (d.flying && d.due <= now_ && !blocked(d)) {
            if (p.dropped[side(to, from)]) {
                // The receiver has dropped the link and takes nothing more.
                d.flying = false;
                d.frame.clear();
                progress = true;
            } else if (nodes_[to].engine->can_receive(static_cast<uint16_t>(from))) {
                const std::string frame = std::move(d.frame);
                d.flying = false;
                d.frame.clear();
                ++d.delivered[static_cast<uint8_t>(frame[0])];
                if (on_frame) on_frame(from, to, frame, true);
                nodes_[to].engine->received(static_cast<uint16_t>(from), bytes(frame), frame.size(),
                                            now_of(to));
                progress = true;
                fire(from, to, static_cast<uint8_t>(frame[0]));
            }
        }
        if (p.up && !d.flying && d.want) {
            std::string frame;
            if (nodes_[from].engine->next_frame(static_cast<uint16_t>(to), frame, now_of(from))) {
                launch(from, to, p, d, std::move(frame));
                progress = true;
            } else {
                d.want = false;
            }
        }
        return progress;
    }

    // The first trigger the delivered frame meets, if any, is spent and done.
    void fire(unsigned from, unsigned to, uint8_t type) {
        for (size_t i = 0; i < triggers_.size(); ++i) {
            const Trigger t = triggers_[i];
            const bool hit = t.restart ? (t.a == from || t.a == to)
                                       : pair_index(t.a, t.b) == pair_index(from, to);
            if (t.type != type || !hit) continue;
            triggers_.erase(triggers_.begin() + static_cast<std::ptrdiff_t>(i));
            if (t.restart) {
                kill(t.a);
                start(t.a);
            } else {
                cut(t.a, t.b);
            }
            return;
        }
    }

    void launch(unsigned from, unsigned to, Pair& p, Dir& d, std::string frame) {
        CHECK(!frame.empty());
        const auto damaged = d.corrupt.find(static_cast<uint8_t>(frame[0]));
        if (damaged != d.corrupt.end()) {
            d.corrupt.erase(damaged);
            frame.back() = static_cast<char>(frame.back() ^ 1);
        }
        const auto tagged = d.damage_tag.find(static_cast<uint8_t>(frame[0]));
        if (tagged != d.damage_tag.end()) {
            d.damage_tag.erase(tagged);
            rl::Msg m;
            CHECK(rl::decode(bytes(frame), frame.size(), frame.size(), m) && !m.items.empty());
            // The tag is the last eight bytes of an item.
            m.items[0].back() = static_cast<char>(m.items[0].back() ^ 1);
            frame.clear();
            rl::encode(m, frame);
        }
        uint64_t delay = p.delay_min;
        if (p.delay_max > p.delay_min) delay += generator_.below(uint64_t{p.delay_max} - p.delay_min + 1);
        if (on_frame) on_frame(from, to, frame, false);
        d.frame = std::move(frame);
        d.flying = true;
        d.due = now_ + delay;
    }

    // Closes a link that an engine dropped once every end that dropped it
    // has nothing more to give, or has run out of time to give it.
    bool finish_drops(unsigned a, unsigned b) {
        Pair& p = pair(a, b);
        if (!p.up || (!p.dropped[0] && !p.dropped[1])) return false;
        for (unsigned s = 0; s < 2; ++s) {
            if (!p.dropped[s]) continue;
            const Dir& d = p.dir[s];
            if ((d.flying || d.want) && now_ < p.drop_limit[s]) return false;
        }
        shut(a, b, rl::Cause::closed, 0);
        // Read after shut(): an end told of the close there may still ask to
        // reconnect at once, as a dialer in a planned gap does.
        const bool at_once = p.reconnect_now;
        if (can_link(a, b)) {
            if (now_ - p.up_at >= options_.timing.backoff_max) p.attempt = 0;
            p.relink_at =
                now_ + (at_once ? 1 : rl::backoff_ms(p.attempt++, options_.timing, generator_.next()));
        }
        return true;
    }

    // Everything that can happen at the present time.
    void pump() {
        for (unsigned round = 0;; ++round) {
            CHECK(round < 1000000);   // an engine whose timer never moves on
            bool progress = false;
            for (unsigned n = 1; n <= options_.nodes; ++n) {
                rl::Engine* engine = nodes_[n].engine.get();
                if (engine && engine->next_deadline() <= now_) {
                    engine->tick(now_of(n));
                    progress = true;
                }
            }
            for (unsigned a = 1; a <= options_.nodes; ++a) {
                for (unsigned b = a + 1; b <= options_.nodes; ++b) {
                    Pair& p = pair(a, b);
                    if (!p.up) {
                        if (p.relink_at <= now_ && can_link(a, b)) {
                            bring_up(a, b);
                            progress = true;
                        }
                        continue;
                    }
                    if (move(a, b)) progress = true;
                    if (move(b, a)) progress = true;
                    if (finish_drops(a, b)) progress = true;
                }
            }
            if (!progress) break;
        }
    }

    // The next time anything is due, after everything due now was done.
    uint64_t next_time() const {
        uint64_t t = never;
        const auto consider = [&t, this](uint64_t when) {
            if (when > now_ && when < t) t = when;
        };
        for (unsigned n = 1; n <= options_.nodes; ++n) {
            if (!nodes_[n].engine) continue;
            const uint64_t deadline = nodes_[n].engine->next_deadline();
            CHECK(deadline > now_);
            consider(deadline);
        }
        for (unsigned a = 1; a <= options_.nodes; ++a) {
            for (unsigned b = a + 1; b <= options_.nodes; ++b) {
                const Pair& p = pair(a, b);
                if (!p.up) {
                    if (can_link(a, b)) consider(p.relink_at);
                    continue;
                }
                for (unsigned s = 0; s < 2; ++s) {
                    if (p.dir[s].flying && !blocked(p.dir[s])) consider(p.dir[s].due);
                    if (p.dropped[s]) consider(p.drop_limit[s]);
                }
            }
        }
        return t;
    }

    bool quiet() {
        bool calm = true;
        for (unsigned a = 1; a <= options_.nodes; ++a) {
            for (unsigned b = a + 1; b <= options_.nodes; ++b) {
                Pair& p = pair(a, b);
                if (!p.up) {
                    if (nodes_[a].engine && nodes_[b].engine && !p.cut) calm = false;
                    continue;
                }
                if (!linked(a, b)) calm = false;
                const unsigned ends[2] = {a, b};
                for (unsigned s = 0; s < 2; ++s) {
                    Dir& d = p.dir[s];
                    if (d.flying || d.want || !d.injected.empty()) {
                        calm = false;
                        continue;
                    }
                    std::string frame;
                    const unsigned from = ends[s], to = ends[1 - s];
                    if (nodes_[from].engine->next_frame(static_cast<uint16_t>(to), frame, now_of(from))) {
                        ++unannounced_;
                        launch(from, to, p, d, std::move(frame));
                        calm = false;
                    }
                }
            }
        }
        for (unsigned n = 1; n <= options_.nodes; ++n)
            if (nodes_[n].engine && !nodes_[n].engine->idle()) calm = false;
        return calm;
    }

    SimOptions options_;
    Generator generator_;
    uint64_t now_ = 0;
    uint64_t unannounced_ = 0;
    std::vector<Node> nodes_;
    std::vector<Pair> pairs_;
    std::vector<Trigger> triggers_;
};

// Helpers the engine tests share.

// A freshness horizon of 10 seconds, with timings that still fit under it.
inline SimOptions short_retention() {
    SimOptions o;
    o.stores[0].config.tombstone_seconds = 20;
    o.stores[0].config.sweep_grace = 1;
    o.timing.exchange_stall = 2000;
    o.timing.keepalive = 2000;
    o.timing.resume_wait = 1000;
    return o;
}

// The cause of the node's latest link_down, or none when it saw none.
inline rl::Cause last_down(const Sim& sim, unsigned node) {
    rl::Cause cause = rl::Cause::none;
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == rl::Event::link_down) cause = static_cast<rl::Cause>(s.a);
    return cause;
}

// How many of the node's link_down events carried that cause.
inline unsigned downs(const Sim& sim, unsigned node, rl::Cause cause) {
    unsigned total = 0;
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == rl::Event::link_down && static_cast<rl::Cause>(s.a) == cause) ++total;
    return total;
}

// The node's latest event of that kind for the store; events of a link name
// store 0. All zero when there was none.
inline Sim::Seen last_of(const Sim& sim, unsigned node, rl::Event event, unsigned store = 0) {
    Sim::Seen found{};
    for (const Sim::Seen& s : sim.seen(node))
        if (!s.is_state && s.event == event && s.store == store) found = s;
    return found;
}

// How many times the node's store entered that state since the node was last
// started.
inline unsigned count_states(const Sim& sim, unsigned node, rl::State state, unsigned store = 0) {
    unsigned total = 0;
    for (const Sim::Seen& s : sim.seen(node))
        if (s.is_state && s.store == store && s.state == state) ++total;
    return total;
}

// The cause of the latest state change of the node's store.
inline rl::Cause last_cause(const Sim& sim, unsigned node, unsigned store = 0) {
    rl::Cause cause = rl::Cause::none;
    for (const Sim::Seen& s : sim.seen(node))
        if (s.is_state && s.store == store) cause = s.cause;
    return cause;
}

// Creates k0 .. k(n-1) in context c with values v0 .. and waits for each.
inline void fill(Sim& sim, unsigned node, int n, unsigned store = 0) {
    for (int i = 0; i < n; ++i) {
        const auto op = sim.create(node, "c", "k" + std::to_string(i), "v" + std::to_string(i), 900, store);
        CHECK(sim.settle() && op.result == rl::Result::ok);
    }
}

// A ping or pong whose sender's clock reads wall_ms, encoded.
inline std::string clock_frame(rl::Type type, uint64_t wall_ms) {
    rl::Msg m;
    m.type = type;
    m.wall_ms = wall_ms;
    std::string out;
    rl::encode(m, out);
    return out;
}

// Creates records in the context until one is refused for want of room. The
// number stored.
inline unsigned fill_until_no_room(Sim& sim, unsigned node, const std::string& context, unsigned store = 0) {
    for (unsigned i = 0; i < 100000; ++i) {
        const auto op = sim.create(node, context, "f" + std::to_string(i), std::string(1000, 'f'), 900, store);
        if (op.result == rl::Result::no_room) return i;
        CHECK(op.result == rl::Result::ok);
    }
    CHECK(false);
    return 0;
}

// The encodings of every item the node's store holds, sorted.
inline std::vector<std::string> items_of(Sim& sim, unsigned node, unsigned store = 0) {
    const std::string binding = sim.spec(node).stores[store].config.binding;
    std::vector<std::string> items;
    sim.store(node, store).for_each_item([&](const rs::Item& item) {
        items.emplace_back();
        rs::encode(binding, item, items.back());
    });
    std::sort(items.begin(), items.end());
    return items;
}

// The two nodes' stores hold the same items.
inline bool same(Sim& sim, unsigned a, unsigned b, unsigned store = 0) {
    return items_of(sim, a, store) == items_of(sim, b, store);
}
