// SPDX-License-Identifier: Apache-2.0
#pragma once
// The engine's state, shared by its source files. Nothing outside the engine
// includes this, except a test that has to set that state up directly.
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rs_store.hpp"

namespace rl {

// A peer is held back while more than this many counted answers wait for it.
constexpr size_t max_answers = 64;
// What the connections of one peer may take beside four frames: 65536 bytes
// of encrypted output and 4096 for small frames.
constexpr uint64_t fixed_per_peer = 69632;
constexpr uint64_t min_frame_limit = 1024;
constexpr uint32_t default_tolerance_s = 5;
constexpr int no_store = -1;

// Where the link to one peer stands.
enum class Phase : uint8_t {
    down,     // no connection
    hello,    // connected; this node's hello is queued and the peer's has not come
    stores,   // the peer's hello is accepted; its store hellos are still coming
    up,       // every store hello the peer announced has come
    dropped   // this engine closed the link; what it still gives is the last of it
};

// A frame waiting to be taken by next_frame.
struct Frame {
    Type type{};
    std::string bytes;
    int store = no_store;     // the store `charged` was taken from
    uint64_t charged = 0;     // bytes of that store's link allowance, given back when the frame is taken
    bool counted = false;     // one of the small answers that are bounded by count
};

struct Peer {
    uint16_t node = 0;
    Phase phase = Phase::down;
    std::deque<Frame> queue;
    size_t answers = 0;           // counted frames in the queue
    size_t owed = 0;              // store refusals recorded here and not yet sent
    uint64_t deadline = 0;        // mono_ms by which the phase must end; hello and stores only
    uint64_t taken_at = 0;        // mono_ms a frame was last taken from the peer, or the link came up
    uint64_t sent_at = 0;         // mono_ms a frame was last queued for the peer or taken by the carrier
    Cause refusal = Cause::none;  // the link-level refusal remembered for this peer
    uint32_t tolerance_s = 0;     // from the peer's hello
    size_t announced = 0;         // store hellos the peer's hello promised
    // For each store hello the peer has sent, by its position: this node's
    // store of that name, or no_store. Never longer than `announced`.
    std::vector<int> theirs;
};

// What one store knows about one peer's link. It lasts as long as the link.
struct StoreLink {
    bool announced = false;         // the peer sent a store hello of this name
    Cause refused = Cause::none;    // why the store exchanges nothing on this link
    bool owed = false;              // this node's store_refuse has still to be sent
};

// One store of the specification, at the same position as there.
struct Hosted {
    State state = State::failed;
    Cause cause = Cause::config;
    std::shared_ptr<rs::Store> store;   // null exactly when the state is failed
    LinkUsage usage;
    uint64_t item_max = 0;
    std::array<uint64_t, 7> shape{};
    int wire = no_store;                // its position among this node's store hellos
    std::vector<StoreLink> links;       // one for each peer, in the order of Impl::peers
};

struct Impl {
    Impl(NodeSpec, Host&);

    NodeSpec spec;
    Host& host;
    bool valid = false;                 // the specification validated
    std::vector<uint16_t> members;      // ascending
    std::vector<Peer> peers;            // every other member, ascending
    std::vector<Hosted> stores;         // in the order of the specification
    std::vector<int> by_wire;           // this node's store hellos, by position: the store
    uint64_t frame_limit = min_frame_limit;
    uint32_t tolerance_s = default_tolerance_s;

    Peer* find(uint16_t node);
    const Peer* find(uint16_t node) const;
    size_t slot(const Peer& p) const { return static_cast<size_t>(&p - peers.data()); }

    // Link memory. charge takes bytes from the store's allowance and returns
    // false, counting it, when they do not fit.
    bool charge(Hosted&, uint64_t bytes);
    void release(Hosted&, uint64_t bytes);

    // Queues a frame that belongs to no store. One of a type is queued at
    // most: a newer one takes the place of the one still waiting.
    void send_link(Peer&, const Msg&, Now);
    // Queues any other frame, whose charge the caller has already taken.
    void send(Peer&, Frame, Now);
    Msg hello(Now) const;
    Msg store_hello(size_t store) const;

    // Takes the link down from this side: reports it, forgets what the link
    // held, keeps only what the far end should still read, and asks the
    // carrier to close.
    void drop(Peer&, Cause, Now, bool reconnect_now = false);
    // Counts a frame that cannot be taken and drops the link for it.
    void bad_frame(Peer&, const unsigned char* frame, size_t length, Now);
    // Forgets everything that lasted only as long as the link, and gives back
    // what its queued frames were charged. With `farewell` the hello, refuse
    // and bye still queued are kept for the far end.
    void lose(Peer&, bool farewell);
    // Refuses the peer's hello: tells it why, remembers the cause and drops.
    void refuse_link(Peer&, Cause, Now);
    // Records that the store exchanges nothing with this peer. With `tell`
    // the peer is owed a store_refuse.
    void refuse_store(size_t store, Peer&, Cause, bool tell, Now);

    // Whether the time the peer wrote into a frame is no more than the
    // smaller of the two tolerances ahead of this node's clock, to the
    // millisecond: under that bound a store takes every stamp the peer can
    // issue, and a millisecond over it there is a part of each second in
    // which it would not. With `behind_too` the time may not be further
    // behind either. Being on its way makes a frame read behind and never
    // ahead, so that half is asked only of a hello, which has its own short
    // wait; asked of a later frame it would take a slow link for a wrong
    // clock.
    bool clock_ok(const Peer&, uint64_t peer_wall_ms, Now, bool behind_too) const;
    void on_hello(Peer&, const Msg&, Now);
    void on_refuse(Peer&, const Msg&, Now);
    // These two return false for a frame that is not allowed where it came.
    bool on_store_hello(Peer&, const Msg&, Now);
    bool on_store_refuse(Peer&, const Msg&, Now);
    // Every store hello has come: what the peer did not announce is absent.
    void stores_complete(Peer&, Now);
};

}  // namespace rl
