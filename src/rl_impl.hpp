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
constexpr uint64_t never = UINT64_MAX;

// The flags of a store hello.
constexpr uint8_t flag_seeded = 0x01, flag_fresh = 0x02, flag_force = 0x04, flag_never = 0x08,
                  flag_source = 0x10, flag_tainted = 0x20;

// Where the link to one peer stands.
enum class Phase : uint8_t {
    down,     // no connection
    hello,    // connected; this node's hello is queued and the peer's has not come
    stores,   // the peer's hello is accepted; its store hellos are still coming
    up,       // every store hello the peer announced has come
    dropped   // this engine closed the link; what it still gives is the last of it
};

// A connection exists and this engine has not dropped it.
inline bool live(Phase phase) { return phase == Phase::hello || phase == Phase::stores || phase == Phase::up; }

inline Result result_of(rs::Status status) {
    switch (status) {
        case rs::Status::ok: return Result::ok;
        case rs::Status::missing: return Result::missing;
        case rs::Status::exists: return Result::exists;
        case rs::Status::conflict: return Result::conflict;
        case rs::Status::no_room: return Result::no_room;
        case rs::Status::too_large: return Result::too_large;
        case rs::Status::invalid: return Result::invalid;
        case rs::Status::corrupt: return Result::invalid;  // no write path returns it
    }
    return Result::invalid;
}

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
    size_t owed = 0;              // store refusals and store states recorded here and not yet sent
    uint64_t deadline = 0;        // mono_ms by which the phase must end; hello and stores only
    uint64_t taken_at = 0;        // mono_ms a frame was last taken from the peer, or the link came up
    uint64_t sent_at = 0;         // mono_ms a frame was last queued for the peer or taken by the carrier
    uint64_t pulled_at = 0;       // mono_ms the carrier last took a frame for the peer
    uint64_t stream_at = 0;       // mono_ms the peer last sent a frame of a round of any store, or the link came up
    Cause refusal = Cause::none;  // the link-level refusal remembered for this peer
    uint32_t tolerance_s = 0;     // from the peer's hello
    size_t members = 0;           // how many members the peer's hello listed
    size_t announced = 0;         // store hellos the peer's hello promised
    // For each store hello the peer has sent, by its position: this node's
    // store of that name, or no_store. Never longer than `announced`.
    std::vector<int> theirs;
};

// How a round is run, which its two store hellos decide.
enum class Mode : uint8_t {
    unknown,  // one of the two hellos has still to come
    none,     // no streams
    merge,    // each side sends all it holds and merges what it is sent
    copy      // one side keeps its copy and sends it; the other starts again from it
};

// Where this node's stream of a round stands. xbegin is sent at begin, chunks
// at covers and records, xend at end and xfail at fail.
enum class Out : uint8_t { idle, begin, covers, records, end, fail, done };

// One exchange for one store on one link.
struct Round {
    uint32_t number = 0;            // 0 before this node has sent a store hello on the link
    bool hello_sent = false, hello_got = false;
    uint8_t my_state = 0, my_flags = 0;       // what this node's hello of the round said
    uint8_t peer_state = 0, peer_flags = 0;   // what the peer's said
    Mode mode = Mode::unknown;
    bool keeper = false;            // copy: this side keeps its copy
    bool sourced = false;           // none because this side has a source and the peer's copy is stale
    Out out = Out::idle;
    rs::Cursor cursor;              // where the pass being sent has got to
    uint64_t sent = 0, got = 0;     // items
    bool begin_got = false, end_sent = false, end_got = false;
    bool provisional_got = false;   // the peer's xend was provisional
    // A merge found no room, here or on the peer. Each side still sends every
    // cover it holds and ends its stream with xfail, so the side that keeps
    // its copy in the round that follows has every delete the other knew.
    bool failed = false, fail_sent = false, fail_got = false;
    bool finished = false;          // both xend are through and that was reported
    uint64_t in_at = 0;             // mono_ms the peer last sent something of this round
    uint64_t out_at = 0;            // mono_ms this node's stream began
};

// What one store knows about one peer's link. It lasts as long as the link.
struct StoreLink {
    bool announced = false;         // the peer sent a store hello of this name
    Cause refused = Cause::none;    // why the store exchanges nothing on this link
    bool owed = false;              // this node's store_refuse has still to be sent
    bool owe_state = false;         // this node's store_state has still to be sent
    uint8_t peer_state = 0;         // the peer's latest: from its store hello or a store_state
    uint8_t peer_flags = 0;         // the flags of the peer's latest store hello
    Round round;                    // the current round
    bool ended = false;             // an xend has come on this link
    bool provisional = false;       // this node's latest xend on this link was provisional, or was made so since
    bool late = false;              // an item from another link was stored while this node's stream was on its way
    bool revoked = false;           // this node's xend of the round said all was sent, and that no longer holds
    bool gave = false;              // an item this peer sent over this link is held by the store
    bool reopen = false;            // this node opens the next round as soon as it may
    bool force = false;             // and its next store hello asks for a copy
    bool synced = false;            // see Hosted::synced_at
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
    bool seeded = false;                // it has been Serving since it was last made empty
    bool tainted = false;               // unseeded, it merged with a copy that was out of step too long
    bool exchanged = false;             // a round has completed since the rs::Store was made
    bool merged = false;                // an item from a peer was stored since the rs::Store was made
    bool sweep_now = false;             // a sweep is due as soon as no round is open
    uint64_t swept_at = 0;              // mono_ms of the last sweep
    uint64_t reset_at = 0;              // mono_ms the rs::Store was made
    uint64_t thawed_at = 0;             // mono_ms the store last left Frozen
    uint64_t wait_until = never;        // mono_ms the startup wait ends, while that is still ahead
    // The mono_ms at which a link was first lost that had brought the store
    // items, while no round has completed since the rs::Store was made;
    // never otherwise. From then on the store holds a part of a peer's copy
    // that nothing keeps in step.
    uint64_t adrift_at = never;
    // For each peer: while the link's `synced` is set, the two stores are in
    // step (the link is up, neither is Frozen and the current round has both
    // xend through); otherwise the mono_ms that last held, or the engine's
    // start when it never did.
    std::vector<uint64_t> synced_at;
    // For each peer: whether it has still to take this store's copy, because
    // it was in step with a served copy this store gave up for another
    // peer's. What it holds is of the copy given up, so until it has begun
    // to take the new one the records it streams are passed over. It
    // outlasts the link.
    std::vector<uint8_t> follow;
};

// The values of Hosted::follow.
constexpr uint8_t follow_none = 0;   // nothing is asked of the peer
constexpr uint8_t follow_due = 1;    // it is asked for a copy round as soon as this store is Serving
constexpr uint8_t follow_told = 2;   // this node's store hello of that round is sent

struct Impl {
    Impl(NodeSpec, Host&, Now);

    NodeSpec spec;
    Host& host;
    bool valid = false;                 // the specification validated
    std::vector<uint16_t> members;      // ascending
    std::vector<Peer> peers;            // every other member, ascending
    std::vector<Hosted> stores;         // in the order of the specification
    std::vector<int> by_wire;           // this node's store hellos, by position: the store
    uint64_t frame_limit = min_frame_limit;
    uint32_t tolerance_s = default_tolerance_s;
    rs::Clock clock;                    // stamps every local write and follows every merged item
    Now at;                             // the time of the engine call being served
    uint64_t started = 0;               // mono_ms the engine was made
    bool linked_once = false;           // a connection to some peer has existed
    std::string packed;                 // items of the chunk being built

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

    // Rounds, streams, promotion and the sweep: rl_join.cpp.

    // This node has sent its store hello on the link and nothing refused the
    // store there.
    bool engaged(const Hosted&, const Peer&) const;
    // The same, and the peer's store hello has come: the two exchange.
    bool accepted(const Hosted&, const Peer&) const;
    // This node's store for a frame that names one of the peer's by its
    // position, or no_store when the two do not exchange it on this link.
    int exchanged_store(const Peer&, const Msg&) const;
    // How long the store has been out of step with the peer, in ms.
    uint64_t gap(const Hosted&, const Peer&) const;
    uint8_t flags_of(size_t store, const Peer&, bool force) const;
    // Opens the next round with the peer by sending this node's store hello
    // of it. False when the link was dropped instead.
    bool start_round(size_t store, Peer&, Now);
    // Queues this node's store hello of the link's current round. False when
    // it could not be charged and the link was dropped.
    bool send_store_hello(size_t store, Peer&, bool force, Now);
    // The peer's store hello of the current round has come.
    void got_hello(size_t store, Peer&, const Msg&, Now);
    // Both store hellos of the round are known: decides how it is run and
    // begins this node's part of it.
    void begin_round(size_t store, Peer&, Now);
    // The store gives up what it holds for the peer's copy.
    void discard_copy(size_t store, Peer&, Now);
    // Forgets the round and everything else of the store on this link.
    void forget(size_t store, Peer&);
    // The store's link to a peer is about to be forgotten: notes the time if
    // that leaves the store with a part of a copy and no completed round.
    void parted(Hosted&, const StoreLink&);
    // The store has completed no round, and the part of a peer's copy it
    // holds has been out of step for longer than half the tombstone
    // retention: it may hold records whose deletes the peer has forgotten.
    bool adrift(size_t store, Now) const;
    // Whether the store's link allowance has room for a store hello now.
    bool hello_fits(size_t store) const;
    // These return false for a frame that is not allowed where it came.
    bool on_round_hello(Peer&, const Msg&, Now);
    bool on_store_state(Peer&, const Msg&, Now);
    bool on_xbegin(Peer&, const Msg&, Now);
    bool on_xchunk(Peer&, const Msg&, Now);
    bool on_xend(Peer&, const Msg&, Now);
    bool on_xfail(Peer&, const Msg&, Now);
    bool on_write(Peer&, const Msg&, Now);
    // Merges items a peer sent, in a stream or as a write. False when one of
    // them made this node drop the link.
    bool merge_items(size_t store, Peer&, const std::vector<std::string>& items, bool stream, Now);
    // A merge of the round found no room, on this side when `here`.
    void fail_round(size_t store, Peer&, bool here, Now);
    // Reports the round once both xend are through.
    void finish(size_t store, Peer&, Now);
    // The peer has sent something of the round.
    void heard(Peer&, Round&, Now);
    // Whether this node's next store hello to the peer asks for a copy. The
    // answer is taken: what was noted for the link is cleared.
    bool take_force(size_t store, const Peer&);
    // The store is taking a peer's copy in a round that is still open.
    bool taking(const Hosted&) const;
    // A Joining store has stored an item that came from this peer: the
    // streams it sent to its other peers that do not serve lack it.
    void stored_from(size_t store, const Peer&);
    // The next frame the store has for the peer beside what is queued.
    bool store_frame(size_t store, Peer&, std::string& out, Now);
    // Whether the store's xend to this peer would have to be provisional:
    // some other link may still bring it something.
    bool awaiting_other(size_t store, const Peer&) const;
    bool any_open(const Hosted&) const;
    void set_state(size_t store, State, Cause, Now);
    // Makes a Joining store Serving when the rules allow. True when it did.
    bool promote(size_t store, Now);
    void sweep(size_t store, Now);
    // After anything has happened: what follows from it for every store.
    void review(Now);
    // The timers of rounds, sweeps and the startup wait.
    void join_tick(Now);
    uint64_t join_deadline() const;
    bool rounds_closed() const;
    void submit(size_t store, rs::Op, Done, Now);
    Result touch(size_t store, std::string_view context, int64_t expires, Now);
};

}  // namespace rl
