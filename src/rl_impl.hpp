// SPDX-License-Identifier: Apache-2.0
#pragma once
// The engine's state, shared by its source files. Nothing outside the engine
// includes this, except a test that has to set that state up directly.
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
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
// A write frame before its items: type 1, store 2, seq 8, count 2.
constexpr uint64_t write_head = 13;
// The most items a write frame counts: its count is two bytes.
constexpr uint32_t max_write_items = 65535;
// What a context waiting in the dirty touch map is charged beside its name.
constexpr uint64_t dirty_cost = 16;

// The flags of a store hello, the only two. Seeded: the store has been
// Serving since its rs::Store was last made. Fresh: it has been out of step
// with the peer for no longer than half the tombstone retention.
constexpr uint8_t flag_seeded = 0x01, flag_fresh = 0x02;
// The flags of a hello: the strict setting, and a link that resumes after a
// planned re-handshake.
constexpr uint8_t hello_strict = 0x01, hello_resume = 0x02;
// The reasons of a rehandshake.
constexpr uint8_t reason_refresh = 1, reason_rotation = 2;

// Where a planned re-handshake with one peer stands: rl_upkeep.cpp. In every
// state but none the link is quiet: store frames queued for the peer wait in
// Peer::held, batches are not sealed on their interval, and nothing else of
// a store is sent.
enum class Upkeep : uint8_t {
    none,
    asking,     // this node queued rehandshake and waits for the answer
    answered,   // this node queued go and waits for the connection to close
    gap         // the connection is gone; what the link held is kept for the resume
};

// Where the link to one peer stands.
enum class Phase : uint8_t {
    down,     // no connection
    hello,    // connected; this node's hello is queued and the peer's has not come
    stores,   // the peer's hello is accepted; its store hellos are still coming
    up,       // every store hello the peer announced has come
    dropped   // this engine closed the link; what it still gives is the last of it
};

// How long ago `then` was, in ms; 0 for a moment not yet past.
inline uint64_t since(Now now, uint64_t then) { return now.mono_ms > then ? now.mono_ms - then : 0; }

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
    // The link-level refusal remembered for this peer, or the cause of a drop
    // of this node's that shows the peer was there (drop_answered): reason()
    // gives it.
    Cause refusal = Cause::none;
    uint64_t pinged_at = never;   // mono_ms a ping or pong of the peer was last taken on this link
    // A ping or pong of the peer was taken within the last `ms`. never is not
    // "just now", which since() alone would make it.
    bool pinged_within(Now now, uint64_t ms) const { return pinged_at != never && since(now, pinged_at) <= ms; }
    uint32_t tolerance_s = 0;     // from the peer's hello
    size_t announced = 0;         // store hellos the peer's hello promised
    // For each store hello the peer has sent, by its position: this node's
    // store of that name, or no_store. Never longer than `announced`.
    std::vector<int> theirs;
    // The leave, on this link: rl_loss.cpp.
    bool bye_got = false;         // the peer said bye (planned leave)
    bool bye_owed = false;        // this node leaves: its bye goes once nothing else is left to send
    bool bye_sent = false;
    bool bye_acked = false;       // the peer answered it
    // The planned re-handshake, on this link: rl_upkeep.cpp.
    Upkeep upkeep = Upkeep::none;
    bool asked = false;           // this node's rehandshake on this connection has had no answer
    // request_rehandshake asked for a start, and since then no go was sent or
    // received and no connection ended or started outside a gap (lose): a
    // hello accepted meanwhile leaves that start due, since its connection
    // may have been made before the request. A resume that fails keeps it,
    // for its connection goes on. A request made after a go, or during a
    // gap, outlives that gap and is made after the resume.
    bool requested = false;
    uint8_t due_reason = reason_refresh;   // the reason of the start that is due
    uint8_t reason = 0;           // the reason of the re-handshake under way
    uint64_t due_at = never;      // mono_ms this node's next start is due
    uint64_t asked_at = 0;        // mono_ms this node queued its rehandshake
    uint64_t gap_at = 0;          // mono_ms of the go, sent or received
    uint64_t generation = 0;      // from the peer's hello last accepted
    std::deque<Frame> held;       // store frames queued while the link is quiet, in order
};

// How a round is run, which its two store hellos decide.
enum class Mode : uint8_t {
    unknown,  // one of the two hellos has still to come
    none,     // no streams
    merge,    // each side sends all it holds and merges what it is sent
    copy      // one side keeps its copy and sends it; the other starts again from it
};

// Where this node's stream of a round stands. xbegin is sent at begin, chunks
// at covers, touches and records, xend at end. The side that takes a copy
// sends its covers only.
enum class Out : uint8_t { idle, begin, covers, touches, records, end, done };

// One exchange for one store on one link.
struct Round {
    uint32_t number = 0;            // 0 before this node has sent a store hello on the link
    bool hello_sent = false, hello_got = false;
    uint8_t my_state = 0, my_flags = 0;       // what this node's hello of the round said
    uint8_t peer_state = 0, peer_flags = 0;   // what the peer's said
    Mode mode = Mode::unknown;
    bool keeper = false;            // copy: this side keeps its copy
    Out out = Out::idle;
    rs::Cursor cursor;              // where the pass being sent has got to
    uint64_t sent = 0, got = 0;     // items
    bool begin_got = false, end_sent = false, end_got = false;
    bool finished = false;          // both xend are through and that was reported
    bool owe_done = false;          // the peer's xend is accepted and this node's xdone is still to go
    bool done_got = false;          // the peer's xdone is in
    uint64_t in_at = 0;             // mono_ms the peer last sent something of this round
    uint64_t out_at = 0;            // mono_ms this node's stream began
    // This node's covers pass began, when the last deletion entry given out
    // had the id `entries_before`. Once the peer's xdone is in, it holds
    // every entry up to it.
    bool covers = false;
    uint64_t entries_before = 0;
};

// A touch waiting to go to the peer: the latest of its context.
struct DirtyTouch { int64_t expires = 0; rs::Stamp stamp; };

// What one store knows about one peer's link. It lasts as long as the link.
struct StoreLink {
    bool announced = false;         // the peer sent a store hello of this name
    Cause refused = Cause::none;    // why the store exchanges nothing on this link
    bool owed = false;              // this node's store_refuse has still to be sent
    bool owe_state = false;         // this node's store_state has still to be sent
    uint8_t peer_state = 0;         // the peer's latest: from its store hello or a store_state
    Round round;                    // the current round
    bool reopen = false;            // this node opens the next round as soon as it may
    bool synced = false;            // see Hosted::synced_at
    // The background send, rl_write.cpp. The open batch holds its items
    // already length-prefixed and is charged as the write frame it becomes.
    std::string batch;
    uint32_t batch_count = 0;
    uint64_t batch_charge = 0;
    uint64_t batch_at = 0;          // mono_ms its first item came
    uint64_t sent_seq = 0;          // the seq of the last write frame queued; 0 before the first
    uint64_t acked_seq = 0;         // the highest seq the peer has acknowledged
    uint64_t got_seq = 0;           // the seq of the last write frame taken from the peer
    bool owe_ack = false;           // ack(got_seq) has still to be sent
    // (seq, entry id) of each delete sent on this link and not yet
    // acknowledged, in the order sent.
    std::deque<std::pair<uint64_t, uint64_t>> carried;
    std::map<std::string, DirtyTouch> dirty;   // touches waiting, by context
    uint64_t dirty_at = 0;          // mono_ms the first of them came
    bool touches_due = false;       // they go out now, as the carrier asks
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
    bool seeded = false;                // held: it has been Serving since its rs::Store was last made
    bool merged = false;                // an item from a peer was stored since the rs::Store was made
    bool sweep_now = false;             // a sweep is due as soon as no round is open
    uint64_t swept_at = 0;              // mono_ms of the last sweep
    uint64_t reset_at = 0;              // mono_ms the rs::Store was made
    uint64_t wait_until = never;        // mono_ms the startup wait ends, while that is still ahead
    bool served_once = false;           // it has been Serving
    // mono_ms at which this store, never served, serves alone after losing
    // its peer before it finished a begun merge, unless an answer comes
    // first: startup_wait after a plain loss, answered_wait() after a drop
    // of this node's that shows the peer was there. never when there was
    // no such loss since the last answer (docs/store-link.md, "States and
    // causes", alone).
    uint64_t alone_at = never;
    // For each peer: while the link's `synced` is set, the two stores are in
    // step (the link is up, neither is Frozen and the current round has both
    // xend through); otherwise the mono_ms that last held, or the engine's
    // start when it never did. Taking a copy sets it to that moment.
    std::vector<uint64_t> synced_at;
    // Deletion entries: the id last given out, the prefix the peer is known
    // to hold, and the ids above that prefix it holds too.
    uint64_t entries = 0;
    uint64_t acked = 0;
    std::set<uint64_t> acked_above;
};

struct Impl {
    Impl(NodeSpec, Host&, Now);

    NodeSpec spec;
    Host& host;
    bool valid = false;                 // the specification validated
    Cause invalid = Cause::none;        // why it did not
    std::vector<uint16_t> members;      // ascending
    std::vector<Peer> peers;            // every other member, ascending
    std::vector<Hosted> stores;         // in the order of the specification
    std::vector<int> by_wire;           // this node's store hellos, by position: the store
    uint64_t frame_limit = min_frame_limit;
    uint32_t tolerance_s = default_tolerance_s;
    rs::Clock clock;                    // stamps every local write and follows every merged item
    Now at;                             // the time of the engine call being served
    // mono_ms the engine was made: the startup wait for first contact counts
    // from it. A store's wait after a lost begun merge ends at its own
    // alone_at instead.
    uint64_t started = 0;
    bool linked_once = false;           // a peer has answered: its hello accepted, or a refusal
    void answered();                    // sets linked_once, and ends every store's wait after a loss
    std::string packed;                 // items of the chunk being built
    // The planned leave.
    bool leaving = false, left = false;
    uint64_t leave_at = 0;              // mono_ms leave was called
    uint64_t byes_sent = 0, byes_acked = 0;

    // The smallest clock_tolerance of the stores that are not Failed, or the
    // default when every store is.
    uint32_t node_tolerance() const;
    // Makes the store Failed with the cause, as at start: it holds no
    // rs::Store and no link state, and sends no store hello. The host is not
    // told; the caller tells it.
    void unhost(size_t store, Cause);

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
    // carrier to close. `answered`: see drop_answered.
    void drop(Peer&, Cause, Now, bool reconnect_now = false, bool answered = false);
    // Counts a frame that cannot be taken and drops the link for it.
    void bad_frame(Peer&, const unsigned char* frame, size_t length, Now);
    // Forgets everything that lasted only as long as the link, and gives back
    // what its queued frames were charged. With `farewell` the hello and refuse
    // still queued are kept for the far end; a bye is never queued
    // (bye_frame builds it when taken). In a planned gap only
    // the connection is forgotten: what the link holds of its stores is
    // kept, its queued store frames are held, and its link frames go.
    // `answered`: the end is this node's drop_answered.
    void lose(Peer&, bool farewell, bool answered = false);
    // Remembers a refusal of the link, made or met, which is an answer, and
    // reports it.
    void note_refusal(Peer&, Cause);
    // Refuses the peer's hello: tells it why, remembers the cause and drops.
    void refuse_link(Peer&, Cause, Now);
    // Drops a link whose hello was accepted, for a cause that shows the peer
    // was there: clock (a ping, a pong or an item reads ahead) or
    // exchange_stalled with a ping or pong within the last keepalive
    // (join_tick). reason() gives the cause until a hello is accepted, and a
    // store whose begun merge it ends waits answered_wait() from the drop,
    // not startup_wait (lose).
    void drop_answered(Peer&, Cause, Now);
    // The wait after such a drop: the longer of startup_wait and backoff_max,
    // long enough for a live peer to redial at this server's longest back-off.
    uint64_t answered_wait() const;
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
    // How long the store has been out of step with the peer, in ms: from the
    // later of the last moment the two were in step and the moment the
    // rs::Store was made.
    uint64_t gap(const Hosted&, const Peer&) const;
    uint8_t flags_of(size_t store, const Peer&) const;
    // Opens the next round with the peer by sending this node's store hello
    // of it. False when the link was dropped instead.
    bool start_round(size_t store, Peer&, Now);
    // Queues this node's store hello of the link's current round. False when
    // it could not be charged and the link was dropped.
    bool send_store_hello(size_t store, Peer&, Now);
    // The peer's store hello of the current round has come.
    void got_hello(size_t store, Peer&, const Msg&, Now);
    // Both store hellos of the round are known: decides how it is run and
    // begins this node's part of it.
    void begin_round(size_t store, Peer&, Now);
    // The store gives up what it holds for the peer's copy, all but its
    // deletes that are still in force.
    void discard_copy(size_t store, Peer&, Now);
    // Forgets the round and everything else of the store on this link.
    void forget(size_t store, Peer&);
    // Whether the store's link allowance has room for a store hello now.
    bool hello_fits(size_t store) const;
    // These return false for a frame that is not allowed where it came.
    bool on_round_hello(Peer&, const Msg&, Now);
    bool on_store_state(Peer&, const Msg&, Now);
    bool on_xbegin(Peer&, const Msg&, Now);
    bool on_xchunk(Peer&, const Msg&, Now);
    bool on_xdone(Peer&, const Msg&, Now);
    bool on_xend(Peer&, const Msg&, Now);
    // A write or a touches frame.
    bool on_write(Peer&, const Msg&, Now);
    // Merges items a peer sent, in a stream, a write or a touches frame.
    // With `covers_only` records and touches are passed over, or, in a
    // stream, drop the link. With `touches_only` anything but a touch drops
    // the link. False when an item made this node drop the link.
    bool merge_items(size_t store, Peer&, const std::vector<std::string>& items, bool stream, bool covers_only,
                     bool touches_only, Now);
    // Reports the round once both xend are through.
    void finish(size_t store, Peer&, Now);
    // The peer has sent something of the round.
    void heard(Peer&, Round&, Now);
    // The next frame the store has for the peer beside what is queued.
    bool store_frame(size_t store, Peer&, std::string& out, Now);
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

    // The background send and the deletion entries: rl_write.cpp.

    Written submit(size_t store, rs::Op, Now);
    Result touch(size_t store, std::string_view context, int64_t expires, Now);
    // Puts a created or updated item in the open batch of each link it goes to.
    void queue_item(size_t store, std::string_view item, Now);
    // Some peer carries the store: its changes have somewhere to go.
    bool carried(const Hosted&) const;
    // Sends a delete at once, in a write frame of its own after the batch.
    // `entry` is its deletion entry id, or 0 when it has none.
    void queue_delete(size_t store, const std::string& item, uint64_t entry, Now);
    // With `after_husks` the touch follows husks just queued, and a peer
    // whose link waits to reopen is passed over: its batch, husks included,
    // may have been given up, and the round carries the husks and the touch.
    void queue_touch(size_t store, const rs::Item& touch, bool after_husks, Now);
    // Seals the open batch of the store on the link into a write frame.
    void seal(size_t store, Peer&, Now);
    // The same for every store, before a frame the batches must not follow.
    void seal_all(Peer&, Now);
    // Gives up the batch and the dirty touches of the store on the link,
    // with their charges.
    void give_up(size_t store, Peer&);
    // A change that cannot be charged: what the link held of the store is
    // given up and a new round carries it.
    void cannot_queue(size_t store, Peer&);
    // The peer took a write frame: it is owed ack(seq). False when the seq is
    // not the next one.
    bool took_write(size_t store, Peer&, uint64_t seq);
    bool on_ack(Peer&, const Msg&, Now);
    // An owed ack, or the next touches frame once they are due.
    bool write_frame(size_t store, Peer&, std::string& out);
    // The peer holds every entry up to `through`, and those in acked_above.
    // Each time the prefix grows the host and the events are told.
    void acknowledge_through(size_t store, uint64_t through);
    void write_tick(Now);
    uint64_t write_deadline() const;
    // Something of the background send, or an xdone, waits on a link that is up.
    bool sending() const;
    // Merges the deletion entries read back at start. none, or the cause of
    // the first entry refused other than as past its keep_until, which
    // Event::kept_refused reports with its id: clock when the clock does not
    // take its stamp, deletion_setting when the store does not take it.
    Cause load_deletes(size_t store, Now);

    // Peer loss, Frozen, serve_alone and the leave: rl_loss.cpp.

    // Whether the link's end is an unexplained loss: it was accepted and the
    // peer said no bye on it. Asked before the link is forgotten.
    bool unexplained(const Peer&) const;
    // What follows an unexplained loss, once the link is forgotten.
    void peer_lost(Peer&, Now);
    // A link to the peer is accepted: every Frozen store becomes Joining.
    void thaw(Now);
    void serve_alone(Now);
    // A running store becomes Failed: Engine::fail.
    void fail(size_t store, Cause, Now);
    void leave(Now);
    // These return false for a frame that is not allowed where it came.
    bool on_bye(Peer&, const Msg&, Now);
    bool on_bye_ack(Peer&, Now);
    // The bye, once nothing else is left to send before it.
    bool bye_frame(Peer&, std::string& out);
    // Sets `left` once the leave is over, and reports it.
    void check_left(Now);
    uint64_t leave_deadline() const;

    // The planned re-handshake: rl_upkeep.cpp.

    // A round with the peer is open, or one is to be opened.
    bool round_open(const Peer&) const;
    // The store's changes go to the peer: it is exchanged on the link, or
    // was when a planned gap began, which keeps it.
    bool carries(const Hosted&, const Peer&) const;
    // A start that is due may be made now.
    bool can_start(const Peer&) const;
    // The peer's hello was accepted, or the link resumed: the lower node's
    // next refresh is due refresh from now, the higher node has none. A start
    // still requested stays due as it was.
    void due_after_hello(Peer&, Now);
    void start_rehandshake(Peer&, Now);
    // No answer, or not now: the start is given up and is due again later.
    void give_up_start(Peer&, Now);
    // Ends the quiet: what was held goes to the queue, in order.
    void release_held(Peer&);
    // These return false for a frame that is not allowed where it came.
    bool on_rehandshake(Peer&, const Msg&, Now);
    bool on_rehandshake_ack(Peer&, const Msg&, Now);
    // The connection of a link whose go this node sent ended as the starter
    // closed it. True when that is the planned gap, which it then begins;
    // the caller asks the carrier to reconnect at once.
    bool planned_gap(Peer&, Cause, Now);
    // A hello came on a link in the gap. True when it resumes the link;
    // otherwise what was kept is given up as for a loss, and the hello is
    // the first of a new link.
    bool resume(Peer&, const Msg&, Now);
    // No resume within resume_wait of the go.
    void resume_failed(Peer&, Now);
    void upkeep_tick(Now);
    uint64_t upkeep_deadline() const;
};

}  // namespace rl
