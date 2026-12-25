// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rs_store.hpp"
#include "rs_types.hpp"

// The protocol engine of the store link: one node's part in replicating the
// stores it hosts with the other members. It has no sockets, threads or clock.
// Whoever drives it hands it the time, the frames that arrived and the local
// operations, and takes from it the frames to send. It is single-threaded:
// every call, and every call it makes to its Host, is on the caller's thread.
namespace rl {

// wall_ms is UTC in milliseconds: it goes into stamps, gives the seconds the
// stores are called with and is what the clock check compares. mono_ms never
// goes back and is what every timer is measured on.
struct Now { uint64_t wall_ms = 0, mono_ms = 0; };
enum class State : uint8_t { failed = 0, joining = 1, serving = 2, frozen = 3 };
enum class Result : uint8_t { ok, missing, exists, conflict, no_room, too_large, invalid, unavailable };
enum class Cause : uint8_t {
    none, start, config, too_many_members, link_allowance, deletion_file, deletion_setting, merged, both_joining,
    alone, by_operator, peer_lost, relinked, stale_copy,                         // state changes
    lost, closed, planned, version, node, members, clock, setting, pin, hello_timeout, exchange_stalled,
    keepalive, bad_frame, bad_item, resume_failed, rotation_conflict, queue_full,   // link down or refused
    absent, shape_binding, shape_budget, shape_value, shape_limits, shape_retention, shape_lifetime,
    shape_tolerance };                                                           // store refused on a link
enum class Event : uint8_t {
    link_up, link_down, link_refused, store_refused, exchange_begin, exchange_end, copy_discarded,
    started_empty, recovered, swept, item_refused, delete_unsaved, deletes_acked, peer_lost, peer_left,
    left, by_operator, rehandshake_begin, rehandshake_end, dropped_frame, kept_refused };
// Every bound is in milliseconds and none may be 0. send_interval is the
// longest a write or a touch waits before it goes to the peer; leave the
// longest a planned leave waits for the peer's bye_ack. The last four are
// the transport's (rl::Net): accept_rest is how long a listener rests after
// an accept fails for want of a resource of this process, error_pause how
// long its loop pauses after an error of this process, poll_max the
// longest one wait for socket events lasts, and rotation_retry how long
// after a key rotation step whose save failed the step is tried again on
// the same connection.
struct Timing {
    uint32_t peer_wait = 800, startup_wait = 30000, backoff_min = 200, backoff_max = 5000,
             send_interval = 100, keepalive = 5000, refresh = 86400000, refresh_stagger = 60000,
             resume_wait = 3000, exchange_stall = 10000, sweep = 1000, leave = 10000;
    uint32_t accept_rest = 100, error_pause = 50, poll_max = 1000, rotation_retry = 5000;
};
// link_allowance is what the store may use for its links, beside its budget;
// 0 takes the larger of 1 MiB and an eighth of the budget.
//
// kept_deletes are the deletion entries the host read back at start, with
// their ids, ascending. Each is merged into the new store before the store
// first reports its state, and the ids given to new entries continue after
// the largest. A store whose deletes cannot all be in force is Failed, and
// serves and links nothing, with a cause that tells the operator what to
// mend (docs/store-link.md, "The deletion file"): deletion_file when
// deletes_damaged says the host could not read the entries back, or when the
// host calls Engine::fail while the store runs; clock when a kept entry's
// stamp is further ahead of this node's clock than the store's
// clock_tolerance, as after the clock stepped back; deletion_setting when the
// store refuses a kept entry under its settings (a smaller budget,
// tombstone_seconds, max_context, max_key or max_lifetime). The last two
// report Event::kept_refused with the entry's id; no entry is dropped.
struct StoreSpec {
    std::string name;
    rs::Config config;
    uint64_t link_allowance = 0;
    std::vector<std::pair<uint64_t, rs::Item>> kept_deletes;
    bool deletes_damaged = false;
};
struct NodeSpec {
    uint16_t node = 0;
    std::vector<uint16_t> members;          // every enrolled node number, this node's included
    bool strict = false;                    // two-node setting; false is Available
    std::vector<StoreSpec> stores;
    Timing timing;
    uint32_t chunk_bytes = 65536;
    uint64_t generation = 0;                // a fresh random value per process start, never 0
};
// fixed is the part set aside for the connections themselves, used what is
// charged now, peak the most used ever was, refused how often a charge did not
// fit. fixed + used never exceeds allowance, except for a store Failed with
// cause link_allowance, whose fixed is the part that did not fit.
struct LinkUsage { uint64_t allowance = 0, fixed = 0, used = 0, peak = 0, refused = 0; };
struct Read { Result result = Result::unavailable; int32_t version = 0; int64_t expires = 0; std::string value; };
// The answer to a local write. version is the record's after a create or an
// update that is ok, and 0 otherwise.
struct Written { Result result = Result::unavailable; int32_t version = 0; };

// What the engine asks of whoever drives it. Called from inside engine calls,
// on the caller's thread. A Host must not call back into the engine from
// these.
//
// What an event carries in a and b:
//   link_up          a: how many stores the peer announced
//   link_down        a: the Cause; b: 1 when the end is an unexplained loss, which
//                    each Serving store then reports as peer_lost, else 0
//   link_refused     a: the Cause
//   store_refused    a: the Cause
//   dropped_frame    a: the first byte of the frame, 0 when it was empty; b: its length
//   exchange_begin   a: the round; b: 1 merge, 2 copy and this node keeps its own, 3 copy and it takes the peer's
//   exchange_end     a: how many items the peer sent in the round; b: as for exchange_begin
//   item_refused     a: 1 the store had no room for it, 2 it failed its integrity check;
//                    b: 1 it came in a stream, 0 in a write. The item is passed over
//                    and the link and the round go on.
//   copy_discarded   a: how many records were given up
//   recovered        a: how many records the store serves
//   swept            a: 1 when every other member was linked and in step, else 0
//   delete_unsaved   a delete was refused no_room because keep_delete returned false
//   kept_refused     a: the id of the kept deletion entry the new store did not
//                    take at start; b: the Cause, clock or deletion_setting, the
//                    store is Failed with
//   deletes_acked    a: the id through which the peer holds every deletion entry
//   peer_lost        a store that was Serving lost its link to the peer, named, without a bye
//   peer_left        the peer, named, said bye: the loss of its link that follows changes nothing
//   left             the planned leave is over; a: bye_ack received, b: bye sent
//   by_operator      serve_alone was called
//   rehandshake_begin  a planned re-handshake closes the link; a: its reason,
//                    1 refresh, 2 key rotation
//   rehandshake_end  the link resumed after it; a: its reason. A resumed link
//                    reports link_up again, and its gap reports no link_down
// An event of a link, of the leave or of serve_alone names store 0.
//
// Deletion entries. On a node with two members, linked or not, every remove
// and remove_context the store would apply is given the store's next entry
// id, from 1, and handed to keep_delete with its tombstone or context
// tombstone before it is applied and answered. When keep_delete returns false
// the delete is answered no_room and the store is not changed. Ids are
// acknowledged as a prefix: drop_deletes is called each time the prefix
// grows, and only then: when an ack covers the write that carried an entry;
// when the peer's xdone says this node's covers of a round got there, for
// every entry given out before that pass began; and when the peer answers a
// leave's bye with bye_ack, for every entry given out before the leave, of
// each store the two exchange. A node that is its own only member keeps no
// entries.
struct Host {
    virtual ~Host() = default;
    virtual void ready(uint16_t peer) = 0;                                   // next_frame(peer) may now give a frame
    virtual void drop(uint16_t peer, Cause, bool reconnect_now) = 0;         // close the connection; see below
    virtual void state(unsigned store, State, Cause, uint64_t records) = 0;  // every state change
    virtual void store(unsigned store, std::shared_ptr<rs::Store>) = 0;      // the store readers must use from now on
    virtual void event(Event, unsigned store, uint16_t peer, uint64_t a, uint64_t b) = 0;
    // Called before a delete is applied and answered. True only when the entry is kept
    // so that it survives the loss of this server.
    virtual bool keep_delete(unsigned store, uint64_t id, const rs::Item&) = 0;
    // Every entry with an id <= through is held by the peer and may be forgotten.
    virtual void drop_deletes(unsigned store, uint64_t through) = 0;
};

// Dropping a link. The engine and whatever carries its frames keep one
// contract:
// - When the engine calls Host::drop it has already taken the link down
//   itself and reported Event::link_down once, with the cause in a. A planned
//   re-handshake is the exception: its drop, cause planned with
//   reconnect_now, reports no link_down, and the side that answered it calls
//   drop for a connection already closed, only to reconnect at once.
// - After that it ignores `received` for the peer until the next link_up.
//   next_frame gives only what was queued for the far end to read before it
//   is closed, such as a refuse, and then false.
// - The carrier sends those frames, closes the connection and does not call
//   link_down for it.
// - The carrier calls link_down only for a connection that ended without the
//   engine asking, with the cause it knows: `lost` when it broke, `closed`
//   when the peer closed it (rl::Net reports every such end as lost), `pin`
//   when it refused the peer's key, `rotation_conflict` when a key rotation
//   message did not fit.
// - The carrier calls link_up only when the previous connection for that peer
//   is fully closed. With reconnect_now it makes the next one at once, without
//   back-off.
//
// Holding a peer back. While can_receive(peer) is false the carrier does not
// call `received` for that peer, and asks again after each next_frame. In
// this release can_receive is always true outside the tests: every answer a
// peer can drive is bounded by its type (one link frame of each type waits at
// a time, a newer one taking its place) or by a flag (a store's state,
// refusal, ack or xdone, owed once and built when taken), so a peer that sends and never reads cannot make a
// node hold more. Only the tests queue answers bounded by count, to exercise
// the hold; the carrier keeps the contract for any that a later release adds.
//
// A link is refused when the two nodes cannot work together at all: a
// different protocol version, a node number other than the one the connection
// was made for, member lists that differ in more than one number, a different
// strict setting or chunk size, or clocks further apart than the smaller of
// the two tolerances. A node's tolerance is the smallest clock_tolerance of
// its stores that are not Failed, or 5 seconds when it has none. With a
// tolerance of t seconds the time in the peer's hello may differ from this
// node's clock by at most 1000 * t ms, either way: that is the widest bound
// under which a store takes every stamp the peer issues. The refusal is
// remembered for that peer until a hello from it is accepted, and `reason`
// gives it for a store that is Joining meanwhile.
//
// Every ping and pong carries the sender's clock too. One that reads more
// than the tolerance ahead drops the link with cause clock; the next hello
// is then refused while the clocks stay apart. An item stamped that far
// ahead drops it too, but an item keeps its stamp: the next link can be
// accepted and dropped again until local time is within the tolerance of
// the stamp, even after the peer's clock is corrected. reason() says clock
// from the drop on. In the Available setting a store that never served and
// was merging waits the longer of startup_wait and backoff_max from the drop
// before it serves alone, so that a live peer redials first; a refused
// redial is an answer and keeps it Joining. Strict stays Joining.
//
// A ping or pong that reads behind is not judged: the time a frame spent on
// its way makes it read behind, by any amount on a slow link, and never
// ahead. A clock that has fallen behind is caught by its own node, to which
// every other clock reads ahead, and a link too slow to use is ended by the
// keepalive bound.
//
// A store whose clock_tolerance is 0 is Failed with cause config on a node
// that has other members: it would take nothing stamped by a clock that is any
// part of a second ahead of its own.
//
// A store is refused on one link when the peer does not host it or describes
// it differently; the other stores of the link are not affected.
struct Impl;   // the engine's state; rl_impl.hpp
struct EngineTestAccess;

// Losing the peer. A link that was accepted and ends without a bye from the
// peer on it, for any cause but planned and while this node is not leaving,
// is an unexplained loss; the gap of a planned re-handshake is none, but one
// that does not resume is, with cause resume_failed: every Serving store
// reports peer_lost and stays Serving, or in the strict setting becomes
// Frozen with cause peer_lost. A Joining store stays Joining. A Frozen store
// answers reads, writes and touches unavailable and sends nothing; it never
// times out. Once a link to the peer is accepted it becomes Joining with
// cause relinked, before its store hello of the link is sent, and the round
// decides how it rejoins.
class Engine {
public:
    // none; too_many_members for a member list that is otherwise valid and
    // holds 3 to 64 numbers; otherwise config for anything else wrong, a
    // longer list included.
    static Cause validate(const NodeSpec&);
    // A specification that does not validate is accepted: every store is then
    // Failed with that cause and every link is refused. Otherwise each store
    // starts Joining, or Failed when its own configuration or its link
    // allowance does not hold. On a node that is its own only member a store
    // that would start Joining is Serving at once, with cause alone. Each store's state, and its rs::Store or null,
    // is given to the host before the constructor returns.
    Engine(NodeSpec, Host&, Now);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    void link_up(uint16_t peer, Now);                       // an authenticated connection to this member exists
    void link_down(uint16_t peer, Cause, Now);              // lost, closed, pin or rotation_conflict: see above
    bool can_receive(uint16_t peer) const;                  // false: hold this peer's frames back for now
    void received(uint16_t peer, const unsigned char* frame, size_t length, Now);
    bool next_frame(uint16_t peer, std::string& out, Now);  // false: nothing to send to this peer now
    void tick(Now);
    uint64_t next_deadline() const;                         // mono_ms of the earliest timer, UINT64_MAX if none
    // A create, update, remove or remove_context, applied and answered at
    // once; its change goes to the peer in the background. The stamp is
    // ignored. A store that is not Serving answers unavailable.
    Written submit(unsigned store, rs::Op, Now);
    Result touch(unsigned store, std::string_view context, int64_t expires, Now);
    // Every store that is Joining or Frozen becomes Serving, with cause
    // by_operator; a Joining one that holds nothing reports started_empty.
    void serve_alone(Now);
    // Makes a running store Failed with the cause, the same Failed a damaged
    // deletion file gives at start: it serves and links nothing, and stays so
    // until the process restarts. Every link to a peer closes as a loss,
    // without a bye, so the peer handles it as any loss in its setting. It
    // is dropped with reconnect_now: on the node that dials, the next link is
    // made at once, without the back-off; on the node that listens the
    // carrier drops that, and the peer redials after its back-off, as after
    // any closed link: backoff_min when the link had lasted backoff_max or
    // longer, a later step up to backoff_max otherwise. A link in a planned gap whose
    // connection is still open waits for the back-off. The loss is the whole
    // link's: every other Serving store on both nodes reports peer_lost, and
    // in the strict setting is Frozen until the relink's merge. The links
    // made after it send no store hello for this store: the peer finds it
    // absent. The peer's own copy of the store takes the loss as any other:
    // in the strict setting it is Frozen, becomes Joining on the relink, is
    // refused absent there, and stays Joining until this node restarts with
    // a sound file or the operator calls serve_alone on the peer; in the
    // Available setting it goes on serving alone. Nothing for a store that is
    // Failed already, or that does not exist. Not to be called from a Host
    // callback.
    void fail(unsigned store, Cause, Now);
    // The planned leave, called once no client is left. From then on submit
    // and touch answer unavailable and no new link is taken. On a link that
    // exists every batch is sealed, the touches go out, and once the link is
    // up and nothing else is left to send on it, bye. Stores keep their state.
    void leave(Now);
    // The leave is over: the peer answered bye_ack, its link is down, or
    // Timing::leave has passed since leave, which next_deadline includes.
    // True at once when no link existed. Event::left is reported once, when
    // this first holds.
    bool left() const;
    // Makes a planned re-handshake with the peer due at once: reason 1
    // refresh, 2 key rotation. The link is closed and made again without
    // counting as a loss, and what it held of its stores is sent once it
    // resumes (rl_upkeep.cpp). Asked before the peer's hello is accepted on a
    // connection, it is made once that link is up, since the connection may
    // predate the request. Asked while no connection exists, outside a
    // planned gap, it is met by the next connection, which is made after the
    // request and so already uses the current keys: no re-handshake follows
    // (link_up ends the request). Asked during a gap, or after a go, it is
    // made after the resume, or on the new link if the resume fails. A start
    // that is due waits until no round with the peer is open.
    // The lower node also refreshes every link on its own, Timing::refresh
    // after the peer's hello was accepted.
    void request_rehandshake(uint16_t peer, uint8_t reason, Now);
    State state(unsigned store) const;
    Cause reason(unsigned store) const;                     // why it is in that state or cannot leave it
    LinkUsage link_usage(unsigned store) const;
    size_t frame_limit() const;
    // Nothing is in progress that will finish without a new outside event: no
    // link is waiting for a hello or a store hello, and nothing is waiting to
    // be sent on a link that is up, and no planned re-handshake is under way
    // (one that is only due does not count). Keepalive timers do not count,
    // and nor does what a dropped link still holds for its far end: if the
    // carrier closes without taking it, it goes when the next link comes up.
    bool idle() const;

private:
    // Lets tests reach the engine's state to set up what no peer can be made
    // to produce from outside; the library never defines it.
    friend struct EngineTestAccess;
    std::unique_ptr<Impl> impl_;
};

// The fixed label of each event and cause, the enumerator's own name, for
// logs and reports.
const char* name(Event);
const char* name(Cause);

// unavailable unless the state is serving and there is a store; otherwise the
// store's read, its status under the same name.
Read read_gated(State, const rs::Store*, std::string_view context, std::string_view key, int64_t now);
// How long to wait before connection attempt number `attempt`, counted from 0:
// between half and the whole of backoff_min doubled that many times, and never
// more than backoff_max. `random` picks the point in that range.
uint32_t backoff_ms(unsigned attempt, const Timing&, uint64_t random);
// Seven words that two nodes compare to see whether they describe a store the
// same way. In order they cover: the binding; the budget; max_value;
// max_context and max_key; tombstone_seconds and sweep_grace;
// max_lifetime; clock_tolerance.
std::array<uint64_t, 7> shape_of(const rs::Config&);

}  // namespace rl
