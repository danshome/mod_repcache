// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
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
// draining: a node that is not the writer goes on reading until a limit that
// the owner keeps. The engine does not enter it yet. When it does, it must
// keep this rule: only serving again ends a drain as far as the limit goes, so
// a store that leaves draining for any other state and drains again must not
// get a new limit. The owner does not enforce that yet: it starts the limit
// anew each time a store begins to drain.
enum class State : uint8_t { failed = 0, joining = 1, serving = 2, frozen = 3, draining = 4 };
enum class Result : uint8_t { ok, missing, exists, conflict, no_room, too_large, invalid, corrupt, unavailable };
enum class Cause : uint8_t {
    none, start, config, link_allowance, merged, quorum, alone, by_operator, peer_lost, no_majority,
    partial_link, relinked, stale_copy, unsynced, leave,                         // state changes
    lost, closed, planned, version, node, members, clock, setting, pin, hello_timeout, peer_wait,
    proposal_timeout, outcome_timeout, exchange_stalled, keepalive, bad_frame, bad_item, corrupt_item,
    resume_failed, rotation_conflict, queue_full,                                // link down or refused
    absent, shape_binding, shape_classes, shape_contexts, shape_limits, shape_retention,
    shape_lifetime, shape_tolerance };                                           // store refused on a link
enum class Event : uint8_t {
    link_up, link_down, link_refused, store_refused, exchange_begin, exchange_end, exchange_failed,
    copy_discarded, started_empty, recovered, swept, committed, aborted, in_doubt, resolved,
    peer_timeout, peer_left, touch_resync, rehandshake_begin, rehandshake_end, by_operator, dropped_frame };
// Every bound is in milliseconds and none may be 0.
struct Timing {
    uint32_t peer_wait = 800, startup_wait = 30000, backoff_min = 200, backoff_max = 5000,
             touch_batch = 250, keepalive = 5000, refresh = 86400000, refresh_stagger = 60000,
             resume_wait = 3000, exchange_stall = 10000, busy_retry = 20, sweep = 1000;
};
// link_allowance is what the store may use for its links, beside its class
// budgets; 0 takes the larger of 1 MiB and an eighth of the class budgets.
struct StoreSpec { std::string name; rs::Config config; uint64_t link_allowance = 0; };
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
// fit. fixed + used never exceeds allowance.
struct LinkUsage { uint64_t allowance = 0, fixed = 0, used = 0, peak = 0, refused = 0; };
struct Read { Result result = Result::unavailable; int32_t version = 0; int64_t expires = 0; std::string value; };
using Done = std::function<void(Result, int32_t version)>;

// What the engine asks of whoever drives it. Called from inside engine calls,
// on the caller's thread. A Host must not call back into the engine from
// these.
//
// What an event carries in a and b:
//   link_up          a: how many stores the peer announced
//   link_down        a: the Cause
//   link_refused     a: the Cause
//   store_refused    a: the Cause
//   dropped_frame    a: the first byte of the frame, 0 when it was empty; b: its length
//   exchange_begin   a: the round; b: 1 merge, 2 copy and this node keeps its own, 3 copy and it takes the peer's
//   exchange_end     a: how many items the peer sent in the round; b: as for exchange_begin
//   exchange_failed  a: the round in which a merge found no room on this node
//   copy_discarded   a: how many records were given up
//   recovered        a: how many records the store serves
//   swept            a: 1 when every other member was linked and in step, else 0
// An event of a link names store 0.
struct Host {
    virtual ~Host() = default;
    virtual void ready(uint16_t peer) = 0;                                   // next_frame(peer) may now give a frame
    virtual void drop(uint16_t peer, Cause, bool reconnect_now) = 0;         // close the connection; see below
    virtual void state(unsigned store, State, Cause, uint64_t records) = 0;  // every state change
    virtual void store(unsigned store, std::shared_ptr<rs::Store>) = 0;      // the store readers must use from now on
    virtual void event(Event, unsigned store, uint16_t peer, uint64_t a, uint64_t b) = 0;
};

// Dropping a link. The engine and whatever carries its frames keep one
// contract:
// - When the engine calls Host::drop it has already taken the link down
//   itself and reported Event::link_down once, with the cause in a.
// - After that it ignores `received` for the peer until the next link_up.
//   next_frame gives only what was queued for the far end to read before it
//   is closed, such as a refuse, and then false.
// - The carrier sends those frames, closes the connection and does not call
//   link_down for it.
// - The carrier calls link_down only for a connection that ended without the
//   engine asking: `lost` when it broke, `closed` when the peer closed it.
// - The carrier calls link_up only when the previous connection for that peer
//   is fully closed. With reconnect_now it makes the next one at once, without
//   back-off.
//
// Holding a peer back. While can_receive(peer) is false the carrier does not
// call `received` for that peer, and asks again after each next_frame. That
// bounds the answers a peer that sends and never reads can make a node hold.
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
// remembered for that peer, and given by `reason`, until a hello from it is
// accepted.
//
// Every ping and pong carries the sender's clock too. One that reads more
// than the tolerance ahead drops the link with cause clock; the next hello is
// then refused. One that reads behind is not judged: the time a frame spent
// on its way makes it read behind, by any amount on a slow link, and never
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

class Engine {
public:
    static Cause validate(const NodeSpec&);                 // none, or config
    // A specification that does not validate is accepted: every store is then
    // Failed with cause config and every link is refused. Otherwise each store
    // starts Joining, or Failed when its own configuration or its link
    // allowance does not hold. Each store's state, and its rs::Store or null,
    // is given to the host before the constructor returns.
    Engine(NodeSpec, Host&, Now);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    void link_up(uint16_t peer, Now);                       // an authenticated connection to this member exists
    void link_down(uint16_t peer, Cause, Now);              // lost, closed, or pin when the transport refused the key
    bool can_receive(uint16_t peer) const;                  // false: hold this peer's frames back for now
    void received(uint16_t peer, const unsigned char* frame, size_t length, Now);
    bool next_frame(uint16_t peer, std::string& out, Now);  // false: nothing to send to this peer now
    void tick(Now);
    uint64_t next_deadline() const;                         // mono_ms of the earliest timer, UINT64_MAX if none
    void submit(unsigned store, rs::Op, Done, Now);         // create, update, remove, remove_context; stamp is ignored
    Result touch(unsigned store, std::string_view context, int64_t expires, Now);
    void serve_alone(Now);
    void leave(Now);                                        // planned leave
    void request_rehandshake(uint16_t peer, uint8_t reason, Now);
    State state(unsigned store) const;
    Cause reason(unsigned store) const;                     // why it is in that state or cannot leave it
    LinkUsage link_usage(unsigned store) const;
    size_t frame_limit() const;
    // Nothing is in progress that will finish without a new outside event: no
    // link is waiting for a hello or a store hello, and nothing is waiting to
    // be sent on a link that is up. Keepalive timers do not count, and nor
    // does what a dropped link still holds for its far end: if the carrier
    // closes without taking it, it goes when the next link comes up.
    bool idle() const;

private:
    // Lets tests reach the engine's state to set up what no peer can be made
    // to produce from outside; the library never defines it.
    friend struct EngineTestAccess;
    std::unique_ptr<Impl> impl_;
};

// unavailable unless the state is serving and there is a store; otherwise the
// store's read, its status under the same name.
Read read_gated(State, const rs::Store*, std::string_view context, std::string_view key, int64_t now);
// How long to wait before connection attempt number `attempt`, counted from 0:
// between half and the whole of backoff_min doubled that many times, and never
// more than backoff_max. `random` picks the point in that range.
uint32_t backoff_ms(unsigned attempt, const Timing&, uint64_t random);
// Seven words that two nodes compare to see whether they describe a store the
// same way. In order they cover: the binding; the classes (name, bytes and
// max_value of each); the context rules, in order of name, and the default
// class; max_context and max_key; tombstone_seconds and sweep_grace;
// max_lifetime; clock_tolerance.
std::array<uint64_t, 7> shape_of(const rs::Config&);

}  // namespace rl
