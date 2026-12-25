// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "rl_dfile.hpp"
#include "rl_engine.hpp"
#include "rl_net.hpp"
#include "rs_store.hpp"

// One node of the store link behind one class: the engine, the transport to
// the peer, one deletion file per store and the stores readers use. This is
// the interface a host runs. The store link is a library: the Apache module
// does not use it yet, and no directive sets it, so the setting names in
// these headers and in docs/store-link.md are those of this C++ interface.
namespace rl {

// peers holds one entry for each member other than spec.node: none for a
// node that is its own only member, one for a pair. deletion_dir holds one
// file per store, <dir>/<hex of the store name>.del, and the lock
// deletions.lock, and must allow files to be created and removed; it is
// required when there is a peer, and deletion_max_bytes must then be at
// least DeletionFile::least_bytes(). rotate_after_s is never 0.
//
// The node fills three fields of spec itself and ignores what the caller put
// there: generation, a fresh random value that is never 0, drawn at each
// construction; and each store's kept_deletes and deletes_damaged, which come
// from its deletion file.
struct NodeConfig {
    NodeSpec spec;
    std::vector<PeerSpec> peers;
    uint64_t rotate_after_s = 60 * 86400;
    std::string deletion_dir;
    uint64_t deletion_max_bytes = 16 << 20;
};

// linked: the link is up now. left: the peer's last link ended with its bye.
// last_down: the cause of the last link_down. links: how many links came up;
// losses: how many ended as unexplained losses (Event::link_down with b set),
// whatever state the stores were in and whatever the cause: a drop of this
// node's for a clock that reads ahead, or for a stalled merge, counts too.
struct PeerReport {
    uint16_t node = 0;
    bool linked = false, left = false;
    Cause last_down = Cause::none;
    uint64_t links = 0, losses = 0;
};
// damaged_dropped and no_room_dropped count the peer's items passed over for
// a failed integrity check or for want of room. deletes_kept counts the
// entries written to the deletion file, deletes_unsaved the deletes refused
// because one could not be, deletes_acked the times the peer's hold grew.
// torn is 1 when the file's torn last record was cut off at start.
// drops_failed counts the times acknowledged entries could not be dropped
// from the file (DeletionFile::drop_through); they stay, and go with a later
// drop. A store whose deletion file failed while running
// (DeletionFile::failed) is Failed with reason deletion_file from then on
// (Engine::fail): its reads, writes and touches answer unavailable and it
// links nothing until the process restarts.
struct StoreReport {
    std::string name;
    State state = State::failed;
    Cause reason = Cause::none;
    uint64_t records = 0;
    rs::Usage usage;
    LinkUsage link;
    uint64_t damaged_dropped = 0, no_room_dropped = 0, deletes_kept = 0, deletes_unsaved = 0, deletes_acked = 0;
    uint64_t torn = 0, drops_failed = 0;
};
// stores[i] is store index i, the order of NodeConfig::spec.stores. peers is
// empty for a configuration that does not validate.
struct Report { std::vector<StoreReport> stores; std::vector<PeerReport> peers; };

// The process. The constructor opens the listeners, takes the instance
// locks of the enrollments and the lock of deletion_dir, and makes the
// transport's wake handle: construct, start and destroy a node in one
// process, never across a fork (in Apache, in child_init, not post_config).
// Those are released by the destructor, not by stop, so a new node on the
// same enrollment or deletion_dir throws while the old one lives; a host
// that replaces one waits for the old one to be destroyed, or retries.
//
// After stop the stores keep their state: a Serving store still answers
// read, while write and touch answer unavailable.
//
// Threads. state and state_word are one atomic load. read takes no engine
// mutex and makes no network or disk call: it loads the store with
// std::atomic_load of its shared_ptr, which a standard library may serve with
// a small lock of its own, and reads it under the shared lock of the context's
// stripe (rs::Store::read). write, touch, serve_alone, report and stop take the one mutex
// that guards every call into the engine, the transport's included; nothing
// waits on the network while holding it. A delete is flushed to its file
// while it is held. start and stop are calls of one thread: the one that
// made the node, or one that follows it in order.
//
// The Sink must be thread-safe, must not throw (Sink::line is noexcept) and
// must outlive the node; it is first called during the constructor. It is
// called from any thread that calls into the node and from the transport
// thread, often with the engine mutex held, so it must not call into the
// node, and must not wait on anything that waits for the node. In
// particular it must not call stop() or destroy the node: on the transport
// thread that join cannot succeed, so the process ends there (net_error
// error_on_thread, then std::abort).
//
// What the node writes to its Sink, besides the transport's own lines:
//   state   store: state, cause, records; at every state change
//   <event> the fixed label of each engine event (name(Event)), with its
//           numbers under fixed names (cause, loss, round, mode, items,
//           records, why, stream, reason, stores, type, length, entry), except swept,
//           which is not written or counted, deletes_acked, which is only
//           counted (StoreReport::deletes_acked), and left, which stop writes
//   left    acked, sent: once, when stop has ended the leave
//   net_error  reason, error: as the transport writes it (rl_net.hpp,
//           Net::error_*). The node writes error_wake for a wake of the
//           transport that failed (the transport takes the work within
//           Timing::poll_max anyway), and error_stop when stop threw in
//           ~Node
//   deletion_file  store: reason, error; each time the store's deletion file
//           fails (DeletionFile::Problem: a code of DeletionFile, and the errno or
//           GetLastError of the call that failed, 0 when none did), at the
//           start, in an append or in a drop
//   deletion_torn  store: entries; at the start, when a torn last record was
//           cut off the file, with how many entries it kept
class Node {
public:
    // Every problem the constructor acts on, without opening or loading
    // anything, for a host's configuration check: none, or the first cause
    // found. First the whole configuration, for which the constructor fails
    // every store: Engine::validate (spec.generation aside, which the node
    // draws), then config unless peers holds exactly one entry for each
    // member other than the node itself, for rotate_after_s 0, or, on a node
    // with a peer, without a deletion_dir or with a deletion_max_bytes below
    // DeletionFile::least_bytes(). Then each store, for which the constructor
    // fails only that store: config when its rs::Config does not validate,
    // when its tombstone_seconds is too short for the timing, or when its
    // clock_tolerance is 0 on a node with a peer; link_allowance when its
    // link allowance cannot hold what its links need.
    static Cause validate(const NodeConfig&);
    // Never throws for a bad store: that store is Failed. A configuration
    // whose whole fails validate leaves every store Failed with that cause,
    // and the node then makes no link. Throws a std::exception: peer::Error
    // when another node holds the lock of deletion_dir (DirLock), taken
    // before any file there is read, or when an enrollment cannot be loaded
    // or a listener cannot be opened; others, such as std::bad_alloc or
    // std::system_error, when the system fails it. A deletion_dir that cannot
    // be locked otherwise leaves every store Failed with cause deletion_file.
    Node(NodeConfig, Sink&);
    ~Node();                                    // stop(); never throws
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;

    // Starts the transport thread; once, and not after stop, after which it
    // does nothing.
    void start();
    // The planned leave: Engine::leave, then a wait until it is over or
    // Timing::leave has passed; then the transport stops. Once.
    void stop();
    size_t stores() const;
    int store_index(std::string_view name) const;   // -1 when there is none
    State state(unsigned store) const;              // one atomic load
    // For a gate that reads the state without a lock; values of State.
    const std::atomic<uint8_t>* state_word(unsigned store) const;
    Read read(unsigned store, std::string_view context, std::string_view key) const;
    Written write(unsigned store, rs::Op);
    Result touch(unsigned store, std::string_view context, int64_t expires);
    void serve_alone();
    Report report() const;

private:
    friend struct TestAccess;   // tests/rl_test_access.hpp
    // wall_offset_ms is added to the wall clock, for tests of the clock check.
    Node(NodeConfig, Sink&, int64_t wall_offset_ms);
    bool running() const;          // the transport thread runs
    uint64_t generation() const;   // the one the node drew

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace rl
