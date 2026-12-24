// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "rl_engine.hpp"

// The real transport under the link engine: one TLS connection per peer, made
// from the enrollment the pairing tool wrote for that pair, with back-off,
// the clean ends the engine asks for, and the rotation of the pair's keys.
// It knows the engine only through the calls of rl::Engine and the contract
// of rl::Host; it reads no frame but the two of its own (key_offer, key_ack).
namespace rl {

struct TestAccess;   // tests/rl_test_access.hpp
class Node;

// node: the peer's node number. enrollment: a directory written by
// repcache-pair for the pair of this node and that peer.
struct PeerSpec { uint16_t node = 0; std::string enrollment; };

struct Counter { const char* name; uint64_t value; };

// The engine's two clocks now: system_clock in ms with offset_ms added (1 at
// the least, wall_now), and steady_clock in ms. Net::now is this with its own
// offset.
Now clock_now(int64_t offset_ms);
uint64_t wall_now(int64_t offset_ms);

// Where the transport writes what it does: a fixed label, the peer, store 0,
// and numbers only. Net calls it on its transport thread, without the engine
// mutex. A Sink shared with other writers, such as the one rl::Node passes
// on, must keep the contract of that writer too: under rl::Node it is
// called from any thread, sometimes with the engine mutex held (rl_node.hpp).
struct Sink {
    virtual ~Sink() = default;
    virtual void line(const char* label, uint16_t peer, unsigned store, const Counter* fields, size_t count) = 0;
};

// The labels Net writes, and the numbers each carries:
//   dial               attempt: the back-off step the attempt was made at
//   connected          listening: 1 when this side accepted the connection
//   disconnected       lost: 1 when the link ended without the engine asking and
//                      was reported to it as lost, 0 when the engine had dropped it
//   handshake_failed   reason: one of the Net::fail_* codes
//   address_refused    (none): a connection from another address than the pair's
//   key_staged         (none): a new local key was created and saved
//   key_offered        (none): key_offer sent with the staged key
//   key_received       (none): the peer's next key was saved and acknowledged
//   key_current        (none): the staged key became this side's key
//   key_retired        (none): the key before it was removed
//   peer_key_current   (none): the peer was seen to use its next key
//   rotation_conflict  (none): an offer or answer that does not fit, or a second
//                      one on a connection; the link is dropped
//   net_error          (none): an error of this process, such as a listener that failed
class Net {
public:
    // Reasons a connection ended before it was up, for handshake_failed.
    enum : uint64_t { fail_pin = 1, fail_certificate = 2, fail_closed = 3, fail_timeout = 4, fail_other = 5,
                      fail_connect = 6 };

    // Loads each enrollment and takes its instance lock. Throws peer::Error
    // when two entries name one node or one directory, or when an enrollment
    // cannot be loaded or a listener cannot be opened.
    Net(std::vector<PeerSpec>, const Timing&, size_t frame_limit, uint64_t rotate_after_s, Sink&);
    ~Net();                            // stops if still running
    Net(const Net&) = delete;
    Net& operator=(const Net&) = delete;

    // Calls into the engine are made with engine_mutex held. Call start once.
    void start(Engine&, std::mutex& engine_mutex);
    void stop();                                            // joins the thread; returns within 2 * peer_wait
    void ready(uint16_t peer);                              // from Host::ready, any thread
    void drop(uint16_t peer, Cause, bool reconnect_now);    // from Host::drop, any thread
    void wake();                                            // the engine has a new deadline, or work
    Now now() const;                                        // system_clock in ms, and steady_clock in ms

private:
    // The test seam (tests/rl_test_access.hpp), and Node, which passes its
    // test offset on.
    friend struct TestAccess;
    friend class Node;
    // wall_offset_ms is added to the wall clock, for tests of the clock check.
    Net(std::vector<PeerSpec>, const Timing&, size_t frame_limit, uint64_t rotate_after_s, Sink&,
        int64_t wall_offset_ms);
    // Set before start. Called on the transport thread, without the engine
    // mutex, each time next_frame(peer) has said false.
    void set_empty_hook(std::function<void(uint16_t peer)>);

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace rl
