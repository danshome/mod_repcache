// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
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

// The engine's two clocks now, wall and monotonic. wall_now is the first of
// the two: system_clock in ms plus offset_ms, never below 1. The second is
// steady_clock in ms. Net::now is this with its own offset.
Now clock_now(int64_t offset_ms);
uint64_t wall_now(int64_t offset_ms);

// Where the transport writes what it does: a fixed label, the peer, store 0,
// and numbers only. Net calls it on its transport thread, without the engine
// mutex. A Sink shared with other writers, such as the one rl::Node passes
// on, must keep the contract of that writer too: under rl::Node it is
// called from any thread, sometimes with the engine mutex held (rl_node.hpp).
// line must not throw: it is called inside engine calls and from
// destructors, and an exception that leaves it ends the process
// (std::terminate). It must outlive every Net and Node it is given to, and
// must not call Net::stop or Node::stop or destroy either from line: on the
// transport thread the join cannot succeed (EDEADLK).
struct Sink {
    virtual ~Sink() = default;
    virtual void line(const char* label, uint16_t peer, unsigned store, const Counter* fields,
                      size_t count) noexcept = 0;
};

// The labels Net writes, and the numbers each carries:
//   dial               attempt: the back-off step the attempt was made at
//   connected          listening: 1 when this side accepted the connection
//   disconnected       lost: 1 when the link ended without the engine asking and
//                      was reported to it as lost, 0 when the engine had dropped it;
//                      reason: one of the Net::end_* codes; tls: the OpenSSL error
//                      code (ERR_peek_last_error) behind a TLS error, else 0
//   handshake_failed   reason: one of the Net::fail_* codes; tls: as for
//                      disconnected; error, for a dial whose connect_start failed
//                      (fail_connect): 1 the bind to the local address, 2 the
//                      connect, 3 anything else
//   address_refused    (none): a connection from another address than the pair's
//   key_staged         (none): a new local key was created and saved
//   key_offered        (none): key_offer sent with the staged key, once it was saved
//   key_received       (none): the peer's next key was saved and acknowledged
//   key_current        (none): the staged key became this side's key
//   key_retired        (none): the key before it was removed
//   peer_key_current   (none): the peer was seen to use its next key
//   rotation_conflict  (none): an offer or answer that does not fit, or a second
//                      one on a connection; the link is dropped
//   rotation_failed    step: 1 taking the peer's next key, 2 removing the retired
//                      key, 3 staging a new key, 4 offering it, 5 saving the
//                      peer's offered key, 6 making the staged key current;
//                      stopped: 1 when the saved record could not be read back,
//                      so that the rotation stops for this peer until the process
//                      restarts (the keys in use stay as they were), else 0. A
//                      failure of steps 5 and 6 also ends the connection
//   key_remove_failed  (none): a staged key that no saved record names could not
//                      be removed after its save failed; it stays on the disk
//   net_error          (none): an error of this process, such as a listener that
//                      failed, against the peer whose work it was (0 for none),
//                      or a join of the thread that failed in ~Net
class Net {
public:
    // Reasons a connection ended before it was up, for handshake_failed.
    // identity: this side's private key could not be read.
    enum : uint64_t { fail_pin = 1, fail_certificate = 2, fail_closed = 3, fail_timeout = 4, fail_other = 5,
                      fail_connect = 6, fail_identity = 7 };
    // Reasons a connection that was up ended, for disconnected. none: the
    // engine dropped it, or it ended without an error, such as an end of
    // stream. tls: the TLS layer failed; framing: a frame did not parse;
    // socket: a write to the socket failed; rotation_save: a key rotation
    // step could not be saved; identity: this side's staged key could not be
    // read; other: any other error of this process, such as one of memory.
    enum : uint64_t { end_none = 0, end_tls = 1, end_framing = 2, end_socket = 3, end_rotation_save = 4,
                      end_identity = 5, end_other = 6 };

    // Loads each enrollment and takes its instance lock. Throws peer::Error
    // when two entries name one node or one directory, or when an enrollment
    // cannot be loaded or a listener cannot be opened.
    Net(std::vector<PeerSpec>, const Timing&, size_t frame_limit, uint64_t rotate_after_s, Sink&);
    // Stops if still running. Never throws: a join that fails is written as
    // net_error, and the thread, told to stop, is detached and left its state.
    ~Net();
    Net(const Net&) = delete;
    Net& operator=(const Net&) = delete;

    // Calls into the engine are made with engine_mutex held. Call start once.
    void start(Engine&, std::mutex& engine_mutex);
    // Joins the thread; returns within 2 * peer_wait. Throws std::system_error
    // when the join fails.
    void stop();
    // From Host::ready and Host::drop, any thread. Neither throws: a wake
    // signal that cannot be sent is written as net_error, and the thread
    // takes the work within poll_max.
    void ready(uint16_t peer);
    void drop(uint16_t peer, Cause, bool reconnect_now);
    // The engine has a new deadline, or work. Throws peer::Error when the
    // signal cannot be sent; the thread then takes the work within poll_max.
    void wake();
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
    // Set before start: the next n saves of a rotation step throw, before
    // the record is written or, with after, once it is.
    void set_save_faults(unsigned n, bool after);
    unsigned saves() const;   // the rotation saves that returned, from any thread
    bool running() const;     // the transport thread was started and not joined
    // The test seam: the next this many wake signals fail, as a failed send
    // would: those of wake(), which throws, and those of ready() and drop(),
    // which write net_error. Always 0 outside the tests.
    static std::atomic<unsigned> wake_faults_;

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace rl
