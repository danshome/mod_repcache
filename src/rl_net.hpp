// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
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
// transport thread the join cannot succeed, so the process ends there
// (net_error error_on_thread, then std::abort).
struct Sink {
    virtual ~Sink() = default;
    virtual void line(const char* label, uint16_t peer, unsigned store, const Counter* fields,
                      size_t count) noexcept = 0;
};

// The system error code an exception carries (a std::system_error), for the
// error field of net_error; 0 when it carries none.
uint64_t error_code(const std::exception&) noexcept;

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
//                      restarts (the keys in use stay as they were), else 0;
//                      error: the failing call's system code, 0 when it had none.
//                      A failure of steps 5 and 6 also ends the connection; steps
//                      1 to 4 are tried again on the same connection
//                      Timing::rotation_retry later, unless stopped
//   key_remove_failed  (none): a key a failed stage made, which no saved record
//                      names, could not be removed. It is tried again before the
//                      next new key is made, and none is made while it stays: each
//                      such attempt writes this line and rotation_failed step 3.
//                      A restart forgets it, and it then stays on the disk
//   net_error          reason, error: an error of this process, against the peer
//                      whose work it was (0 for none). reason is one of the
//                      Net::error_* codes; error the system error code when one is
//                      known (a std::system_error), else 0. error_wake, error_turn
//                      and error_accept are passing: the thread takes the work
//                      within poll_max, or rests for accept_rest. error_join and
//                      error_on_thread are the last line before the process ends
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
    // Reasons for net_error. wake: a wake signal could not be sent. turn: a
    // turn of the transport loop failed, such as a poll. accept: accepting a
    // connection failed for a shortage of this process. join: the transport
    // thread could not be joined; std::terminate follows. on_thread: stop or
    // destruction was called on the transport thread itself, from a Sink
    // callback, which the Sink contract forbids; std::abort follows. stop:
    // Node::stop threw in ~Node (rl_node.hpp).
    enum : uint64_t { error_wake = 1, error_turn = 2, error_accept = 3, error_join = 4, error_on_thread = 5,
                      error_stop = 6 };

    // Loads each enrollment and takes its instance lock. Throws peer::Error
    // when two entries name one node or one directory, or when an enrollment
    // cannot be loaded or a listener cannot be opened.
    Net(std::vector<PeerSpec>, const Timing&, size_t frame_limit, uint64_t rotate_after_s, Sink&);
    ~Net();                            // stop()
    Net(const Net&) = delete;
    Net& operator=(const Net&) = delete;

    // Calls into the engine are made with engine_mutex held. Call start once.
    void start(Engine&, std::mutex& engine_mutex);
    // Joins the thread; returns within 2 * peer_wait. Never throws. Called on
    // the transport thread (from a Sink callback, against the Sink
    // contract) it writes net_error error_on_thread and calls std::abort: the
    // join could never succeed, and going on would use what the caller is
    // about to free. A join that fails otherwise writes net_error error_join
    // with its error code and calls std::terminate.
    void stop();
    // The same check, for rl::Node before it takes the engine mutex: on the
    // transport thread it writes net_error error_on_thread and aborts.
    void require_off_thread() const;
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
    // the record is written or, with after, once it is; the next `reloads`
    // reads of the record after a failed step fail; and the next `removes`
    // removals of a key a failed stage left fail.
    void set_save_faults(unsigned n, bool after, unsigned reloads = 0, unsigned removes = 0);
    unsigned rotation_runs() const;   // the passes of a rotation over a connection, from any thread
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
