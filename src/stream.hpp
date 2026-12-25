// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "peer.hpp"

namespace peer {
// The last error in this thread's OpenSSL error queue (ERR_peek_last_error),
// 0 when it is empty; the queue is then cleared. For a log line written where
// a TLS error ended a connection; each thread has its own queue.
uint64_t take_tls_error();

// One caller drives both directions. Rules for that caller:
// - Call receive() until it returns false before feeding more. While a complete
//   frame waits, only about one more frame of input is held; feeding past that
//   throws "invalid encrypted input", even though the peer did nothing wrong.
// - Stop feeding once closed() is true: feeding data then throws the same error.
//   feed(nullptr, 0) may be repeated, and receive() still hands out the
//   complete frames that arrived before the end.
// - Keep any take_out() bytes the socket has not accepted and offer them again.
// - Discard the stream on any exception. After one, can_send() is false and
//   feed(), send() and receive() throw "stream failed"; take_out() still works,
//   so a last TLS alert can be written.
// - Act on each frame before the next call. receive() reads on behind the frame
//   it hands out; when that fails it still returns the frame, can_send() turns
//   false, and the next feed(), send() or receive() throws the error. A caller
//   that stops receiving, or feeds more while a frame waits, can lose that
//   frame: after an exception the stream hands out nothing more.
// A client that negotiates a smaller TLS fragment length is refused with
// "unexpected fragment length", because its records would need more room.
// Encrypted output stays below 65536 bytes plus one encrypted frame of
// max_frame bytes. A peer whose control records would push it further without
// reading the answers makes feed() or receive() throw "too much encrypted output".
class Stream {
    struct Impl;
    std::unique_ptr<Impl> impl;
public:
    Stream(const Identity&, bool server, const Pin& expected, const Pin& pending, size_t max_frame);
    ~Stream();
    void feed(const Byte* data, size_t n); // Up to 16384 encrypted bytes, zero for EOF.
    size_t pending_out() const;
    size_t take_out(Byte* into, size_t max);
    bool established() const;
    const Pin& remote() const;
    bool can_send() const; // Established, not closed and under the output mark.
    void send(const Byte* frame, size_t n); // Requires can_send().
    bool receive(Bytes& frame);
    bool closed() const;
    // An exception has been met, thrown or, behind a frame receive() handed
    // out, kept for the next call: the stream is of no more use.
    bool failed() const;
};
} // namespace peer
