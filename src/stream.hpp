// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "peer.hpp"

namespace peer {
// One caller drives both directions. Discard the stream on any exception.
// Drain receive() before reading more input. Retain any unsent take_out()
// bytes until the socket accepts them.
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
    bool can_send() const;
    void send(const Byte* frame, size_t n);
    bool receive(Bytes& frame);
    bool closed() const;
};
} // namespace peer
