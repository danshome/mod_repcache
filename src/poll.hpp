// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef _WIN32
#include <winsock2.h>
#else
#include <poll.h>
#endif
#include "peer.hpp"

namespace peer {
void set_nonblocking(const Socket&);

// Throws "cannot bind outgoing interface" when the source address cannot be
// used, and "peer connect failed" when the connection is refused at once or
// cannot be started, for example because the system is short of ports. Also
// throws when a socket cannot be created or configured.
Socket connect_start(const Address& local, const Address& remote);

// False while the connection is in progress. Throws "peer connect failed" once
// it has failed. Call it when Waiter reports writable or failed: some systems
// report a refused connection only as failed. A connection nobody answers
// reports neither for a long time, so keep a separate limit on the attempt.
bool connect_done(const Socket&);

// True with one connection in out; false when none is waiting. A connection
// that its peer aborted before it could be accepted, one lost to a network
// error, and one whose options cannot be set because the peer already reset it
// are closed and skipped. At most 32 are skipped in one call, so false can also
// mean that the next wait will report the listener readable again. A peer that
// resets later is found by recv_now.
// Throws "accept failed" for every other error, which is one of the listener or
// this process: not a listening socket, no descriptors or no memory left. The
// listener stays usable after a shortage, but remains readable, so pause before
// trying again. Throws "bad peer address" if the address cannot be formatted.
bool accept_now(const Socket& listener, Socket& out, std::string* remote_ip);

// Positive for progress, zero for would-block or an empty request, -1 for
// failure or EOF.
long recv_now(const Socket&, Byte* into, size_t max);
long send_now(const Socket&, const Byte* from, size_t n);

class Waiter {
#ifdef _WIN32
    std::vector<WSAPOLLFD> slots;
#else
    std::vector<pollfd> slots;
#endif
public:
    void clear();
    size_t add(const Socket&, bool want_read, bool want_write);
    void wait(int timeout_ms); // With no sockets it only waits for the time given.
    bool readable(size_t slot) const;
    bool writable(size_t slot) const;
    // Also set when the peer has closed, on Windows without readable. Call
    // recv_now for a slot that is either, so the end is seen everywhere.
    bool failed(size_t slot) const;
};

class Wake {
    Socket channel;
public:
    Wake();
    const Socket& socket() const { return channel; }
    void signal(); // Any thread. A full queue counts as success: a wake is already waiting.
    void drain();
};
} // namespace peer
