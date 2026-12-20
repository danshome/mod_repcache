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
Socket connect_start(const Address& local, const Address& remote);
bool connect_done(const Socket&);
bool accept_now(const Socket& listener, Socket& out, std::string* remote_ip);
// Positive for progress, zero for would-block, -1 for failure or EOF.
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
    void wait(int timeout_ms);
    bool readable(size_t slot) const;
    bool writable(size_t slot) const;
    bool failed(size_t slot) const;
};

class Wake {
    Socket channel;
public:
    Wake();
    const Socket& socket() const { return channel; }
    void signal();
    void drain();
};
} // namespace peer
