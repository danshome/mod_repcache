// SPDX-License-Identifier: Apache-2.0
// Errors the system reports only on some platforms or under load. The socket
// source is compiled into this test with three calls replaced, so every
// platform runs the same cases; with nothing planned they are the real calls.
#include "peer_enroll.hpp"
#include "poll.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <deque>
#include <utility>
#ifdef _WIN32
# include <ws2tcpip.h>
using Handle = SOCKET;
using Length = int;
using Count = int;
static void set_error(int e) { WSASetLastError(e); }
constexpr int aborted = WSAECONNRESET, shortage = WSAEMFILE, bad_option = WSAEINVAL,
              interrupted = WSAEINTR, would_block = WSAEWOULDBLOCK, no_buffers = WSAENOBUFS,
              unreachable = WSAENETUNREACH;
#else
# include <arpa/inet.h>
# include <fcntl.h>
# include <netinet/tcp.h>
# include <poll.h>
# include <unistd.h>
using Handle = int;
using Length = socklen_t;
using Count = ssize_t;
static void set_error(int e) { errno = e; }
constexpr int aborted = ECONNABORTED, shortage = EMFILE, bad_option = EINVAL,
              interrupted = EINTR, would_block = EWOULDBLOCK, no_buffers = ENOBUFS,
              unreachable = ENETUNREACH;
#endif

// Errors for the next calls, in order; 0 lets that call through.
static std::deque<int> accept_plan, option_plan, send_plan;
static int accept_calls = 0;
static int planned(std::deque<int>& plan) {
    if (plan.empty()) return 0;
    int e = plan.front();
    plan.pop_front();
    return e;
}
static Handle test_accept(Handle fd, sockaddr* address, Length* length) {
    ++accept_calls;
    int e = planned(accept_plan);
    if (!e) return ::accept(fd, address, length);
    set_error(e);
    return static_cast<Handle>(-1);
}
template<class T>
static int test_setsockopt(Handle fd, int level, int name, const T* value, Length length) {
    int e = planned(option_plan);
    if (!e) return ::setsockopt(fd, level, name, value, length);
    set_error(e);
    return -1;
}
template<class Size>
static Count test_send(Handle fd, const char* bytes, Size n, int flags) {
    int e = planned(send_plan);
    if (!e) return ::send(fd, bytes, n, flags);
    set_error(e);
    return -1;
}
#define accept test_accept
#define setsockopt test_setsockopt
#define send test_send
#include "socket.cpp"
#undef accept
#undef setsockopt
#undef send

using namespace peer;

struct Listener {
    const std::string address = "127.0.0.1:" + std::to_string(free_port());
    Socket socket = Socket::listen_on(Address(address));
    Socket dial() const { return Socket::connect_to(Address("127.0.0.1:1"), Address(address), soon()); }
};

// Closes with a reset, as a caller that gave up at once does.
static void reset(Socket&& socket) {
    linger option{};
    option.l_onoff = 1;
    CHECK(::setsockopt(static_cast<Handle>(socket.get()), SOL_SOCKET, SO_LINGER,
                       reinterpret_cast<const char*>(&option), sizeof(option)) == 0);
    Socket closed = std::move(socket);
}

static void aborted_connections() {
    Listener listener;
    auto client = listener.dial();
    listener.socket.wait(false, soon());
    Socket out;
    std::string ip;

    // The dead connection is skipped and the live one behind it returned.
    accept_plan = {aborted};
    CHECK(accept_now(listener.socket, out, &ip) && ip == "127.0.0.1" && accept_plan.empty());

    // The same for one whose options cannot be set; that one is closed.
    auto dead = listener.dial(), live = listener.dial();
    listener.socket.wait(false, soon());
    option_plan = {bad_option};
    CHECK(accept_now(listener.socket, out, nullptr) && option_plan.empty());
    dead.wait(false, soon());
    Byte byte;
    CHECK(recv_now(dead, &byte, 1) == -1 && recv_now(live, &byte, 1) == 0);

    // Nobody behind the dead one: none waiting, not an error.
    accept_plan = {aborted};
    CHECK(!accept_now(listener.socket, out, nullptr) && accept_plan.empty());
#ifndef _WIN32
    accept_plan = {unreachable};
    CHECK(!accept_now(listener.socket, out, nullptr) && accept_plan.empty());
#endif

    // A stream of dead connections does not hold the caller.
    accept_plan.assign(1000, aborted);
    accept_calls = 0;
    CHECK(!accept_now(listener.socket, out, nullptr) && accept_calls == 32);
    accept_plan.clear();
}

static void listener_failures() {
    Listener listener;
    Socket out;
    accept_plan = {shortage};
    CHECK(throws_with("accept failed", [&] { accept_now(listener.socket, out, nullptr); }));
    CHECK(!accept_now(listener.socket, out, nullptr)); // still usable
    Socket none;
    CHECK(throws_with("accept failed", [&] { accept_now(none, out, nullptr); }));
}

// A real reset before accept: whatever this system reports, the listener goes on.
static void real_reset() {
    Listener listener;
    reset(listener.dial());
    auto live = listener.dial();
    CHECK(send_now(live, reinterpret_cast<const Byte*>("x"), 1) == 1);
    bool found = false;
    for (auto until = soon(); !found && Clock::now() < until;) {
        listener.socket.wait(false, until);
        Socket out;
        if (!accept_now(listener.socket, out, nullptr)) continue;
        Waiter waiter;
        auto slot = waiter.add(out, true, false);
        waiter.wait(10000);
        CHECK(waiter.readable(slot) || waiter.failed(slot));
        Byte byte;
        found = recv_now(out, &byte, 1) == 1 && byte == 'x';
    }
    CHECK(found);
}

// An established connection that is reset reports failure everywhere.
static void broken_connection() {
    Listener listener;
    auto client = listener.dial();
    listener.socket.wait(false, soon());
    Socket server;
    CHECK(accept_now(listener.socket, server, nullptr));
    reset(std::move(client));
    Waiter waiter;
    auto slot = waiter.add(server, true, false);
    waiter.wait(10000);
    CHECK(waiter.failed(slot));
    Byte byte = 0;
    CHECK(recv_now(server, &byte, 1) == -1);
    CHECK(send_now(server, &byte, 1) == -1);
}

static void wakes() {
    Wake wake;
    Waiter waiter;
    auto slot = waiter.add(wake.socket(), true, false);
    send_plan = {would_block, no_buffers};
    wake.signal(); // a full queue already holds a wake
    wake.signal();
    CHECK(send_plan.empty());
    send_plan = {bad_option};
    CHECK(throws_with("wake failed", [&] { wake.signal(); }));
    waiter.wait(0);
    CHECK(!waiter.readable(slot));
    send_plan = {interrupted};
    wake.signal(); // sent again after the interruption
    waiter.wait(10000);
    CHECK(waiter.readable(slot));

    // Far more signals than any queue holds, then one drain.
    for (int i = 0; i < 100000; ++i) wake.signal();
    waiter.wait(0);
    CHECK(waiter.readable(slot));
    wake.drain();
    waiter.wait(0);
    CHECK(!waiter.readable(slot));
}

static void empty_wait() {
    Waiter waiter;
    waiter.wait(0);
    auto start = Clock::now();
    waiter.wait(50);
    CHECK(Clock::now() - start >= Millis(30));
}

int main() {
    aborted_connections();
    listener_failures();
    real_reset();
    broken_connection();
    wakes();
    empty_wait();
}
