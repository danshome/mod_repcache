// SPDX-License-Identifier: Apache-2.0
// Errors the system reports only on some platforms or under load. The socket
// source is compiled into this test with some calls replaced, so every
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
              unreachable = WSAENETUNREACH, in_progress = WSAEWOULDBLOCK, not_started = WSAEINPROGRESS;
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
              unreachable = ENETUNREACH, in_progress = EINPROGRESS, not_started = EAGAIN;
// Systems without this option get a pretend one that the replacement answers.
# ifndef SO_NOSIGPIPE
#  define SO_NOSIGPIPE 0x7ffe
constexpr bool pretend_option = true;
# else
constexpr bool pretend_option = false;
# endif
#endif

// Errors for the next calls, in order; 0 lets that call through.
static std::deque<int> accept_plan, option_plan, send_plan, connect_plan, poll_plan;
static int accept_calls = 0;
static bool refuse_nosigpipe = false;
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
#ifdef SO_NOSIGPIPE
    if (level == SOL_SOCKET && name == SO_NOSIGPIPE) {
        if (refuse_nosigpipe) {
            set_error(bad_option);
            return -1;
        }
        if (pretend_option) return 0;
    }
#endif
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
static int test_connect(Handle fd, const sockaddr* address, Length length) {
    int e = planned(connect_plan);
    if (!e) return ::connect(fd, address, length);
    set_error(e);
    return -1;
}
template<class Slot, class Size>
static int test_poll(Slot* slots, Size count, int timeout) {
    int e = planned(poll_plan);
#ifdef _WIN32
    if (!e) return ::WSAPoll(slots, count, timeout);
#else
    if (!e) return ::poll(slots, count, timeout);
#endif
    set_error(e);
    return -1;
}
#define accept test_accept
#define setsockopt test_setsockopt
#define send test_send
#define connect test_connect
#define poll test_poll
#define WSAPoll test_poll
#include "socket.cpp"
#undef accept
#undef setsockopt
#undef send
#undef connect
#undef poll
#undef WSAPoll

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

static void starting_connections() {
    Listener listener;
    const Address any("127.0.0.1:1"), dest(listener.address);

    // An address from a range reserved for documentation, so not on this machine.
    CHECK(throws_with("cannot bind outgoing interface",
                      [&] { connect_start(Address("192.0.2.1:1"), dest); }));

    // Not started is a failure: such a socket never becomes ready.
    for (int e : {not_started, unreachable}) {
        connect_plan = {e};
        CHECK(throws_with("peer connect failed", [&] { connect_start(any, dest); }));
        CHECK(connect_plan.empty());
    }
    connect_plan = {in_progress};
    auto pending = connect_start(any, dest);
    CHECK(connect_plan.empty() && !connect_done(pending));
#ifndef _WIN32
    connect_plan = {interrupted}; // goes on in the background
    CHECK(!connect_done(connect_start(any, dest)) && connect_plan.empty());
#endif

#ifdef __linux__
    // A real one: with room for one waiting connection the second gets no
    // answer until the first is accepted.
    CHECK(::listen(static_cast<Handle>(listener.socket.get()), 0) == 0);
    auto first = listener.dial();
    listener.socket.wait(false, soon());
    auto second = connect_start(any, dest);
    Waiter waiter;
    auto slot = waiter.add(second, false, true);
    waiter.wait(50);
    CHECK(!waiter.writable(slot) && !waiter.failed(slot) && !connect_done(second));
    Socket out;
    CHECK(accept_now(listener.socket, out, nullptr));
    waiter.wait(10000);
    CHECK(waiter.writable(slot) && connect_done(second));
#endif
}

// Without SO_NOSIGPIPE a write to a closed connection could end the process.
static void sigpipe_option() {
#ifdef SO_NOSIGPIPE
    Listener listener;
    const Address any("127.0.0.1:1"), dest(listener.address);
    auto dead = listener.dial();
    listener.socket.wait(false, soon());
    refuse_nosigpipe = true;
    Socket out;
    CHECK(!accept_now(listener.socket, out, nullptr) && out.get() == invalid_socket);
    CHECK(throws_with("cannot configure socket", [&] { connect_start(any, dest); }));
    // The blocking calls go on without it, as they always did.
    auto client = listener.dial();
    auto server = listener.socket.accept_one(soon());
    refuse_nosigpipe = false;
    dead.wait(false, soon());
    Byte byte;
    CHECK(recv_now(dead, &byte, 1) == -1 && recv_now(server, &byte, 1) == 0);
#endif
}

// A peer that does not read: send_now reports a full buffer as no progress.
static void full_buffer() {
    Listener listener;
    auto client = listener.dial();
    listener.socket.wait(false, soon());
    Socket server;
    CHECK(accept_now(listener.socket, server, nullptr));
    const Bytes block(65536, 1);
    long n = 1;
    for (auto until = soon(); n > 0 && Clock::now() < until;) n = send_now(server, block.data(), block.size());
    CHECK(n == 0);
    Bytes into(65536);
    CHECK(recv_now(client, into.data(), into.size()) > 0); // the connection is still good
}

static void interrupted_wait() {
    Wake wake;
    Waiter waiter;
    auto slot = waiter.add(wake.socket(), true, false);
    wake.signal();
    waiter.wait(10000);
    CHECK(waiter.readable(slot));
    poll_plan = {interrupted};
    waiter.wait(10000);
    CHECK(poll_plan.empty() && !waiter.readable(slot)); // nothing left from the wait before
    poll_plan = {bad_option};
    CHECK(throws_with("poll failed", [&] { waiter.wait(10000); }));
    waiter.wait(10000);
    CHECK(waiter.readable(slot));
}

int main() {
    aborted_connections();
    listener_failures();
    real_reset();
    broken_connection();
    wakes();
    empty_wait();
    starting_connections();
    sigpipe_option();
    full_buffer();
    interrupted_wait();
}
