// SPDX-License-Identifier: Apache-2.0
#include "peer.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <utility>
#ifdef _WIN32
# include <winsock2.h>
# include <ws2tcpip.h>
#else
# include <arpa/inet.h>
# include <fcntl.h>
# include <netinet/tcp.h>
# include <poll.h>
# include <sys/socket.h>
# include <unistd.h>
#endif

namespace peer {
namespace {
#ifdef _WIN32
using Native=SOCKET;
using SockLen=int;
void init() {
    static struct Runtime {
        Runtime() { WSADATA data; require(WSAStartup(MAKEWORD(2,2),&data)==0,"network unavailable"); }
        ~Runtime() { WSACleanup(); }
    } runtime;
}
bool retry() {
    int e=WSAGetLastError();
    return e==WSAEWOULDBLOCK || e==WSAEINPROGRESS || e==WSAEINTR;
}
#else
using Native=int;
using SockLen=socklen_t;
void init() {}
bool retry() { return errno==EWOULDBLOCK || errno==EAGAIN || errno==EINPROGRESS || errno==EINTR; }
#endif
Native handle(SocketHandle h) { return static_cast<Native>(h); }
void configure(SocketHandle h) {
    auto n=handle(h);
#ifdef _WIN32
    u_long nonblock=1;
    require(ioctlsocket(n,FIONBIO,&nonblock)==0,"cannot configure socket");
#else
    require(fcntl(n,F_SETFL,O_NONBLOCK)==0 && fcntl(n,F_SETFD,FD_CLOEXEC)==0,
            "cannot configure socket");
#endif
    int on=1;
    require(setsockopt(n,IPPROTO_TCP,TCP_NODELAY,reinterpret_cast<const char*>(&on),sizeof(on))==0,
            "cannot configure TCP");
#ifdef SO_NOSIGPIPE
    setsockopt(n,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof(on));
#endif
}

sockaddr_in endpoint(const Address& addr) {
    sockaddr_in out{};
    out.sin_family=AF_INET;
    out.sin_port=htons(addr.port);
    require(inet_pton(AF_INET,addr.ip.c_str(),&out.sin_addr)==1, "expected IPv4 address");
    auto ip=ntohl(out.sin_addr.s_addr);
    // A restricted network may use globally assigned addresses. Still require
    // a specific host, never a wildcard, link-local, multicast or reserved range.
    require((ip >> 24)!=0 && (ip >> 16)!=0xa9fe && (ip >> 24)<224,
            "expected a unicast IPv4 peer address");
    return out;
}
Socket make_socket() {
    Socket result(static_cast<SocketHandle>(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)));
    require(result.get()!=invalid_socket,"socket unavailable");
    configure(result.get());
    return result;
}
}

Address::Address(const std::string& value):port(0) {
    init();
    auto colon=value.find(':');
    require(colon!=std::string::npos && colon<16 && value.size()-colon>=2 &&
            value.size()-colon<=6 && value.find('\0')==std::string::npos,"bad endpoint");
    ip=value.substr(0,colon);
    unsigned number=0;
    for (auto c:value.substr(colon+1)) {
        require(c>='0' && c<='9',"bad port");
        number=number*10+c-'0';
    }
    require(number>0 && number<=65535,"bad port");
    port=static_cast<uint16_t>(number);
    endpoint(*this);
}

Socket::~Socket() {
    if (value==invalid_socket) return;
#ifdef _WIN32
    closesocket(handle(value));
#else
    ::close(handle(value));
#endif
}
Socket& Socket::operator=(Socket&& other) noexcept {
    std::swap(value,other.value);
    return *this;
}
void Socket::wait(bool writing,Deadline until) const {
    for (;;) {
        auto left=std::chrono::duration_cast<Millis>(until-Clock::now()).count();
        require(left>=0 && left<INT_MAX,"network timeout");
#ifdef _WIN32
        WSAPOLLFD d{handle(value),static_cast<short>(writing?POLLWRNORM:POLLRDNORM),0};
        int ready=WSAPoll(&d,1,static_cast<int>(left)+1);
#else
        pollfd d{handle(value),static_cast<short>(writing?POLLOUT:POLLIN),0};
        int ready=poll(&d,1,static_cast<int>(left)+1);
#endif
        if (ready<0 && retry()) continue;
        require(ready>0 && (d.revents&d.events),"peer closed or timed out");
        return;
    }
}
void Socket::send_all(const Byte* p,size_t n,Deadline until) {
    while (n) {
        wait(true,until);
#ifdef MSG_NOSIGNAL
        constexpr int flags=MSG_NOSIGNAL;
#else
        constexpr int flags=0;
#endif
        auto sent=::send(handle(value),reinterpret_cast<const char*>(p),
                         static_cast<int>(std::min<size_t>(n,65536)),flags);
        if (sent<0 && retry()) continue;
        require(sent>0,"peer write failed");
        p+=sent;
        n-=sent;
    }
}
size_t Socket::receive(Byte* p,size_t n,Deadline until) {
    for (;;) {
        wait(false,until);
        auto got=::recv(handle(value),reinterpret_cast<char*>(p),static_cast<int>(n),0);
        if (got<0 && retry()) continue;
        require(got>0,"peer read failed");
        return static_cast<size_t>(got);
    }
}
Socket Socket::listen_on(const Address& addr) {
    auto result=make_socket();
    int on=1;
#ifdef _WIN32
    constexpr int option=SO_EXCLUSIVEADDRUSE;
#else
    constexpr int option=SO_REUSEADDR;
#endif
    auto n=handle(result.get());
    require(setsockopt(n,SOL_SOCKET,option,reinterpret_cast<const char*>(&on),sizeof(on))==0,
            "cannot configure listener");
    auto a=endpoint(addr);
    require(::bind(n,reinterpret_cast<const sockaddr*>(&a),sizeof(a))==0 &&
            ::listen(n,32)==0,"listener unavailable");
    return result;
}
Socket Socket::connect_to(const Address& local,const Address& addr,Deadline until) {
    auto result=make_socket();
    auto a=endpoint(addr);
    auto n=handle(result.get());
    auto source=endpoint(local);
    source.sin_port=0;
    require(::bind(n,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,
            "cannot bind outgoing interface");
    if (::connect(n,reinterpret_cast<const sockaddr*>(&a),sizeof(a))<0) {
        require(retry(),"peer unavailable");
        result.wait(true,until);
        int error=0;
        SockLen length=sizeof(error);
        require(getsockopt(n,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&length)==0 &&
                !error,"peer unavailable");
    }
    return result;
}
Socket Socket::accept_one(Deadline until,std::string* remote) const {
    wait(false,until);
    sockaddr_in a{};
    SockLen len=sizeof(a);
    Socket client(static_cast<SocketHandle>(::accept(handle(value),reinterpret_cast<sockaddr*>(&a),&len)));
    require(client.get()!=invalid_socket,"accept failed");
    if (remote) {
        char ip[INET_ADDRSTRLEN]{};
        require(inet_ntop(AF_INET,&a.sin_addr,ip,sizeof(ip))!=nullptr,"bad peer address");
        *remote=ip;
    }
    configure(client.get());
    return client;
}
} // namespace peer

#include "poll.hpp"

namespace peer {
void set_nonblocking(const Socket& socket) {
    auto fd = handle(socket.get());
#ifdef _WIN32
    u_long enabled = 1;
    require(ioctlsocket(fd, FIONBIO, &enabled) == 0, "cannot configure socket");
#else
    int flags = fcntl(fd, F_GETFL);
    require(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
            fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, "cannot configure socket");
#endif
}

// configure() asks for this too but ignores a refusal. Where the option exists
// send() may have no flag for it, and a write to a closed connection would then
// end the host process, so these functions do not use a socket without it.
static void require_nosigpipe(const Socket& socket) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    require(setsockopt(handle(socket.get()), SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) == 0,
            "cannot configure socket");
#else
    (void)socket;
#endif
}

// Whether a failed connect() left the attempt running. Linux reports EAGAIN,
// which is also its would-block, when it is short of local ports or routing
// entries: nothing was started, and waiting on the socket would never end.
static bool connecting() {
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return errno == EINPROGRESS || errno == EINTR;
#endif
}

Socket connect_start(const Address& local, const Address& remote) {
    auto result = make_socket();
    require_nosigpipe(result);
    auto fd = handle(result.get());
    auto source = endpoint(local);
    source.sin_port = 0;
    require(::bind(fd, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) == 0,
            "cannot bind outgoing interface");
    auto dest = endpoint(remote);
    require(::connect(fd, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) == 0 ||
            connecting(), "peer connect failed");
    return result;
}

bool connect_done(const Socket& socket) {
    auto fd = handle(socket.get());
    int error = 0;
    SockLen length = sizeof(error);
    require(getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) == 0 &&
            !error, "peer connect failed");
    // SO_ERROR is also zero while a connection is still in progress.
    sockaddr_in address{};
    length = sizeof(address);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0) return true;
#ifdef _WIN32
    require(WSAGetLastError() == WSAENOTCONN, "peer connect failed");
#else
    require(errno == ENOTCONN, "peer connect failed");
#endif
    return false;
}

// Whether accept() failed because of the waiting connection, not the listener.
static bool connection_gone() {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAECONNRESET || e == WSAECONNABORTED;
#else
    // Linux also hands network errors already pending on the new connection
    // to accept(), and its manual asks callers to treat them as "try again".
    switch (errno) {
    case ECONNABORTED: case ECONNRESET: case EPROTO: case ENOPROTOOPT:
    case ENETDOWN: case ENETUNREACH: case EHOSTDOWN: case EHOSTUNREACH:
#ifdef ENONET
    case ENONET:
#endif
        return true;
    default:
        return false;
    }
#endif
}

bool accept_now(const Socket& listener, Socket& out, std::string* remote_ip) {
    // The bound keeps callers that connect and reset from holding this thread.
    for (int tries = 0; tries < 32; ++tries) {
        sockaddr_in address{};
        SockLen length = sizeof(address);
        Socket client(static_cast<SocketHandle>(::accept(handle(listener.get()),
            reinterpret_cast<sockaddr*>(&address), &length)));
        if (client.get() == invalid_socket) {
            if (retry()) return false;
            require(connection_gone(), "accept failed");
            continue;
        }
        // Some systems return a reset connection without its address.
        if (address.sin_family != AF_INET) continue;
        try {
            configure(client.get());
            require_nosigpipe(client);
        }
        catch (const Error&) { continue; }
        if (remote_ip) {
            char ip[INET_ADDRSTRLEN]{};
            require(inet_ntop(AF_INET, &address.sin_addr, ip, sizeof(ip)) != nullptr, "bad peer address");
            *remote_ip = ip;
        }
        out = std::move(client);
        return true;
    }
    return false;
}

long recv_now(const Socket& socket, Byte* into, size_t max) {
    if (!max) return 0;
    auto n = ::recv(handle(socket.get()), reinterpret_cast<char*>(into),
                    static_cast<int>(std::min<size_t>(max, INT_MAX)), 0);
    if (n > 0) return static_cast<long>(n);
    return n < 0 && retry() ? 0 : -1;
}

long send_now(const Socket& socket, const Byte* from, size_t n) {
    if (!n) return 0;
#ifdef MSG_NOSIGNAL
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    auto sent = ::send(handle(socket.get()), reinterpret_cast<const char*>(from),
                       static_cast<int>(std::min<size_t>(n, INT_MAX)), flags);
    if (sent > 0) return static_cast<long>(sent);
    return sent < 0 && retry() ? 0 : -1;
}

void Waiter::clear() { slots.clear(); }

size_t Waiter::add(const Socket& socket, bool want_read, bool want_write) {
    short events = 0;
    if (want_read) events |= POLLRDNORM;
    if (want_write) events |= POLLWRNORM;
    slots.push_back({handle(socket.get()), events, 0});
    return slots.size() - 1;
}

void Waiter::wait(int timeout_ms) {
#ifdef _WIN32
    if (slots.empty()) { // WSAPoll refuses an empty set
        ::Sleep(timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms));
        return;
    }
    int result = WSAPoll(slots.data(), static_cast<ULONG>(slots.size()), timeout_ms);
#else
    int result = ::poll(slots.data(), slots.size(), timeout_ms);
#endif
    if (result < 0) {
        require(retry(), "poll failed");
        // Return to the caller to recompute the deadline after interruption.
        for (auto& slot : slots) slot.revents = 0;
    }
}

bool Waiter::readable(size_t slot) const { return slots.at(slot).revents & POLLRDNORM; }
bool Waiter::writable(size_t slot) const { return slots.at(slot).revents & POLLWRNORM; }
bool Waiter::failed(size_t slot) const { return slots.at(slot).revents & (POLLERR | POLLHUP | POLLNVAL); }

Wake::Wake() {
    init();
    auto fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    channel = Socket(static_cast<SocketHandle>(fd));
    require(channel.get() != invalid_socket, "socket unavailable");
    set_nonblocking(channel);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SockLen length = sizeof(address);
    auto* addr = reinterpret_cast<sockaddr*>(&address);
    require(::bind(fd, addr, length) == 0 && getsockname(fd, addr, &length) == 0 &&
            ::connect(fd, addr, length) == 0, "cannot configure wake socket");
}

void Wake::signal() {
    // Unlike the stream writer there is no pending suffix to retry on
    // the next poll. An interruption must not silently lose this signal.
    // A full queue already holds one that nobody has drained.
    const char byte = 1;
    for (;;) {
        if (::send(handle(channel.get()), &byte, 1, 0) == 1) return;
#ifdef _WIN32
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAENOBUFS) return;
        require(e == WSAEINTR, "wake failed");
#else
        if (errno == EWOULDBLOCK || errno == EAGAIN || errno == ENOBUFS) return;
        require(errno == EINTR, "wake failed");
#endif
    }
}

void Wake::drain() {
    Byte byte;
    while (recv_now(channel, &byte, 1) > 0) {}
}
} // namespace peer
