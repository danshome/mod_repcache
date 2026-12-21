// SPDX-License-Identifier: Apache-2.0
#include "stream.hpp"
#include "poll.hpp"
#include "peer_enroll.hpp"
#include <thread>

using namespace peer;

static void pump(Stream& a, Stream& b, size_t step) {
    Byte buffer[16384];
    auto move = [&](Stream& from, Stream& to) {
        if (from.pending_out()) {
            auto n = from.take_out(buffer, step);
            CHECK(n && n <= step);
            to.feed(buffer, n);
        }
    };
    while (a.pending_out() || b.pending_out()) {
        move(a, b);
        move(b, a);
    }
}

static void frames(const Identity& a, const Identity& b, size_t step) {
    // Hold the first frame while a full-size second frame arrives in pieces.
    Stream server(a, true, b.pin, {}, 300000), client(b, false, a.pin, {}, 1 << 20);
    CHECK(!client.can_send() && !server.established());
    pump(server, client, step);
    CHECK(server.established() && client.established());
    CHECK(server.remote() == b.pin && client.remote() == a.pin);
    Bytes one(1, 0x42), big(300000, 0x41), got;
    client.send(one.data(), one.size());
    client.send(big.data(), big.size());
    CHECK(!client.can_send());
    pump(server, client, step);
    CHECK(client.can_send());
    CHECK(server.receive(got) && got == one);
    CHECK(server.receive(got) && got == big);
    CHECK(!server.receive(got));
    for (int i = 0; i < 3; ++i) server.send(one.data(), one.size());
    pump(server, client, step);
    client.feed(nullptr, 0);
    CHECK(client.closed() && !client.can_send());
    for (int i = 0; i < 3; ++i) CHECK(client.receive(got) && got == one);
    CHECK(!client.receive(got));
    server.feed(nullptr, 0);
    CHECK(server.closed() && !server.can_send());
}

static void limits(const Identity& a, const Identity& b, const Identity& other) {
    Stream server(a, true, b.pin, {}, 1000), client(b, false, a.pin, {}, 1 << 20);
    pump(server, client, 4096);
    Bytes over(1001, 1);
    client.send(over.data(), over.size());
    CHECK(throws_with("invalid frame length", [&] { pump(server, client, 4096); }));

    Stream strict(a, true, b.pin, {}, 1000), outsider(other, false, a.pin, {}, 1000);
    CHECK(throws_with("peer key mismatch", [&] { pump(strict, outsider, 4096); }));
    CHECK(!strict.established());

    // The dialing side checks the listener's key just as strictly.
    Stream impostor(a, true, b.pin, {}, 1000), dialer(b, false, other.pin, {}, 1000);
    CHECK(throws_with("peer key mismatch", [&] { pump(impostor, dialer, 4096); }));
    CHECK(!dialer.established() && !dialer.can_send());

    Stream rotating(a, true, other.pin, b.pin, 1000), next(b, false, a.pin, {}, 1000);
    pump(rotating, next, 4096);
    CHECK(rotating.established() && rotating.remote() == b.pin);
    CHECK(throws_with("invalid frame size", [&] { next.send(over.data(), over.size()); }));
    CHECK(throws_with("invalid frame size", [&] { rotating.send(nullptr, 0); }));

    // Any exception ends the stream, whichever call threw it.
    Byte byte = 0;
    Bytes got;
    for (auto* dead : {&server, &strict, &dialer, &next, &rotating}) {
        CHECK(!dead->can_send());
        CHECK(throws_with("stream failed", [&] { dead->feed(&byte, 1); }));
        CHECK(throws_with("stream failed", [&] { dead->send(&byte, 1); }));
        CHECK(throws_with("stream failed", [&] { dead->receive(got); }));
    }
}

// Input is bounded for a caller that never drains, and only for such a caller.
static void undrained(const Identity& a, const Identity& b, bool drain) {
    Stream server(a, true, b.pin, {}, 1024), client(b, false, a.pin, {}, 1024);
    pump(server, client, 16384);
    Byte byte = 7;
    Bytes got;
    size_t frames = 0;
    auto feed = [&] {
        for (; frames < 4000; ++frames) {
            client.send(&byte, 1);
            pump(server, client, 16384);
            while (drain && server.receive(got)) {}
        }
    };
    if (drain) return feed();
    CHECK(throws_with("invalid encrypted input", feed));
    // One frame is 53 bytes here. The first is held decrypted; the rest wait
    // encrypted, up to one 1024-byte frame (1076 bytes) and one 16384-byte feed.
    CHECK(frames > 1076 / 53 && frames <= 1 + (1076 + 16384) / 53);
}

// Keep an unsent suffix across polls, including a would-block return. Ends when
// finished() is true and everything queued has been written.
template<class F> static void drive(const Socket& sock, Stream& stream, bool connected, F finished) {
    auto until = soon();
    Byte out[1024], in[16384];
    size_t pos = 0, end = 0;
    Waiter waiter;
    while (Clock::now() < until) {
        if (finished() && pos == end && !stream.pending_out()) return;
        if (pos == end) {
            pos = 0;
            end = stream.take_out(out, sizeof(out));
        }
        waiter.clear();
        auto slot = waiter.add(sock, connected, !connected || pos < end);
        waiter.wait(100);
        if (!connected && waiter.writable(slot)) connected = connect_done(sock);
        if (!connected) continue;
        if (pos < end && waiter.writable(slot)) {
            auto n = send_now(sock, out + pos, end - pos);
            CHECK(n >= 0);
            pos += n;
        }
        if (waiter.readable(slot)) {
            auto n = recv_now(sock, in, sizeof(in));
            CHECK(n >= 0);
            if (n) stream.feed(in, n);
        } else CHECK(!waiter.failed(slot));
    }
    throw Error("echo timed out");
}

static void loopback(const Profile& a, const Profile& b) {
    auto listener = Socket::listen_on(Address(a.local));
    Socket accepted;
    CHECK(!accept_now(listener, accepted, nullptr));
    auto sock = connect_start(Address(b.local), Address(b.remote));
    listener.wait(false, soon());
    std::string ip;
    CHECK(accept_now(listener, accepted, &ip) && ip == Address(b.local).ip);
    Byte byte;
    CHECK(recv_now(accepted, &byte, 1) == 0);
    auto server = std::async(std::launch::async, [&] {
        Channel ch(std::move(accepted), open_identity(a), true, Channel::Purpose::Data, a.remote_pin, soon());
        auto frame = ch.read(soon(), 1 << 20);
        ch.write(frame, soon());
    });
    Stream client(open_identity(b), false, b.remote_pin, {}, 1 << 20);
    Bytes frame(50000, 0x33), got;
    bool sent = false;
    drive(sock, client, false, [&] {
        if (client.can_send() && !sent) {
            client.send(frame.data(), frame.size());
            sent = true;
        }
        return !got.empty() || client.receive(got);
    });
    CHECK(got == frame);
    server.get();
}

// The listening side of a link: a Stream as TLS server, a Channel as client.
static void listening(const Profile& a, const Profile& b) {
    auto listener = Socket::listen_on(Address(a.local));
    auto client = std::async(std::launch::async, [&] {
        Channel ch(Socket::connect_to(Address(b.local), Address(b.remote), soon()), open_identity(b),
                   false, Channel::Purpose::Data, b.remote_pin, soon());
        for (size_t size : {50000, 3}) {
            Bytes frame(size, 0x44);
            ch.write(frame, soon());
            CHECK(ch.read(soon(), 1 << 20) == frame);
        }
    });
    listener.wait(false, soon());
    Socket sock;
    CHECK(accept_now(listener, sock, nullptr));
    Stream server(open_identity(a), true, a.remote_pin, {}, 1 << 20);
    Bytes got;
    int echoed = 0;
    drive(sock, server, true, [&] {
        while (server.can_send() && server.receive(got)) {
            server.send(got.data(), got.size());
            ++echoed;
        }
        return echoed == 2;
    });
    client.get();
    sock.wait(false, soon());
    Byte byte;
    CHECK(recv_now(sock, &byte, 1) == -1);
    server.feed(nullptr, 0);
    CHECK(server.closed() && !server.receive(got));
}

// Nobody listens on the port, so the attempt must be reported as failed. A
// socket holds the port meanwhile: were it free, the system could choose it as
// the source port too, and the socket would then connect to itself.
static void refused_connect() {
    const std::string host = "127.0.0.1:";
    const Address any(host + "1"); // starts networking on Windows
    const Socket held(static_cast<SocketHandle>(::socket(AF_INET, SOCK_STREAM, 0)));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
    auto fd = static_cast<SOCKET>(held.get());
#else
    auto fd = static_cast<int>(held.get());
#endif
    CHECK(held.get() != invalid_socket &&
          ::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    CHECK(throws_with("peer connect failed", [&] {
        auto sock = connect_start(any, Address(host + std::to_string(port_of(held))));
        Waiter waiter;
        auto slot = waiter.add(sock, false, true);
        waiter.wait(10000);
        CHECK(waiter.writable(slot) || waiter.failed(slot));
        CHECK(!connect_done(sock));
    }));
}

int main() {
    TempDir dir, other;
    loopback_pair(dir);
    loopback_pair(other);
    auto a = Profile::load(dir.file("a")), b = Profile::load(dir.file("b"));
    auto ia = open_identity(a), ib = open_identity(b);
    for (size_t step : {1, 7, 16384}) frames(ia, ib, step);
    limits(ia, ib, open_identity(Profile::load(other.file("b"))));
    undrained(ia, ib, false);
    undrained(ia, ib, true);
    loopback(a, b);
    listening(a, b);
    refused_connect();

    Wake wake;
    Waiter waiter;
    auto slot = waiter.add(wake.socket(), true, false);
    std::thread t([&] { wake.signal(); });
    waiter.wait(10000);
    t.join();
    CHECK(waiter.readable(slot));
    wake.drain();
    waiter.wait(0);
    CHECK(!waiter.readable(slot) && !waiter.failed(slot));
}
