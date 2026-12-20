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
    Bytes small(1, 0x42), big(300000, 0x41), got;
    client.send(small.data(), small.size());
    client.send(big.data(), big.size());
    CHECK(!client.can_send());
    pump(server, client, step);
    CHECK(client.can_send());
    CHECK(server.receive(got) && got == small);
    CHECK(server.receive(got) && got == big);
    CHECK(!server.receive(got));
    for (int i = 0; i < 3; ++i) server.send(small.data(), small.size());
    pump(server, client, step);
    client.feed(nullptr, 0);
    CHECK(client.closed() && !client.can_send());
    for (int i = 0; i < 3; ++i) CHECK(client.receive(got) && got == small);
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

    Stream rotating(a, true, other.pin, b.pin, 1000), next(b, false, a.pin, {}, 1000);
    pump(rotating, next, 4096);
    CHECK(rotating.established() && rotating.remote() == b.pin);
    CHECK(throws_with("invalid frame size", [&] { next.send(over.data(), over.size()); }));
    CHECK(throws_with("invalid frame size", [&] { rotating.send(nullptr, 0); }));
}

// Keep an unsent suffix across polls, including a would-block return.
static Bytes drive(const Socket& sock, Stream& stream, const Bytes& frame) {
    auto until = soon();
    bool connected = false, sent = false;
    Byte out[1024], in[16384];
    size_t pos = 0, end = 0;
    Bytes got;
    Waiter waiter;
    while (Clock::now() < until) {
        if (stream.can_send() && !sent) {
            stream.send(frame.data(), frame.size());
            sent = true;
        }
        if (stream.receive(got)) return got;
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
    Bytes frame(50000, 0x33);
    CHECK(drive(sock, client, frame) == frame);
    server.get();
}

int main() {
    TempDir dir, other;
    loopback_pair(dir.path);
    loopback_pair(other.path);
    auto a = Profile::load(dir.path + "/a"), b = Profile::load(dir.path + "/b");
    auto ia = open_identity(a), ib = open_identity(b);
    for (size_t step : {1, 7, 16384}) frames(ia, ib, step);
    limits(ia, ib, open_identity(Profile::load(other.path + "/b")));
    loopback(a, b);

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
