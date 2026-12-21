// SPDX-License-Identifier: Apache-2.0
// Drives a Stream with TLS records that Stream and Channel never produce. The
// TLS source is compiled into this test so that a bare OpenSSL session can use
// the same profile and identity; the library needs no hook for it.
#include "peer_enroll.hpp"
#if defined(__GNUC__) && !defined(__clang__)
// Meant for headers; here the included file is a source with private types.
# pragma GCC diagnostic ignored "-Wsubobject-linkage"
#endif
#include "tls.cpp"

using namespace peer;

// The far end of a Stream: a plain TLS client with nothing on top.
struct Raw {
    Context context{SSL_CTX_new(TLS_method())};
    Session session;
    BIO *input = nullptr, *output = nullptr; // owned by session

    explicit Raw(const Identity& id, uint8_t fragment = TLSEXT_max_fragment_length_DISABLED) {
        configure(context.get(), id);
        session.reset(SSL_new(context.get()));
        CHECK(session && SSL_set_tlsext_max_fragment_length(session.get(), fragment) == 1);
        input = BIO_new(BIO_s_mem());
        output = BIO_new(BIO_s_mem());
        CHECK(input && output);
        SSL_set_bio(session.get(), input, output);
        SSL_set_connect_state(session.get());
    }
    // Everything this end has produced so far.
    Bytes take() {
        Bytes out(BIO_ctrl_pending(output));
        if (!out.empty())
            CHECK(BIO_read(output, out.data(), static_cast<int>(out.size())) == static_cast<int>(out.size()));
        return out;
    }
    void connect(Stream& server) {
        Byte buffer[16384];
        while (SSL_do_handshake(session.get()) != 1) {
            give(server);
            auto n = static_cast<int>(server.take_out(buffer, sizeof(buffer)));
            CHECK(n > 0 && BIO_write(input, buffer, n) == n);
        }
        give(server);
        CHECK(server.established());
    }
    void give(Stream& server) {
        auto bytes = take();
        for (size_t pos = 0; pos < bytes.size();) {
            auto n = std::min<size_t>(16384, bytes.size() - pos);
            server.feed(bytes.data() + pos, n);
            pos += n;
        }
    }
    void write(const Bytes& bytes) {
        CHECK(SSL_write(session.get(), bytes.data(), static_cast<int>(bytes.size())) ==
              static_cast<int>(bytes.size()));
    }
    void ask_for_new_keys() {
        CHECK(SSL_key_update(session.get(), SSL_KEY_UPDATE_REQUESTED) == 1 &&
              SSL_do_handshake(session.get()) == 1);
    }
};

static Bytes frame_header(uint64_t magic, uint64_t length) {
    Writer w;
    w.integer(magic, 4);
    w.integer(length, 4);
    return w.data;
}

constexpr size_t limit = 1000;
// The documented ceiling: the 65536 mark and one frame of 1000 bytes, which
// is two records of 22 bytes overhead and the 8-byte frame header.
constexpr size_t ceiling = 65536 + 8 + limit + 2 * 22;
constexpr size_t update_size = 27; // one KeyUpdate record, asking or answering

// Each request makes the Stream queue an answer. Nobody ever takes them. With
// frame_first a frame ahead of the requests leaves them for receive() to meet.
static void flood(const Identity& a, const Identity& b, size_t per_feed, bool frame_first) {
    Stream server(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(server);
    Byte rest[16384];
    while (server.take_out(rest, sizeof(rest))) {}
    size_t most = 0, asked = 0;
    CHECK(throws_with("too much encrypted output", [&] {
        for (; asked < 20000; asked += per_feed) {
            if (frame_first) {
                client.write(frame_header(0x52435002, 1));
                client.write({9});
            }
            for (size_t i = 0; i < per_feed; ++i) client.ask_for_new_keys();
            client.give(server);
            Bytes got;
            while (server.receive(got)) {}
            most = std::max(most, server.pending_out());
        }
    }));
    // Not refused early, and never more than one answer over the ceiling even
    // though one feed can carry hundreds of requests.
    CHECK(asked + per_feed >= ceiling / update_size);
    CHECK(most < ceiling && server.pending_out() < ceiling + update_size);
    CHECK(!server.can_send());
}

// A peer that updates its keys often is served as long as its answers are read.
static void honest_updates(const Identity& a, const Identity& b) {
    Stream server(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(server);
    Byte buffer[16384];
    Bytes got;
    for (int i = 0; i < 5000; ++i) {
        // The request and the frame behind it arrive in one feed.
        client.ask_for_new_keys();
        client.write(frame_header(0x52435002, 1));
        client.ask_for_new_keys();
        client.write({static_cast<Byte>(i)});
        client.give(server);
        CHECK(server.receive(got) && got == Bytes{static_cast<Byte>(i)} && !server.receive(got));
        while (server.take_out(buffer, sizeof(buffer))) {}
    }
    CHECK(server.can_send());
}

static void close_notify(const Identity& a, const Identity& b) {
    Stream server(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(server);
    client.write(frame_header(0x52435002, 2));
    client.write({1, 2});
    CHECK(SSL_shutdown(client.session.get()) == 0);
    client.give(server);
    Bytes got;
    CHECK(server.receive(got) && got == Bytes({1, 2}));
    CHECK(server.closed() && !server.can_send() && !server.receive(got));
    Byte byte = 0;
    server.feed(nullptr, 0);
    CHECK(throws_with("invalid encrypted input", [&] { server.feed(&byte, 1); }));
}

static void headers(const Identity& a, const Identity& b) {
    auto refused = [&](const Bytes& header, const char* text) {
        Stream server(a, true, b.pin, {}, limit);
        Raw client(b);
        client.connect(server);
        client.write(header);
        CHECK(throws_with(text, [&] { client.give(server); }));
    };
    refused(frame_header(0x52435001, 1), "unknown protocol");
    refused(frame_header(0x52435002, 0), "invalid frame length");
    refused(frame_header(0x52435002, limit + 1), "invalid frame length");

    // A header and a body split over records and feeds.
    Stream server(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(server);
    auto bytes = frame_header(0x52435002, 3);
    bytes.insert(bytes.end(), {7, 8, 9});
    Bytes got;
    for (Byte byte : bytes) {
        CHECK(!server.receive(got));
        client.write({byte});
        client.give(server);
    }
    CHECK(server.receive(got) && got == Bytes({7, 8, 9}));
}

// Bytes one frame takes once encrypted: the header's record, then the body's.
static size_t encrypted(size_t n) { return 8 + 22 + n + 22 * ((n + 16383) / 16384); }

// The largest frame sent at the last moment can_send() allows stays under the
// ceiling, and the stream then still serves its peer.
static void edge(const Identity& a, const Identity& b, size_t max_frame) {
    for (size_t target : {65535, 65536}) {
        Stream server(a, true, b.pin, {}, max_frame);
        Raw client(b);
        client.connect(server);
        Byte rest[16384];
        while (server.take_out(rest, sizeof(rest))) {}
        const Bytes frame(max_frame, 5);
        while (target - server.pending_out() > encrypted(1000) + encrypted(500))
            server.send(frame.data(), 1000);
        // Two frames that fill the rest exactly.
        server.send(frame.data(), 500);
        server.send(frame.data(), target - server.pending_out() - encrypted(0) - 22);
        CHECK(server.pending_out() == target);
        CHECK(server.can_send() == (target < 65536));
        if (!server.can_send()) {
            CHECK(throws_with("stream not ready", [&] { server.send(frame.data(), 1); }));
            continue;
        }
        server.send(frame.data(), frame.size());
        CHECK(server.pending_out() == target + encrypted(max_frame));
        CHECK(server.pending_out() < 65536 + encrypted(max_frame) && !server.can_send());
        client.write(frame_header(0x52435002, 1));
        client.write({6});
        client.give(server);
        Bytes got;
        CHECK(server.receive(got) && got == Bytes{6} && !server.receive(got));
    }
}

// Small fragments would add a record's overhead to every few hundred bytes of
// our own output and take it past the ceiling.
static void fragments(const Identity& a, const Identity& b) {
    Stream server(a, true, b.pin, {}, limit);
    Raw client(b, TLSEXT_max_fragment_length_512);
    CHECK(throws_with("unexpected fragment length", [&] { client.connect(server); }));
    CHECK(!server.established() && !server.can_send());

    // An unknown peer is reported as such whatever it negotiated.
    Stream strict(a, true, random_nonce(), {}, limit);
    Raw stranger(b, TLSEXT_max_fragment_length_512);
    CHECK(throws_with("peer key mismatch", [&] { stranger.connect(strict); }));
}

static void not_ready(const Identity& a, const Identity& b) {
    const Byte byte = 1;
    Stream fresh(a, true, b.pin, {}, limit);
    CHECK(!fresh.can_send());
    CHECK(throws_with("stream not ready", [&] { fresh.send(&byte, 1); }));

    Stream ended(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(ended);
    CHECK(ended.can_send());
    ended.feed(nullptr, 0);
    CHECK(!ended.can_send());
    CHECK(throws_with("stream not ready", [&] { ended.send(&byte, 1); }));
}

static void broken_records(const Identity& a, const Identity& b) {
    const Bytes garbage(200, 0x5a);
    Stream listening(a, true, b.pin, {}, limit), dialing(b, false, a.pin, {}, limit);
    CHECK(throws_with("TLS failure", [&] { listening.feed(garbage.data(), garbage.size()); }));
    CHECK(throws_with("TLS failure", [&] { dialing.feed(garbage.data(), garbage.size()); }));

    Stream server(a, true, b.pin, {}, limit);
    Raw client(b);
    client.connect(server);
    client.write(frame_header(0x52435002, 1));
    auto bytes = client.take();
    bytes.back() ^= 1;
    CHECK(throws_with("TLS failure", [&] { server.feed(bytes.data(), bytes.size()); }));
    CHECK(!server.can_send());
    // The alert that tells the peer why can still be written.
    CHECK(server.pending_out() && server.take_out(bytes.data(), bytes.size()));
}

// A frame that is already whole, perhaps a farewell with its reason, is handed
// out before the fault behind it is reported.
static void frame_before_fault(const Identity& a, const Identity& b) {
    for (bool tamper : {false, true}) for (bool by_feed : {false, true}) {
        Stream server(a, true, b.pin, {}, limit);
        Raw client(b);
        client.connect(server);
        client.write(frame_header(0x52435002, 2));
        client.write({3, 4});
        client.write(frame_header(0x52435001, 1));
        auto bytes = client.take();
        if (tamper) bytes.back() ^= 1;
        server.feed(bytes.data(), bytes.size());
        Bytes got;
        CHECK(server.receive(got) && got == Bytes({3, 4}));
        CHECK(!server.can_send());
        Byte byte = 0;
        auto next = [&] {
            if (by_feed) server.feed(&byte, 1); else server.receive(got);
        };
        CHECK(throws_with(tamper ? "TLS failure" : "unknown protocol", next));
        CHECK(throws_with("stream failed", next));
    }
}

int main() {
    TempDir dir;
    loopback_pair(dir);
    auto a = open_identity(Profile::load(dir.file("a"))), b = open_identity(Profile::load(dir.file("b")));
    flood(a, b, 1, false);
    flood(a, b, 600, false);
    flood(a, b, 600, true);
    honest_updates(a, b);
    close_notify(a, b);
    headers(a, b);
    edge(a, b, limit);
    edge(a, b, 40000);
    fragments(a, b);
    not_ready(a, b);
    broken_records(a, b);
    frame_before_fault(a, b);
}
