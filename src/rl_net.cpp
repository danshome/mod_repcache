// SPDX-License-Identifier: Apache-2.0
#include "rl_net.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstring>
#include <deque>
#include <exception>
#include <filesystem>
#include <thread>
#include <utility>

#include "bytes.hpp"
#include "peer.hpp"
#include "poll.hpp"
#include "profile.hpp"
#include "rl_msg.hpp"
#include "stream.hpp"

namespace rl {
namespace {

constexpr size_t key_frame = 1 + 48;    // key_offer and key_ack: type and pin
constexpr size_t read_size = 16384;      // the most Stream::feed takes at once
constexpr unsigned reads_per_turn = 16;  // then the other connections have a turn

uint64_t steady_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

uint64_t random64() {
    return rs::get_be(peer::random_id().data(), 8);
}

uint64_t failure_code(const char* text) {
    if (std::strcmp(text, "peer key mismatch") == 0) return Net::fail_pin;
    if (std::strcmp(text, "invalid peer certificate") == 0) return Net::fail_certificate;
    return Net::fail_other;
}

std::string key_message(Type type, const peer::Pin& pin) {
    std::string out;
    out.push_back(static_cast<char>(type));
    out.append(reinterpret_cast<const char*>(pin.data()), pin.size());
    return out;
}

}  // namespace

uint64_t wall_now(int64_t offset_ms) {
    const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const int64_t shifted = static_cast<int64_t>(wall) + offset_ms;
    return shifted > 0 ? static_cast<uint64_t>(shifted) : 1;
}

Now clock_now(int64_t offset_ms) { return Now{wall_now(offset_ms), steady_ms()}; }

struct Net::Impl {
    // One connection to a peer, from the first byte to the close.
    struct Conn {
        peer::Socket socket;
        std::unique_ptr<peer::Stream> stream;
        bool connecting = false;   // a dial whose TCP connection is not made yet
        bool up = false;           // the engine was told link_up for it
        bool dropping = false;     // the engine took the link down; only its last frames go out
        bool planned = false;      // dropped with cause planned: nothing more is asked for
        bool drained = false;      // dropping, and next_frame has said false
        bool eof = false;          // the socket has ended
        bool hung = false;         // reported failed while it was not being read
        bool ask = false;          // the engine said it has frames
        uint64_t started = 0, up_at = 0, close_at = 0;
        std::vector<peer::Byte> out;   // taken from the stream, not yet accepted by the socket
        size_t out_pos = 0;
        peer::Bytes held;          // a received frame the engine cannot take yet
        bool holding = false;
        std::deque<std::string> own;   // key_offer and key_ack, sent ahead of the engine's frames
        // A peer sends at most one key_offer and one key_ack on a connection,
        // so own never holds more than one of each.
        bool offer_seen = false, ack_seen = false;
    };
    // What Host::ready and Host::drop leave for the transport thread.
    struct Control {
        bool ask = false, drop = false, reconnect_now = false;
        Cause cause = Cause::none;
    };
    struct Peer {
        PeerSpec spec;
        peer::Profile profile;
        std::unique_ptr<peer::Instance> instance;
        bool listens = false;
        peer::Socket listener;
        std::string remote_ip;
        uint64_t listener_rest_until = 0;
        std::unique_ptr<Conn> conn;
        std::unique_ptr<Conn> next;    // accepted while conn was still open
        uint64_t next_since = 0;
        unsigned attempt = 0;
        uint64_t next_dial = 0;
        bool reconnect_now = false;
        Control control;               // under control_mutex
        // Waiter slots of this turn.
        size_t listen_slot = SIZE_MAX, conn_slot = SIZE_MAX;
        bool want_read = false;
    };

    Timing timing;
    size_t frame_limit;
    uint64_t rotate_after_s;
    Sink& sink;
    int64_t wall_offset_ms;
    std::vector<Peer> peers;
    peer::Wake wake;
    std::mutex control_mutex;
    Engine* engine = nullptr;
    std::mutex* engine_mutex = nullptr;
    std::thread thread;
    std::atomic<std::thread::id> loop_id{};
    std::atomic<bool> stopping{false};
    bool started = false;
    std::function<void(uint16_t)> empty_hook;

    Impl(const Timing& t, size_t limit, uint64_t rotate, Sink& s, int64_t offset)
        : timing(t), frame_limit(limit), rotate_after_s(rotate), sink(s), wall_offset_ms(offset) {}

    uint64_t handshake_ms() const { return 4 * uint64_t{timing.peer_wait}; }

    Now now() const { return clock_now(wall_offset_ms); }

    void line(const char* label, const Peer& p, const Counter* fields = nullptr, size_t count = 0) {
        sink.line(label, p.spec.node, 0, fields, count);
    }
    void line(const char* label, const Peer& p, const char* name, uint64_t value) {
        const Counter c{name, value};
        sink.line(label, p.spec.node, 0, &c, 1);
    }

    Peer* find(uint16_t node) {
        for (Peer& p : peers)
            if (p.spec.node == node) return &p;
        return nullptr;
    }

    void signal() {
        if (std::this_thread::get_id() != loop_id.load()) wake.signal();
    }

    // The connection is to close: nothing more is taken from it, only the
    // engine's last frames go out, and with `planned` not even those; it is
    // closed by peer_wait at the latest.
    void shut(Conn& conn, bool planned) {
        conn.dropping = true;
        conn.planned = planned;
        conn.close_at = steady_ms() + timing.peer_wait;
        conn.holding = false;
        conn.held.clear();
        conn.own.clear();
    }

    // Moves what Host::drop and Host::ready left for this peer onto its connection.
    void apply_control(Peer& p) {
        Control c;
        {
            std::lock_guard<std::mutex> lock(control_mutex);
            c = p.control;
            p.control.ask = false;
            p.control.drop = false;
            p.control.reconnect_now = false;
        }
        if (p.conn && p.conn->up && c.ask) p.conn->ask = true;
        if (!c.drop) return;
        if (c.reconnect_now) p.reconnect_now = true;
        if (p.conn && p.conn->up) {
            if (!p.conn->dropping) shut(*p.conn, c.cause == Cause::planned);
        } else if (!p.listens && p.reconnect_now) {
            // No connection is open: the next attempt is made at once.
            p.next_dial = std::min(p.next_dial, steady_ms());
        }
    }

    // ----- Connections

    void schedule_after_failure(Peer& p, bool was_up, uint64_t up_at) {
        const uint64_t t = steady_ms();
        if (p.listens) {
            p.reconnect_now = false;
            return;
        }
        if (p.reconnect_now) {
            p.reconnect_now = false;
            p.next_dial = t;
            return;
        }
        if (was_up && t - up_at >= timing.backoff_max) p.attempt = 0;
        p.next_dial = t + backoff_ms(p.attempt, timing, random64());
        if (p.attempt < 64) ++p.attempt;
    }

    // Ends the connection. reason is a fail_* code for one that was never
    // up, 0 for one the engine dropped or that was lost after link_up.
    void finish(Peer& p, uint64_t reason) {
        Conn& c = *p.conn;
        const bool was_up = c.up;
        const uint64_t up_at = c.up_at;
        // A link the engine dropped is down for it already, and is not reported again.
        const bool lost = was_up && !c.dropping;
        if (was_up) line("disconnected", p, "lost", lost ? 1 : 0);
        if (lost) {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            engine->link_down(p.spec.node, Cause::lost, now());
        } else if (!was_up) {
            line("handshake_failed", p, "reason", reason);
            if (reason == fail_pin || reason == fail_certificate) {
                std::lock_guard<std::mutex> lock(*engine_mutex);
                engine->link_down(p.spec.node, Cause::pin, now());
            }
        }
        // Whatever the engine left for the connection that ended is spent,
        // except a request to reconnect at once.
        {
            std::lock_guard<std::mutex> lock(control_mutex);
            if (p.control.drop && p.control.reconnect_now) p.reconnect_now = true;
            p.control.drop = false;
            p.control.reconnect_now = false;
        }
        p.conn.reset();
        schedule_after_failure(p, was_up, up_at);
        // A connection accepted meanwhile takes its place now that it is closed.
        if (p.next) {
            p.conn = std::move(p.next);
            begin_tls(p);
        }
    }

    void begin_tls(Peer& p) {
        Conn& c = *p.conn;
        c.started = steady_ms();
        try {
            // Opened for each handshake, and released by the stream once it is done.
            const peer::Identity id = peer::Identity::open(p.profile.directory, peer::hex(p.profile.key_name));
            c.stream = std::make_unique<peer::Stream>(id, p.listens, p.profile.remote_pin, p.profile.remote_next,
                                                      frame_limit);
        } catch (const peer::Error&) {
            finish(p, fail_other);
        }
    }

    void dial(Peer& p) {
        line("dial", p, "attempt", p.attempt);
        auto c = std::make_unique<Conn>();
        c->started = steady_ms();
        try {
            c->socket = peer::connect_start(peer::Address(p.profile.local), peer::Address(p.profile.remote));
        } catch (const peer::Error&) {
            line("handshake_failed", p, "reason", fail_connect);
            schedule_after_failure(p, false, 0);
            return;
        }
        c->connecting = true;
        p.conn = std::move(c);
    }

    void accept(Peer& p) {
        for (;;) {
            peer::Socket s;
            std::string ip;
            bool got = false;
            try {
                got = peer::accept_now(p.listener, s, &ip);
            } catch (const peer::Error&) {
                // A shortage of this process: the listener stays readable, so rest.
                line("net_error", p);
                p.listener_rest_until = steady_ms() + timing.accept_rest;
                return;
            }
            if (!got) return;
            if (ip != p.remote_ip) {
                line("address_refused", p);
                continue;
            }
            auto c = std::make_unique<Conn>();
            c->socket = std::move(s);
            if (!p.conn) {
                p.conn = std::move(c);
                begin_tls(p);
            } else {
                // Replaces the open connection only once that one has ended.
                p.next = std::move(c);
                p.next_since = steady_ms();
            }
        }
    }

    // ----- Key rotation (messages 72 and 73)

    void reload(Peer& p) {
        try {
            p.profile = peer::Profile::load(p.profile.directory);
        } catch (const peer::Error&) {
        }
    }

    bool due(const peer::Profile& pr) const {
        const uint64_t t = peer::utc();
        return pr.created <= t && t - pr.created >= rotate_after_s;
    }

    void stage(Peer& p) {
        peer::Profile& pr = p.profile;
        const peer::Pin name = peer::random_nonce();
        const peer::Identity id = peer::Identity::create(pr.directory, peer::hex(name));
        pr.staged_name = name;
        pr.staged_pin = id.pin;
        try {
            pr.save();
        } catch (...) {
            // A directory sync error may come after the rename. Only remove a
            // new key that no saved record names.
            reload(p);
            if (p.profile.key_name != name && p.profile.staged_name != name) {
                try { peer::Identity::remove(pr.directory, peer::hex(name)); } catch (const peer::Error&) {}
            }
            throw;
        }
        line("key_staged", p);
    }

    // On an established connection, in order; each step is saved before the
    // next message leaves.
    void rotation_on_connect(Peer& p) {
        Conn& c = *p.conn;
        peer::Profile& pr = p.profile;
        try {
            if (pr.remote_next != peer::Pin{} && c.stream->remote() == pr.remote_next) {
                pr.remote_pin = pr.remote_next;
                pr.remote_next = {};
                pr.save();
                line("peer_key_current", p);
            }
            if (pr.retired != peer::Pin{}) {
                peer::Identity::remove(pr.directory, peer::hex(pr.retired));
                pr.retired = {};
                pr.save();
                line("key_retired", p);
            }
            if (pr.staged_pin == peer::Pin{} && pr.retired == peer::Pin{} && due(pr)) stage(p);
            if (pr.staged_pin != peer::Pin{}) {
                c.own.push_back(key_message(Type::key_offer, pr.staged_pin));
                line("key_offered", p);
            }
        } catch (const peer::Error&) {
            // Nothing half done is used: the saved record is the truth.
            reload(p);
            line("net_error", p);
        }
    }

    void conflict(Peer& p) {
        line("rotation_conflict", p);
        {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            engine->link_down(p.spec.node, Cause::rotation_conflict, now());
        }
        // The link is down for the engine already; close without another report.
        shut(*p.conn, true);
    }

    void on_key(Peer& p, const peer::Bytes& frame) {
        peer::Pin pin{};
        std::memcpy(pin.data(), frame.data() + 1, pin.size());
        peer::Profile& pr = p.profile;
        Conn& c = *p.conn;
        if (frame[0] == static_cast<peer::Byte>(Type::key_offer)) {
            if (c.offer_seen) return conflict(p);
            c.offer_seen = true;
            if (pin == peer::Pin{} || pin == pr.local_pin || pin == pr.remote_pin || pin == pr.staged_pin ||
                (pr.remote_next != peer::Pin{} && pr.remote_next != pin))
                return conflict(p);
            if (pr.remote_next == peer::Pin{}) {
                pr.remote_next = pin;
                try {
                    pr.save();
                } catch (...) {
                    reload(p);
                    throw;
                }
            }
            c.own.push_back(key_message(Type::key_ack, pin));
            line("key_received", p);
            return;
        }
        if (c.ack_seen) return conflict(p);
        c.ack_seen = true;
        if (pr.staged_pin == peer::Pin{} || pin != pr.staged_pin) return conflict(p);
        try {
            const peer::Identity check = peer::Identity::open(pr.directory, peer::hex(pr.staged_name));
            peer::require(check.pin == pr.staged_pin, "missing successor");
            pr.retired = pr.key_name;
            pr.key_name = pr.staged_name;
            pr.local_pin = pr.staged_pin;
            pr.created = peer::utc();
            pr.staged_name = pr.staged_pin = {};
            pr.save();
        } catch (...) {
            reload(p);
            throw;
        }
        line("key_current", p);
        {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            engine->request_rehandshake(p.spec.node, 2, now());
        }
        apply_control(p);
    }

    // ----- One connection's turn

    void established(Peer& p) {
        Conn& c = *p.conn;
        c.up = true;
        c.up_at = steady_ms();
        line("connected", p, "listening", p.listens ? 1 : 0);
        {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            engine->link_up(p.spec.node, now());
        }
        c.ask = true;
        apply_control(p);
        if (!c.dropping) rotation_on_connect(p);
    }

    bool can_receive(const Peer& p) {
        std::lock_guard<std::mutex> lock(*engine_mutex);
        return engine->can_receive(p.spec.node);
    }

    // Hands the engine every complete frame while it takes them; a frame it
    // cannot take yet is held until it can.
    void deliver(Peer& p) {
        Conn& c = *p.conn;
        while (c.up && !c.dropping) {
            if (!c.holding) {
                if (!c.stream->receive(c.held)) return;
                c.holding = true;
            }
            const peer::Bytes& f = c.held;
            if (!f.empty() && (f[0] == static_cast<peer::Byte>(Type::key_offer) ||
                               f[0] == static_cast<peer::Byte>(Type::key_ack)) && f.size() == key_frame) {
                c.holding = false;
                on_key(p, f);
                continue;
            }
            bool taken = false;
            {
                std::lock_guard<std::mutex> lock(*engine_mutex);
                if (engine->can_receive(p.spec.node)) {
                    engine->received(p.spec.node, f.data(), f.size(), now());
                    taken = true;
                }
            }
            if (!taken) return;
            c.holding = false;
            c.held.clear();
            apply_control(p);
        }
    }

    void read_in(Peer& p) {
        Conn& c = *p.conn;
        peer::Byte buffer[read_size];
        for (unsigned i = 0; i < reads_per_turn && !c.eof && !c.dropping; ++i) {
            if (c.up && (c.holding || !can_receive(p))) return;
            // The peer ended the TLS session: what came before it is all there is.
            if (c.stream->closed()) {
                c.eof = true;
                return;
            }
            const long n = peer::recv_now(c.socket, buffer, sizeof(buffer));
            if (n == 0) return;
            if (n < 0) {
                c.eof = true;
                c.stream->feed(nullptr, 0);
            } else {
                c.stream->feed(buffer, static_cast<size_t>(n));
            }
            if (!c.up && c.stream->established()) established(p);
            if (c.up) deliver(p);
        }
    }

    void send_out(Peer& p) {
        Conn& c = *p.conn;
        if (!c.up || c.planned) return;
        while (c.stream->can_send()) {
            if (!c.dropping && !c.own.empty()) {
                const std::string& m = c.own.front();
                c.stream->send(reinterpret_cast<const peer::Byte*>(m.data()), m.size());
                c.own.pop_front();
                continue;
            }
            if (c.dropping ? c.drained : !c.ask) return;
            std::string frame;
            bool got = false;
            {
                std::lock_guard<std::mutex> lock(*engine_mutex);
                got = engine->next_frame(p.spec.node, frame, now());
            }
            if (!got) {
                if (empty_hook) empty_hook(p.spec.node);
                // Cleared before what Host::ready left is applied: a ready
                // that came after next_frame said false asks again.
                if (c.dropping) c.drained = true;
                else c.ask = false;
                apply_control(p);
                continue;
            }
            apply_control(p);
            if (c.planned) return;
            if (!frame.empty()) c.stream->send(reinterpret_cast<const peer::Byte*>(frame.data()), frame.size());
        }
    }

    // True when nothing taken from the stream is left to write.
    bool flush(Peer& p) {
        Conn& c = *p.conn;
        if (!c.stream) return true;
        for (;;) {
            if (c.out_pos == c.out.size()) {
                if (c.stream->pending_out() == 0) {
                    c.out.clear();
                    c.out_pos = 0;
                    return true;
                }
                c.out.resize(65536);
                c.out.resize(c.stream->take_out(c.out.data(), c.out.size()));
                c.out_pos = 0;
                if (c.out.empty()) return true;
            }
            const long n = peer::send_now(c.socket, c.out.data() + c.out_pos, c.out.size() - c.out_pos);
            if (n < 0) throw peer::Error("peer connection lost");
            if (n == 0) return false;
            c.out_pos += static_cast<size_t>(n);
        }
    }

    // One turn of a connection. readable, failed and writable are what the
    // Waiter reported for its socket.
    void serve(Peer& p, bool readable, bool failed, bool writable) {
        Conn& c = *p.conn;
        const uint64_t t = steady_ms();
        if (c.connecting) {
            if (!writable && !failed) {
                if (t - c.started >= handshake_ms()) finish(p, fail_timeout);
                return;
            }
            try {
                if (!peer::connect_done(c.socket)) return;
            } catch (const peer::Error&) {
                finish(p, fail_connect);
                return;
            }
            c.connecting = false;
            begin_tls(p);
            if (p.conn.get() != &c) return;
        }
        try {
            if (failed && !p.want_read) c.hung = true;
            if ((readable || failed) && p.want_read) read_in(p);
            if (c.up && !c.dropping) deliver(p);
            send_out(p);
            const bool empty = flush(p);
            // A stream that faulted behind the frame held here is given up
            // once its last output, such as an alert, is written. A closed
            // one ends as an end of stream, below.
            if (c.up && !c.dropping && c.holding && c.stream->failed() && !c.stream->closed() && empty)
                throw peer::Error("stream failed");
            if (c.dropping) {
                if (((c.planned || c.drained) && empty) || t >= c.close_at) finish(p, 0);
                return;
            }
            if (!c.up) {
                if (c.eof) finish(p, fail_closed);
                else if (t - c.started >= handshake_ms()) finish(p, fail_timeout);
                return;
            }
            // The end of a stream is a loss once every frame before it is handed over.
            if (c.eof && (!c.holding || !can_receive(p))) finish(p, 0);
        } catch (const peer::Error& e) {
            if (p.conn.get() != &c) return;
            finish(p, c.up ? 0 : failure_code(e.what()));
        }
    }

    // ----- The thread

    void turn() {
        Now n = now();
        uint64_t deadline = 0;
        {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            deadline = engine->next_deadline();
            if (n.mono_ms >= deadline) {
                engine->tick(n);
                deadline = engine->next_deadline();
            }
        }
        for (Peer& p : peers) apply_control(p);
        const uint64_t t = steady_ms();
        for (Peer& p : peers) {
            if (!p.listens && !p.conn && t >= p.next_dial) dial(p);
            if (p.next && t - p.next_since >= handshake_ms()) p.next.reset();
        }

        peer::Waiter waiter;
        const size_t wake_slot = waiter.add(wake.socket(), true, false);
        uint64_t until = deadline;
        bool busy = false;
        for (Peer& p : peers) {
            p.listen_slot = p.conn_slot = SIZE_MAX;
            p.want_read = false;
            if (p.listens) {
                if (t >= p.listener_rest_until) p.listen_slot = waiter.add(p.listener, true, false);
                else until = std::min(until, p.listener_rest_until);
            } else if (!p.conn) {
                until = std::min(until, p.next_dial);
            }
            if (p.next) until = std::min(until, p.next_since + handshake_ms());
            if (!p.conn) continue;
            Conn& c = *p.conn;
            const bool reading = !c.connecting && !c.eof && !c.dropping &&
                                 (!c.up || (!c.holding && can_receive(p)));
            const bool writing = c.connecting || c.out_pos < c.out.size() ||
                                 (c.stream && c.stream->pending_out() > 0);
            p.want_read = reading;
            if (reading || writing || !c.hung) p.conn_slot = waiter.add(c.socket, reading, writing);
            if (!c.up) until = std::min(until, c.started + handshake_ms());
            if (c.dropping) until = std::min(until, c.close_at);
            if (c.up && c.holding && !c.dropping && can_receive(p)) busy = true;
            if (c.eof && !c.dropping) busy = true;
            // Work that no socket event announces: a ready raised inside tick,
            // or frames left when the output stopped at the stream's mark and
            // the socket then took everything.
            if (c.up && !c.planned && c.stream->can_send() &&
                (c.dropping ? !c.drained : (c.ask || !c.own.empty())))
                busy = true;
        }
        const uint64_t at = steady_ms();
        int timeout = 0;
        if (!busy) {
            const uint64_t wait = until > at ? until - at : 1;
            timeout = static_cast<int>(std::min<uint64_t>(wait, std::min<uint64_t>(timing.poll_max, INT_MAX)));
        }
        waiter.wait(timeout);
        if (waiter.readable(wake_slot) || waiter.failed(wake_slot)) wake.drain();
        if (stopping) return;
        for (Peer& p : peers)
            if (p.listen_slot != SIZE_MAX && (waiter.readable(p.listen_slot) || waiter.failed(p.listen_slot)))
                accept(p);
        for (Peer& p : peers) {
            if (!p.conn) continue;
            const size_t s = p.conn_slot;
            const bool readable = s != SIZE_MAX && waiter.readable(s);
            const bool failed = s != SIZE_MAX && waiter.failed(s);
            const bool writable = s != SIZE_MAX && waiter.writable(s);
            serve(p, readable, failed, writable);
        }
    }

    void loop() {
        loop_id.store(std::this_thread::get_id());
        while (!stopping) {
            try {
                turn();
            } catch (const std::exception&) {
                // An error of this process rather than of one connection, such
                // as a failed poll: say so, and go on after a pause.
                if (!peers.empty()) line("net_error", peers.front());
                std::this_thread::sleep_for(std::chrono::milliseconds(timing.error_pause));
            }
        }
        for (Peer& p : peers) {
            p.next.reset();
            p.conn.reset();
        }
    }
};

Net::Net(std::vector<PeerSpec> specs, const Timing& timing, size_t frame_limit, uint64_t rotate_after_s, Sink& sink)
    : Net(std::move(specs), timing, frame_limit, rotate_after_s, sink, 0) {}

Net::Net(std::vector<PeerSpec> specs, const Timing& timing, size_t frame_limit, uint64_t rotate_after_s, Sink& sink,
         int64_t wall_offset_ms)
    : impl_(std::make_unique<Impl>(timing, frame_limit, rotate_after_s, sink, wall_offset_ms)) {
    peer::require(frame_limit > 0 && frame_limit <= UINT32_MAX, "invalid frame size");
    for (size_t i = 0; i < specs.size(); ++i) {
        for (size_t j = 0; j < i; ++j) {
            peer::require(specs[i].node != specs[j].node, "two peers name one node");
            const auto a = std::filesystem::path(specs[i].enrollment).lexically_normal();
            const auto b = std::filesystem::path(specs[j].enrollment).lexically_normal();
            peer::require(a != b, "two peers name one enrollment");
        }
    }
    impl_->peers.resize(specs.size());
    for (size_t i = 0; i < specs.size(); ++i) {
        Impl::Peer& p = impl_->peers[i];
        p.spec = specs[i];
        p.profile = peer::Profile::load(p.spec.enrollment);
        p.instance = std::make_unique<peer::Instance>(p.spec.enrollment);
        p.listens = p.profile.primary;
        p.remote_ip = peer::Address(p.profile.remote).ip;
        if (p.listens) p.listener = peer::Socket::listen_on(peer::Address(p.profile.local));
    }
}

Net::~Net() { stop(); }

void Net::start(Engine& engine, std::mutex& engine_mutex) {
    Impl& n = *impl_;
    peer::require(!n.started, "transport already started");
    n.started = true;
    n.engine = &engine;
    n.engine_mutex = &engine_mutex;
    const uint64_t t = steady_ms();
    for (Impl::Peer& p : n.peers) p.next_dial = t;
    n.thread = std::thread([&n] { n.loop(); });
}

void Net::stop() {
    Impl& n = *impl_;
    if (!n.thread.joinable()) return;
    n.stopping = true;
    n.wake.signal();
    n.thread.join();
}

void Net::ready(uint16_t peer) {
    Impl& n = *impl_;
    Impl::Peer* p = n.find(peer);
    if (!p) return;
    {
        std::lock_guard<std::mutex> lock(n.control_mutex);
        p->control.ask = true;
    }
    n.signal();
}

void Net::drop(uint16_t peer, Cause cause, bool reconnect_now) {
    Impl& n = *impl_;
    Impl::Peer* p = n.find(peer);
    if (!p) return;
    {
        std::lock_guard<std::mutex> lock(n.control_mutex);
        p->control.drop = true;
        p->control.cause = cause;
        p->control.reconnect_now = p->control.reconnect_now || reconnect_now;
    }
    n.signal();
}

void Net::wake() { impl_->wake.signal(); }

Now Net::now() const { return impl_->now(); }

void Net::set_empty_hook(std::function<void(uint16_t)> hook) {
    peer::require(!impl_->started, "transport already started");
    impl_->empty_hook = std::move(hook);
}

}  // namespace rl
