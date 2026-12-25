// SPDX-License-Identifier: Apache-2.0
#include "rl_net.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <filesystem>
#include <system_error>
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

// Why an error of the stream or the socket ended a connection that was up:
// what Stream and flush throw, by their text.
uint64_t end_code(const char* text) {
    if (std::strcmp(text, "peer connection lost") == 0) return Net::end_socket;
    if (std::strcmp(text, "unknown protocol") == 0 || std::strcmp(text, "invalid frame length") == 0 ||
        std::strcmp(text, "invalid frame size") == 0)
        return Net::end_framing;
    return Net::end_tls;
}

// Which part of connect_start failed, for the handshake_failed line of a
// dial: 1 the bind to the pair's local address, 2 the connect, 3 anything
// else, such as an address that does not parse.
uint64_t dial_error(const char* text) {
    if (std::strcmp(text, "cannot bind outgoing interface") == 0) return 1;
    if (std::strcmp(text, "peer connect failed") == 0) return 2;
    return 3;
}

// The steps of a key rotation, for rotation_failed.
enum : uint64_t { step_promote = 1, step_retire = 2, step_stage = 3, step_offer = 4, step_received = 5,
                  step_current = 6 };

// An error that ends a connection that was up, with its reason for the
// disconnected line.
struct Ended : peer::Error {
    uint64_t reason;
    Ended(const char* what, uint64_t why) : peer::Error(what), reason(why) {}
};

std::string key_message(Type type, const peer::Pin& pin) {
    std::string out;
    out.push_back(static_cast<char>(type));
    out.append(reinterpret_cast<const char*>(pin.data()), pin.size());
    return out;
}

}  // namespace

// The system error code an exception carries (a std::system_error or a
// peer::SystemError), for net_error and rotation_failed; 0 when none.
uint64_t error_code(const std::exception& e) noexcept {
    if (const auto* s = dynamic_cast<const std::system_error*>(&e)) return static_cast<uint64_t>(s->code().value());
    if (const auto* s = dynamic_cast<const peer::SystemError*>(&e)) return s->code;
    return 0;
}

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
        // steady_ms at which rotation_on_connect runs again on this
        // connection, after a step whose save failed; 0 for none.
        uint64_t rotation_retry_at = 0;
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
        // A rotation step failed and its record could not be read back:
        // nothing more of the rotation is done for this peer until restart.
        bool rotation_stopped = false;
        // A key a failed stage made and could not remove: removed before the
        // next attempt makes another, so retries leave at most one behind.
        peer::Pin leftover_key{};
        // The step (promote or retire) whose save threw, 0 for none: the
        // record read back may already hold its change, but not durably. The
        // retry saves it first, and a failure of that save is that step's.
        uint64_t save_owed = 0;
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
    // The peer whose work the turn is doing, for a net_error the loop catches.
    const Peer* current = nullptr;
    // The test seam (tests/rl_test_access.hpp), set before start: the next
    // save_faults rotation saves fail, before the record is written or, with
    // save_fault_after, after it. saves counts the saves that returned. The
    // next reload_faults reads of the record after a failed step fail, so
    // that the rotation stops for the peer; the next remove_faults removals
    // of a leftover key fail. rotation_runs counts the passes of
    // rotation_on_connect.
    unsigned save_faults = 0, reload_faults = 0, remove_faults = 0;
    bool save_fault_after = false;
    std::atomic<unsigned> saves{0}, rotation_runs{0};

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
    // A net_error line: one of Net::error_*, and the system error code or 0.
    void error_line(uint64_t reason, uint64_t error, uint16_t peer = 0) const noexcept {
        const Counter fields[] = {{"reason", reason}, {"error", error}};
        sink.line("net_error", peer, 0, fields, 2);
    }

    Peer* find(uint16_t node) {
        for (Peer& p : peers)
            if (p.spec.node == node) return &p;
        return nullptr;
    }

    // Sends the wake signal; throws peer::Error when it cannot be sent. The
    // test seam (Net::wake_faults_) makes it fail.
    void raise() {
        unsigned left = wake_faults_.load();
        while (left > 0 && !wake_faults_.compare_exchange_weak(left, left - 1)) {
        }
        if (left > 0) throw peer::Error("wake failed");
        wake.signal();
    }

    // The signal of Host::ready and Host::drop, made inside engine calls: a
    // failure is written, not thrown, so that a change already made is not
    // reported as failed. The thread takes the work within poll_max anyway.
    void signal() noexcept {
        if (std::this_thread::get_id() == loop_id.load()) return;
        try {
            raise();
        } catch (const std::exception& e) {
            error_line(error_wake, error_code(e));
        }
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
    // up; for one that was, an end_* code, end_none when the engine dropped
    // it or it ended without an error.
    void finish(Peer& p, uint64_t reason) {
        Conn& c = *p.conn;
        const bool was_up = c.up;
        const uint64_t up_at = c.up_at;
        // A link the engine dropped is down for it already, and is not reported again.
        const bool lost = was_up && !c.dropping;
        // What OpenSSL says of a TLS error that ended it; 0 when nothing.
        const uint64_t tls = peer::take_tls_error();
        if (was_up) {
            const Counter fields[] = {{"lost", lost ? 1u : 0u}, {"reason", reason}, {"tls", tls}};
            line("disconnected", p, fields, 3);
        }
        if (lost) {
            std::lock_guard<std::mutex> lock(*engine_mutex);
            engine->link_down(p.spec.node, Cause::lost, now());
        } else if (!was_up) {
            const Counter fields[] = {{"reason", reason}, {"tls", tls}};
            line("handshake_failed", p, fields, 2);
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

    // Any error ends the connection here, so that none is kept without a
    // stream.
    void begin_tls(Peer& p) {
        Conn& c = *p.conn;
        c.started = steady_ms();
        peer::take_tls_error();   // what an earlier connection left
        uint64_t failure = fail_identity;
        try {
            // Opened for each handshake, and released by the stream once it is done.
            const peer::Identity id = peer::Identity::open(p.profile.directory, peer::hex(p.profile.key_name));
            failure = fail_other;
            c.stream = std::make_unique<peer::Stream>(id, p.listens, p.profile.remote_pin, p.profile.remote_next,
                                                      frame_limit);
        } catch (const std::exception&) {
            finish(p, failure);
        }
    }

    void dial(Peer& p) {
        line("dial", p, "attempt", p.attempt);
        auto c = std::make_unique<Conn>();
        c->started = steady_ms();
        try {
            c->socket = peer::connect_start(peer::Address(p.profile.local), peer::Address(p.profile.remote));
        } catch (const std::exception& e) {
            const Counter fields[] = {{"reason", fail_connect}, {"tls", 0}, {"error", dial_error(e.what())}};
            line("handshake_failed", p, fields, 3);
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
            } catch (const peer::Error& e) {
                // A shortage of this process: the listener stays readable, so rest.
                error_line(error_accept, error_code(e), p.spec.node);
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

    // Saves the peer's record. The test seam may make it throw, before the
    // record is written or after.
    void save(Peer& p) {
        if (save_faults > 0 && !save_fault_after) {
            --save_faults;
            throw peer::Error("rotation save failed");
        }
        p.profile.save();
        if (save_faults > 0) {
            --save_faults;
            throw peer::Error("rotation save failed");
        }
        ++saves;
    }

    // A step of the rotation failed. Nothing half done is used: the saved
    // record is the truth, and is read back. When it cannot be, what this
    // process holds may differ from it, so the rotation stops for this peer
    // until the process restarts; the keys in use stay as they are. error is
    // the failing call's system code, 0 when it had none.
    void rotation_failed(Peer& p, uint64_t step, uint64_t error) {
        try {
            if (reload_faults > 0) {
                --reload_faults;
                throw peer::Error("rotation reload failed");
            }
            p.profile = peer::Profile::load(p.profile.directory);
        } catch (const std::exception&) {
            p.rotation_stopped = true;
        }
        const Counter fields[] = {{"step", step}, {"stopped", p.rotation_stopped ? 1u : 0u}, {"error", error}};
        line("rotation_failed", p, fields, 3);
    }

    bool due(const peer::Profile& pr) const {
        const uint64_t t = peer::utc();
        return pr.created <= t && t - pr.created >= rotate_after_s;
    }

    // Removes the key a failed stage left (leftover_key), if any. False, with
    // key_remove_failed written and the system code in error, while it stays
    // on the disk.
    bool remove_leftover(Peer& p, uint64_t& error) {
        if (p.leftover_key == peer::Pin{}) return true;
        try {
            if (remove_faults > 0) {
                --remove_faults;
                throw peer::Error("leftover removal failed");
            }
            peer::Identity::remove(p.profile.directory, peer::hex(p.leftover_key));
            p.leftover_key = {};
            return true;
        } catch (const std::exception& e) {
            error = error_code(e);
            line("key_remove_failed", p);
            return false;
        }
    }

    // Makes and saves a new local key. False, the failure handled, when it
    // could not be. While a leftover key cannot be removed no new key is made,
    // and each attempt writes rotation_failed step 3 as well.
    bool stage(Peer& p) {
        uint64_t error = 0;
        if (!remove_leftover(p, error)) {
            rotation_failed(p, step_stage, error);
            return false;
        }
        const peer::Pin name = peer::random_nonce();
        try {
            const peer::Identity id = peer::Identity::create(p.profile.directory, peer::hex(name));
            p.profile.staged_name = name;
            p.profile.staged_pin = id.pin;
            save(p);
        } catch (const std::exception& e) {
            rotation_failed(p, step_stage, error_code(e));
            // A directory sync error may come after the rename. Only remove a
            // new key that the record read back does not name.
            if (!p.rotation_stopped && p.profile.key_name != name && p.profile.staged_name != name) {
                p.leftover_key = name;
                remove_leftover(p, error);   // or before the next attempt
            }
            return false;
        }
        line("key_staged", p);
        return true;
    }

    // On an established connection, in order; each step is saved before the
    // next message leaves. A step whose save fails leaves the connection up
    // and is tried again on it rotation_retry later (turn), unless the
    // rotation stopped for this peer.
    void rotation_on_connect(Peer& p) {
        ++rotation_runs;
        Conn& c = *p.conn;
        c.rotation_retry_at = 0;
        if (p.rotation_stopped) return;
        peer::Profile& pr = p.profile;
        uint64_t step = step_promote;
        bool saving = false;   // the throw, if any, came from a save
        const auto save_step = [&] {
            saving = true;
            save(p);
            saving = false;
        };
        try {
            // A promote or retire whose save threw: what the record read back
            // holds is saved again first, durably, as that step.
            if (p.save_owed != 0) {
                step = p.save_owed;
                save_step();
                p.save_owed = 0;
                step = step_promote;
            }
            if (pr.remote_next != peer::Pin{} && c.stream->remote() == pr.remote_next) {
                pr.remote_pin = pr.remote_next;
                pr.remote_next = {};
                save_step();
                line("peer_key_current", p);
            }
            step = step_retire;
            if (pr.retired != peer::Pin{}) {
                peer::Identity::remove(pr.directory, peer::hex(pr.retired));
                pr.retired = {};
                save_step();
                line("key_retired", p);
            }
            bool staged_now = false;
            if (pr.staged_pin == peer::Pin{} && pr.retired == peer::Pin{} && due(pr)) {
                if (!stage(p)) return retry_rotation(c, p);
                staged_now = true;
            }
            step = step_offer;
            if (pr.staged_pin != peer::Pin{}) {
                // A staged key read back after a failed save may not be on the
                // disk yet: it is offered only after a save that returned.
                if (!staged_now) save(p);
                c.own.push_back(key_message(Type::key_offer, pr.staged_pin));
                line("key_offered", p);
            }
        } catch (const std::exception& e) {
            if (saving && (step == step_promote || step == step_retire)) p.save_owed = step;
            rotation_failed(p, step, error_code(e));
            retry_rotation(c, p);
        }
    }

    void retry_rotation(Conn& c, const Peer& p) {
        if (!p.rotation_stopped) c.rotation_retry_at = steady_ms() + timing.rotation_retry;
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

    // A key_offer or key_ack. A save that fails ends the connection, with
    // reason rotation_save; the peer offers again on the next one. Once the
    // rotation has stopped for this peer both are passed over: nothing is
    // saved or answered.
    void on_key(Peer& p, const peer::Bytes& frame) {
        if (p.rotation_stopped) return;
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
            // Saved every time, also when the record read back names the key
            // already: a save that failed after its rename may not be on the
            // disk. The key_ack follows only a save that returned.
            pr.remote_next = pin;
            try {
                save(p);
            } catch (const std::exception& e) {
                rotation_failed(p, step_received, error_code(e));
                throw Ended("rotation save failed", end_rotation_save);
            }
            c.own.push_back(key_message(Type::key_ack, pin));
            line("key_received", p);
            return;
        }
        if (c.ack_seen) return conflict(p);
        c.ack_seen = true;
        if (pr.staged_pin == peer::Pin{} || pin != pr.staged_pin) return conflict(p);
        uint64_t reason = end_identity;
        try {
            const peer::Identity check = peer::Identity::open(pr.directory, peer::hex(pr.staged_name));
            peer::require(check.pin == pr.staged_pin, "missing successor");
            reason = end_rotation_save;
            pr.retired = pr.key_name;
            pr.key_name = pr.staged_name;
            pr.local_pin = pr.staged_pin;
            pr.created = peer::utc();
            pr.staged_name = pr.staged_pin = {};
            save(p);
        } catch (const std::exception& e) {
            rotation_failed(p, step_current, error_code(e));
            throw Ended("rotation failed", reason);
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
        peer::take_tls_error();   // only this connection's errors count below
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
        } catch (const Ended& e) {
            if (p.conn.get() != &c) return;
            finish(p, c.up ? e.reason : fail_other);
        } catch (const peer::Error& e) {
            if (p.conn.get() != &c) return;
            finish(p, c.up ? end_code(e.what()) : failure_code(e.what()));
        } catch (const std::exception&) {
            // Such as bad_alloc: this connection ends, the others go on.
            if (p.conn.get() != &c) return;
            finish(p, c.up ? uint64_t{end_other} : uint64_t{fail_other});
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
        const uint64_t t = steady_ms();
        for (Peer& p : peers) {
            current = &p;
            apply_control(p);
            if (!p.listens && !p.conn && t >= p.next_dial) dial(p);
            // Set only on a connection that is up (rotation_on_connect).
            if (p.conn && !p.conn->dropping && p.conn->rotation_retry_at != 0 && t >= p.conn->rotation_retry_at)
                rotation_on_connect(p);
            if (p.next && t - p.next_since >= handshake_ms()) p.next.reset();
        }
        current = nullptr;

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
            else if (c.rotation_retry_at != 0) until = std::min(until, c.rotation_retry_at);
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
        for (Peer& p : peers) {
            current = &p;
            if (p.listen_slot != SIZE_MAX && (waiter.readable(p.listen_slot) || waiter.failed(p.listen_slot)))
                accept(p);
        }
        for (Peer& p : peers) {
            if (!p.conn) continue;
            current = &p;
            const size_t s = p.conn_slot;
            const bool readable = s != SIZE_MAX && waiter.readable(s);
            const bool failed = s != SIZE_MAX && waiter.failed(s);
            const bool writable = s != SIZE_MAX && waiter.writable(s);
            serve(p, readable, failed, writable);
        }
        current = nullptr;
    }

    void loop() {
        loop_id.store(std::this_thread::get_id());
        while (!stopping) {
            try {
                turn();
            } catch (const std::exception& e) {
                // An error of this process rather than of one connection, such
                // as a failed poll: say so, against the peer whose work it
                // was doing (peer 0 when none), and go on after a pause.
                error_line(error_turn, error_code(e), current ? current->spec.node : 0);
                current = nullptr;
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

void Net::require_off_thread() const {
    const Impl& n = *impl_;
    if (!n.thread.joinable() || std::this_thread::get_id() != n.loop_id.load()) return;
    // A Sink callback stopped or destroyed the transport, against the Sink
    // contract: the join can never succeed, and the rest of this turn would
    // use the engine, its mutex and the Sink, which the caller frees next.
    n.error_line(error_on_thread, 0);
    std::abort();
}

void Net::stop() {
    Impl& n = *impl_;
    if (!n.thread.joinable()) return;
    require_off_thread();
    n.stopping = true;
    try {
        n.wake.signal();
    } catch (const std::exception& e) {
        // The loop sees stopping after its wait, within poll_max.
        n.error_line(error_wake, error_code(e));
    }
    try {
        n.thread.join();
    } catch (const std::system_error& e) {
        // Not the transport thread (checked above), so the system refused
        // the join. The thread may still run and use the engine and the
        // Sink, so no caller can safely go on: say why, and end the process.
        n.error_line(error_join, static_cast<uint64_t>(e.code().value()));
        std::terminate();
    }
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

std::atomic<unsigned> Net::wake_faults_{0};

void Net::wake() { impl_->raise(); }

bool Net::running() const { return impl_->thread.joinable(); }

Now Net::now() const { return impl_->now(); }

void Net::set_empty_hook(std::function<void(uint16_t)> hook) {
    peer::require(!impl_->started, "transport already started");
    impl_->empty_hook = std::move(hook);
}

void Net::set_save_faults(unsigned n, bool after, unsigned reloads, unsigned removes) {
    peer::require(!impl_->started, "transport already started");
    impl_->save_faults = n;
    impl_->save_fault_after = after;
    impl_->reload_faults = reloads;
    impl_->remove_faults = removes;
}

unsigned Net::rotation_runs() const { return impl_->rotation_runs.load(); }

unsigned Net::saves() const { return impl_->saves.load(); }

}  // namespace rl
