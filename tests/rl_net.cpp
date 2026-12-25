// SPDX-License-Identifier: Apache-2.0
// The store link over real TLS on loopback: engines joined by rl::Net, each
// pair enrolled as the pairing tool leaves it, the lower node listening.
// These are the only tests of the link that read a real clock, so their
// bounds on time are wide.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "peer_enroll.hpp"
#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rl_net.hpp"
#include "rl_sim.hpp"
#include "rl_test_access.hpp"
#include "stream.hpp"

namespace {

uint64_t steady_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}
void sleep_ms(unsigned ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
template<class F> bool wait_for(F predicate, unsigned seconds) {
    const uint64_t until = steady_ms() + 1000ull * seconds;
    for (;;) {
        if (predicate()) return true;
        if (steady_ms() >= until) return false;
        sleep_ms(5);
    }
}

// Forwards TCP both ways between whoever connects to listen_port and
// to_port, for any number of connections.
class Relay {
public:
    Relay(uint16_t listen_port, uint16_t to_port)
        : listener_(peer::Socket::listen_on(peer::Address("127.0.0.1:" + std::to_string(listen_port)))),
          to_("127.0.0.1:" + std::to_string(to_port)), thread_([this] { run(); }) {}
    ~Relay() {
        stopping_ = true;
        wake_.signal();
        thread_.join();
    }
    // Stops forwarding in both directions without closing anything; what
    // arrives meanwhile is thrown away.
    void pause(bool on) { paused_ = on; wake_.signal(); }
    void cut() { cut_ = true; wake_.signal(); }
    // Closes each new connection as soon as it is accepted.
    void refuse(bool on) { refusing_ = on; wake_.signal(); }
    // Stops reading and writing every connection it carries, so that what
    // either end sends stays in the sockets and their buffers fill.
    void stall(bool on) { stalled_ = on; wake_.signal(); }

private:
    struct Side { peer::Socket socket; std::vector<peer::Byte> out; bool open = true; };
    struct Pipe { Side a, b; };

    // Moves what one side can read to the other. False when the side ended.
    bool carry(Side& from, Side& to) {
        peer::Byte buffer[16384];
        for (;;) {
            if (to.out.size() > (1u << 20)) return true;
            const long n = peer::recv_now(from.socket, buffer, sizeof(buffer));
            if (n < 0) return false;
            if (n == 0) return true;
            if (!paused_ && to.open) to.out.insert(to.out.end(), buffer, buffer + n);
        }
    }
    static bool flush(Side& s) {
        while (!s.out.empty()) {
            const long n = peer::send_now(s.socket, s.out.data(), s.out.size());
            if (n < 0) return false;
            if (n == 0) return true;
            s.out.erase(s.out.begin(), s.out.begin() + n);
        }
        return true;
    }

    void run() {
        std::vector<std::unique_ptr<Pipe>> pipes;
        peer::Waiter waiter;
        while (!stopping_) {
            if (cut_.exchange(false)) pipes.clear();
            if (!paused_) {
                // A side that ended while paused takes its partner with it now.
                pipes.erase(std::remove_if(pipes.begin(), pipes.end(),
                                           [](const std::unique_ptr<Pipe>& p) { return !p->a.open || !p->b.open; }),
                            pipes.end());
            }
            waiter.clear();
            const size_t wake_slot = waiter.add(wake_.socket(), true, false);
            const size_t listen_slot = waiter.add(listener_, true, false);
            std::vector<std::pair<size_t, size_t>> slots;
            for (auto& p : pipes) {
                if (stalled_) {
                    slots.emplace_back(SIZE_MAX, SIZE_MAX);
                    continue;
                }
                const size_t a = p->a.open ? waiter.add(p->a.socket, true, !p->a.out.empty()) : SIZE_MAX;
                const size_t b = p->b.open ? waiter.add(p->b.socket, true, !p->b.out.empty()) : SIZE_MAX;
                slots.emplace_back(a, b);
            }
            waiter.wait(100);
            if (waiter.readable(wake_slot)) wake_.drain();
            if (waiter.readable(listen_slot)) {
                peer::Socket in;
                while (peer::accept_now(listener_, in, nullptr)) {
                    if (refusing_) {
                        in = peer::Socket();
                        continue;
                    }
                    try {
                        auto pipe = std::make_unique<Pipe>();
                        pipe->b.socket = peer::Socket::connect_to(peer::Address("127.0.0.1:1"), to_,
                                                                  peer::Clock::now() + std::chrono::seconds(5));
                        pipe->a.socket = std::move(in);
                        pipes.push_back(std::move(pipe));
                    } catch (const peer::Error&) {
                        in = peer::Socket();
                    }
                }
            }
            for (size_t i = 0; i < slots.size(); ++i) {
                Pipe& p = *pipes[i];
                auto serve = [&](Side& from, Side& to, size_t slot) {
                    if (slot == SIZE_MAX) return;
                    if (waiter.readable(slot) || waiter.failed(slot)) {
                        if (!carry(from, to)) from.open = false;
                    }
                    if (from.open && !flush(from)) from.open = false;
                };
                serve(p.a, p.b, slots[i].first);
                serve(p.b, p.a, slots[i].second);
                if (p.a.open && p.b.open) continue;
                // Paused, a side that ended is not passed on.
                if (!p.a.open) p.a.socket = peer::Socket();
                if (!p.b.open) p.b.socket = peer::Socket();
            }
            if (!paused_) {
                pipes.erase(std::remove_if(pipes.begin(), pipes.end(),
                                           [](const std::unique_ptr<Pipe>& p) { return !p->a.open || !p->b.open; }),
                            pipes.end());
            }
        }
    }

    peer::Socket listener_;
    peer::Address to_;
    peer::Wake wake_;
    std::atomic<bool> stopping_{false}, paused_{false}, cut_{false}, refusing_{false}, stalled_{false};
    std::thread thread_;
};

struct Options {
    rl::Timing timing;
    bool relay = false;
    std::map<unsigned, int64_t> wall_offset_ms;
    uint64_t rotate_after_s = 60ull * 86400;
    // Nodes whose host passes every drop on with reconnect_now set, or with
    // cause planned, as an engine may that asks for them.
    std::set<unsigned> reconnect_now, planned;
    // For a node, its first start only (TestAccess::fail_rotation_saves): how
    // many of its rotation saves fail, whether after the record is written,
    // and how many reads of the record after a failed step fail.
    struct SaveFaults {
        unsigned saves = 0;
        bool after = false;
        unsigned reloads = 0;
        unsigned removes = 0;   // removals of a key a failed stage left
    };
    std::map<unsigned, SaveFaults> save_faults;
};

struct Write {
    std::atomic<bool> done{false};
    rl::Result result = rl::Result::unavailable;
};

class Cluster;

// One node's host and sink. Host calls arrive with the node's engine mutex
// held; sink lines arrive on the transport thread and take their own lock.
struct Recorder : rl::Host, rl::Sink {
    rl::Net* net = nullptr;
    bool force_reconnect_now = false, force_planned = false;   // set before start
    std::function<void()> on_drop;                              // set before start
    // Under the engine mutex.
    std::vector<rl::State> states;
    std::vector<std::shared_ptr<rs::Store>> stores;
    std::map<rl::Event, unsigned> events;
    std::vector<std::pair<rl::Event, uint64_t>> log;   // every event with its a
    std::vector<uint64_t> down_times;                  // when each link_down was reported
    std::map<uint16_t, bool> up;
    bool served = false;
    unsigned changes_after_serving = 0;
    // Under lines_mutex.
    std::mutex lines_mutex;
    std::vector<uint64_t> dials;
    std::vector<uint64_t> disconnects;   // the lost field of each disconnected line
    std::vector<uint64_t> disconnect_reasons;   // and its reason
    std::vector<uint64_t> rotation_steps;       // the step of each rotation_failed line
    std::vector<uint64_t> disconnect_times;
    std::map<std::string, unsigned> labels;

    void ready(uint16_t peer) override { net->ready(peer); }
    void drop(uint16_t peer, rl::Cause cause, bool reconnect_now) override {
        if (on_drop) on_drop();
        net->drop(peer, force_planned ? rl::Cause::planned : cause, reconnect_now || force_reconnect_now);
    }
    void state(unsigned store, rl::State s, rl::Cause, uint64_t) override {
        if (states.size() <= store) states.resize(store + 1, rl::State::failed);
        if (served) ++changes_after_serving;
        states[store] = s;
        if (s == rl::State::serving) served = true;
    }
    void store(unsigned store, std::shared_ptr<rs::Store> s) override {
        if (stores.size() <= store) stores.resize(store + 1);
        stores[store] = std::move(s);
    }
    void event(rl::Event e, unsigned, uint16_t peer, uint64_t a, uint64_t) override {
        ++events[e];
        log.emplace_back(e, a);
        if (e == rl::Event::link_up) up[peer] = true;
        if (e == rl::Event::link_down) {
            up[peer] = false;
            down_times.push_back(steady_ms());
        }
    }
    // These tests do not follow deletion entries: each is taken as kept.
    bool keep_delete(unsigned, uint64_t, const rs::Item&) override { return true; }
    void drop_deletes(unsigned, uint64_t) override {}
    void line(const char* label, uint16_t, unsigned, const rl::Counter* fields, size_t count) noexcept override {
        std::lock_guard<std::mutex> lock(lines_mutex);
        ++labels[label];
        if (std::string(label) == "dial") dials.push_back(steady_ms());
        if (std::string(label) == "disconnected" && count >= 1) {
            disconnects.push_back(fields[0].value);
            disconnect_reasons.push_back(count >= 2 ? fields[1].value : 0);
            disconnect_times.push_back(steady_ms());
        }
        if (std::string(label) == "rotation_failed" && count >= 1) rotation_steps.push_back(fields[0].value);
    }
};

// Reports nothing; used to learn the frame limit a node specification gives.
struct NullHost : rl::Host {
    void ready(uint16_t) override {}
    void drop(uint16_t, rl::Cause, bool) override {}
    void state(unsigned, rl::State, rl::Cause, uint64_t) override {}
    void store(unsigned, std::shared_ptr<rs::Store>) override {}
    void event(rl::Event, unsigned, uint16_t, uint64_t, uint64_t) override {}
    bool keep_delete(unsigned, uint64_t, const rs::Item&) override { return true; }
    void drop_deletes(unsigned, uint64_t) override {}
};

// Makes a new key in the profile's directory: its name in `name`, its pin returned.
peer::Pin new_key(const peer::Profile& p, peer::Pin& name) {
    name = peer::random_nonce();
    return peer::Identity::create(p.directory, peer::hex(name)).pin;
}

class Cluster {
public:
    Cluster(unsigned n, Options options) : options_(std::move(options)), nodes_(n + 1) {
        const std::string host = "127.0.0.1:";
        for (unsigned a = 1; a <= n; ++a) {
            for (unsigned b = a + 1; b <= n; ++b) {
                const uint16_t listen = free_port();
                uint16_t other = free_port();
                while (other == listen) other = free_port();
                std::string dial;
                if (options_.relay) {
                    uint16_t through = free_port();
                    while (through == listen || through == other) through = free_port();
                    relays_[{a, b}] = std::make_unique<Relay>(through, listen);
                    dial = host + std::to_string(through);
                }
                make_pair(dir(a, b), host + std::to_string(listen), dir(b, a), host + std::to_string(other), dial);
                original_[{a, b}] = peer::Profile::load(dir(a, b)).local_pin;
                original_[{b, a}] = peer::Profile::load(dir(b, a)).local_pin;
            }
        }
    }
    ~Cluster() {
        for (unsigned i = 1; i < nodes_.size(); ++i) stop(i);
        relays_.clear();
    }
    Cluster(const Cluster&) = delete;
    Cluster& operator=(const Cluster&) = delete;

    // Called on a node's transport thread each time next_frame said false;
    // set before that node starts.
    std::function<void(unsigned node, uint16_t peer)> on_empty;
    // Called with the node's engine mutex held each time its engine drops a
    // link; set before that node starts.
    std::function<void(unsigned node)> on_drop;

    std::string dir(unsigned a, unsigned b) const {
        return (std::filesystem::path(root_.path) / ("e" + std::to_string(a) + "-" + std::to_string(b))).string();
    }
    unsigned size() const { return static_cast<unsigned>(nodes_.size() - 1); }

    rl::NodeSpec spec(unsigned node) const {
        rl::NodeSpec s;
        s.node = static_cast<uint16_t>(node);
        for (unsigned i = 1; i <= size(); ++i) s.members.push_back(static_cast<uint16_t>(i));
        s.stores = {plain("c")};
        s.timing = options_.timing;
        s.generation = peer::random_id()[0] * 65536ull + steady_ms() * 2 + 1;
        return s;
    }

    void start(unsigned node) {
        Node& n = nodes_.at(node);
        CHECK(!n.engine);
        std::vector<rl::PeerSpec> peers;
        for (unsigned other = 1; other <= size(); ++other)
            if (other != node) peers.push_back({static_cast<uint16_t>(other), dir(node, other)});
        NullHost null;
        const size_t limit = rl::Engine(spec(node), null, rl::Now{1, 1}).frame_limit();
        n.recorder = std::make_unique<Recorder>();
        n.recorder->force_reconnect_now = options_.reconnect_now.count(node) != 0;
        n.recorder->force_planned = options_.planned.count(node) != 0;
        n.recorder->on_drop = [this, node] {
            if (on_drop) on_drop(node);
        };
        auto offset = options_.wall_offset_ms.find(node);
        n.net = rl::TestAccess::net(peers, options_.timing, limit, options_.rotate_after_s, *n.recorder,
                                    offset == options_.wall_offset_ms.end() ? 0 : offset->second);
        n.recorder->net = n.net.get();
        rl::TestAccess::set_empty_hook(*n.net, [this, node](uint16_t peer) {
            if (on_empty) on_empty(node, peer);
        });
        // Only the node's first start has them.
        const auto faults = options_.save_faults.find(node);
        if (faults != options_.save_faults.end()) {
            const Options::SaveFaults& f = faults->second;
            rl::TestAccess::fail_rotation_saves(*n.net, f.saves, f.after, f.reloads, f.removes);
            options_.save_faults.erase(faults);
        }
        {
            std::lock_guard<std::mutex> lock(n.mutex);
            n.engine = std::make_unique<rl::Engine>(spec(node), *n.recorder, n.net->now());
        }
        n.net->start(*n.engine, n.mutex);
    }
    void start_all() {
        for (unsigned i = 1; i <= size(); ++i) start(i);
    }
    void stop(unsigned node) {
        Node& n = nodes_.at(node);
        if (!n.net) return;
        n.net->stop();
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine.reset();
        n.net.reset();
    }

    template<class F> auto with(unsigned node, F f) {
        Node& n = nodes_.at(node);
        std::lock_guard<std::mutex> lock(n.mutex);
        return f(n);
    }
    bool all_serving() {
        for (unsigned i = 1; i <= size(); ++i)
            if (!nodes_[i].engine || state(i, 0) != rl::State::serving) return false;
        return true;
    }
    rl::State state(unsigned node, unsigned store) {
        return with(node, [&](Node& n) { return n.engine->state(store); });
    }
    rl::Cause engine_reason(unsigned node, unsigned store) {
        return with(node, [&](Node& n) { return n.engine->reason(store); });
    }
    unsigned count(unsigned node, rl::Event e) {
        return with(node, [&](Node& n) {
            auto it = n.recorder->events.find(e);
            return it == n.recorder->events.end() ? 0u : it->second;
        });
    }
    unsigned downs(unsigned node, rl::Cause cause) {
        return with(node, [&](Node& n) {
            unsigned k = 0;
            for (auto& [e, a] : n.recorder->log)
                if ((e == rl::Event::link_down || e == rl::Event::link_refused) && a == static_cast<uint64_t>(cause)) ++k;
            return k;
        });
    }
    unsigned labels(unsigned node, const std::string& label) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        auto it = r.labels.find(label);
        return it == r.labels.end() ? 0u : it->second;
    }
    bool linked(unsigned a, unsigned b) {
        auto up = [&](unsigned x, unsigned y) {
            return with(x, [&](Node& n) { return n.recorder->up[static_cast<uint16_t>(y)]; });
        };
        return up(a, b) && up(b, a);
    }
    unsigned exchanges() {
        unsigned total = 0;
        for (unsigned i = 1; i <= size(); ++i)
            if (nodes_[i].engine) total += count(i, rl::Event::exchange_end);
        return total;
    }
    unsigned state_changes_after_serving() {
        unsigned total = 0;
        for (unsigned i = 1; i <= size(); ++i)
            if (nodes_[i].engine) total += with(i, [](Node& n) { return n.recorder->changes_after_serving; });
        return total;
    }

    std::shared_ptr<Write> create(unsigned node, const std::string& ctx, const std::string& key,
                                  const std::string& value) {
        return put(node, rs::Op::create, ctx, key, value);
    }
    std::shared_ptr<Write> put(unsigned node, rs::Op::Kind kind, const std::string& ctx, const std::string& key,
                               const std::string& value) {
        auto w = std::make_shared<Write>();
        Node& n = nodes_.at(node);
        {
            std::lock_guard<std::mutex> lock(n.mutex);
            const rl::Now now = n.net->now();
            rs::Op op;
            op.kind = kind;
            op.context = ctx;
            op.key = key;
            op.value = value;
            op.expires = static_cast<int64_t>(now.wall_ms / 1000) + 900;
            w->result = n.engine->submit(0, std::move(op), now).result;
            w->done = true;
        }
        n.net->wake();
        return w;
    }
    rl::Read read(unsigned node, const std::string& ctx, const std::string& key) {
        return with(node, [&](Node& n) {
            const rl::Now now = n.net->now();
            const rs::Store* s = n.recorder->stores.empty() ? nullptr : n.recorder->stores[0].get();
            return rl::read_gated(n.engine->state(0), s, ctx, key, static_cast<int64_t>(now.wall_ms / 1000));
        });
    }

    Relay& relay(unsigned a, unsigned b) { return *relays_.at({std::min(a, b), std::max(a, b)}); }
    // Milliseconds between the node's successive connection attempts made after `since`.
    std::vector<uint64_t> dial_gaps(unsigned node, uint64_t since) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        std::vector<uint64_t> gaps;
        uint64_t last = 0;
        for (uint64_t t : r.dials) {
            if (t < since) continue;
            if (last) gaps.push_back(t - last);
            last = t;
        }
        return gaps;
    }
    // When the node first attempted a connection after `since`, or 0.
    uint64_t first_dial(unsigned node, uint64_t since) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        for (uint64_t t : r.dials)
            if (t >= since) return t;
        return 0;
    }
    std::vector<uint64_t> disconnects(unsigned node) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        return r.disconnects;
    }
    std::vector<uint64_t> disconnect_reasons(unsigned node) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        return r.disconnect_reasons;
    }
    // The step of each rotation_failed line of the node.
    std::vector<uint64_t> rotation_steps(unsigned node) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        return r.rotation_steps;
    }
    // The node's rotation saves that returned.
    unsigned saves(unsigned node) { return rl::TestAccess::rotation_saves(*nodes_.at(node).net); }
    unsigned rotation_runs(unsigned node) { return rl::TestAccess::rotation_runs(*nodes_.at(node).net); }
    // When each disconnected line of the node was written.
    std::vector<uint64_t> disconnect_times(unsigned node) {
        Recorder& r = *nodes_.at(node).recorder;
        std::lock_guard<std::mutex> lock(r.lines_mutex);
        return r.disconnect_times;
    }
    uint64_t last_down(unsigned node) {
        return with(node, [](Node& n) { return n.recorder->down_times.empty() ? 0 : n.recorder->down_times.back(); });
    }

    // The transport may be replacing the record while the test reads it; on
    // some file systems the name is briefly missing then, so read again.
    peer::Profile profile(unsigned a, unsigned b) const {
        for (int tries = 0;; ++tries) {
            try {
                return peer::Profile::load(dir(a, b));
            } catch (const peer::Error&) {
                if (tries == 100) throw;
                sleep_ms(2);
            }
        }
    }
    peer::Pin original_pin(unsigned a, unsigned b) const { return original_.at({a, b}); }
    void age_enrollment(unsigned a, unsigned b, uint64_t seconds) {
        auto p = profile(a, b);
        p.created -= seconds;
        p.save();
    }
    // Node a uses, for its pair with b, a key that b has never seen.
    void replace_enrollment_with_stranger(unsigned a, unsigned b) {
        auto p = profile(a, b);
        p.local_pin = new_key(p, p.key_name);
        p.save();
    }

private:
    struct Node {
        std::mutex mutex;
        std::unique_ptr<Recorder> recorder;
        std::unique_ptr<rl::Net> net;
        std::unique_ptr<rl::Engine> engine;
    };
    TempDir root_;
    Options options_;
    std::vector<Node> nodes_;
    std::map<std::pair<unsigned, unsigned>, std::unique_ptr<Relay>> relays_;
    std::map<std::pair<unsigned, unsigned>, peer::Pin> original_;
};

// Speaks for one end of a pair from its enrollment, with no engine behind it:
// it makes the TLS connection to the other end and sends what it is given,
// keeping the type of each frame that comes back.
class RawPeer {
public:
    // from: the address to connect from, when not the enrollment's own.
    explicit RawPeer(const std::string& enrollment, const std::string& from = {})
        : profile_(peer::Profile::load(enrollment)) {
        const peer::Identity id = peer::Identity::open(profile_.directory, peer::hex(profile_.key_name));
        stream_ = std::make_unique<peer::Stream>(id, false, profile_.remote_pin, profile_.remote_next, 65600);
        socket_ = peer::Socket::connect_to(peer::Address(from.empty() ? profile_.local : from),
                                           peer::Address(profile_.remote), peer::Clock::now() + std::chrono::seconds(5));
    }
    // Makes the TLS connection and waits until node `node` of the cluster has
    // said link_up for it, its `nth` connection.
    void establish(Cluster& c, unsigned node, unsigned nth = 1) {
        for (int i = 0; i < 1000 && !established() && !ended(); ++i) pump(5);
        CHECK(established());
        CHECK(wait_for([&] {
            pump(5);
            return c.labels(node, "connected") == nth;
        }, 5));
    }
    bool established() const { return stream_->established(); }
    bool ended() const { return ended_; }
    // The first byte of each frame received so far, in order.
    const std::vector<peer::Byte>& types() const { return types_; }
    void send(const std::string& frame) {
        stream_->send(reinterpret_cast<const peer::Byte*>(frame.data()), frame.size());
    }
    // Moves bytes both ways for about ms milliseconds, or until the connection ends.
    void pump(unsigned ms) {
        const uint64_t until = steady_ms() + ms;
        peer::Byte buffer[16384];
        peer::Bytes frame;
        while (!ended_ && steady_ms() < until) {
            try {
                if (out_.empty()) {
                    out_.resize(65536);
                    out_.resize(stream_->take_out(out_.data(), out_.size()));
                }
                if (!out_.empty()) {
                    const long n = peer::send_now(socket_, out_.data(), out_.size());
                    if (n < 0) {
                        ended_ = true;
                        break;
                    }
                    out_.erase(out_.begin(), out_.begin() + n);
                }
                const long n = stream_->closed() ? -1 : peer::recv_now(socket_, buffer, sizeof(buffer));
                if (n < 0) {
                    ended_ = true;
                    break;
                }
                if (n > 0) stream_->feed(buffer, static_cast<size_t>(n));
                while (stream_->receive(frame))
                    if (!frame.empty()) types_.push_back(frame[0]);
                if (n == 0) sleep_ms(2);
            } catch (const peer::Error&) {
                ended_ = true;
            }
        }
    }

private:
    peer::Profile profile_;
    peer::Socket socket_;
    std::unique_ptr<peer::Stream> stream_;
    std::vector<peer::Byte> out_;
    std::vector<peer::Byte> types_;
    bool ended_ = false;
};

std::string key_frame(rl::Type type, const peer::Pin& pin) {
    std::string out(1, static_cast<char>(type));
    out.append(reinterpret_cast<const char*>(pin.data()), pin.size());
    return out;
}

// The key files in an enrollment directory: <hex>.key, or <hex>.dpapi on Windows.
std::vector<std::filesystem::path> key_files(const std::string& dir) {
    std::vector<std::filesystem::path> keys;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        const std::string extension = entry.path().extension().string();
        if (extension == ".key" || extension == ".dpapi") keys.push_back(entry.path());
    }
    return keys;
}

// The file of the key with this name.
std::filesystem::path key_file(const peer::Profile& p, const peer::Pin& name) {
    for (const auto& key : key_files(p.directory))
        if (key.stem().string() == peer::hex(name)) return key;
    return {};
}

bool opens(const peer::Profile& p, const peer::Pin& name) {
    try {
        peer::Identity::open(p.directory, peer::hex(name));
        return true;
    } catch (const peer::Error&) {
        return false;
    }
}

}  // namespace

int main() {
    {   // two nodes link, join and replicate over real TLS, both ways
        Cluster c(2, {});
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        auto w = c.create(1, "c", "k", "v");
        CHECK(wait_for([&] { return w->done.load(); }, 5) && w->result == rl::Result::ok);
        CHECK(wait_for([&] { return c.read(2, "c", "k").value == "v"; }, 5));
        auto back = c.create(2, "c", "j", "w");
        CHECK(wait_for([&] { return back->done.load(); }, 5) && back->result == rl::Result::ok);
        CHECK(wait_for([&] { return c.read(1, "c", "j").value == "w"; }, 5));
        // A pair that is not due for rotation keeps its keys, and says so in no line.
        CHECK(c.profile(1, 2).local_pin == c.original_pin(1, 2) && c.profile(2, 1).local_pin == c.original_pin(2, 1));
        CHECK(c.labels(1, "key_staged") == 0 && c.labels(2, "key_staged") == 0);
        CHECK(c.labels(1, "connected") == 1 && c.labels(2, "connected") == 1 && c.labels(2, "dial") == 1);
        CHECK(c.labels(1, "dial") == 0);   // the listening side never dials
    }
    {   // a write submitted just after next_frame said false is sent at once,
        // not when some later frame happens to be queued
        Options o;
        o.timing.sweep = 30000;   // no timer of the engine queues a frame within the bound below
        Cluster c(2, o);
        std::atomic<bool> armed{false};
        std::atomic<uint64_t> submitted{0};
        c.on_empty = [&](unsigned node, uint16_t peer) {
            if (node != 1 || peer != 2 || !armed.exchange(false)) return;
            c.create(1, "c", "late", "v");
            submitted = steady_ms();
        };
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        sleep_ms(200);
        // The first write is sent; the next next_frame says false, and the
        // second write is submitted in that moment.
        armed = true;
        c.create(1, "c", "first", "v");
        CHECK(wait_for([&] { return submitted.load() != 0; }, 5));
        CHECK(wait_for([&] { return c.read(2, "c", "late").value == "v"; }, 10));
        CHECK(steady_ms() - submitted.load() < 1500);
    }
    {   // an idle link stays up: the pings that tick queues go out at once, not
        // when some unrelated socket event or the one-second cap on a wait comes
        Options o;
        o.timing.keepalive = 400;
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        sleep_ms(6000);
        CHECK(c.count(1, rl::Event::link_down) == 0 && c.count(2, rl::Event::link_down) == 0);
        CHECK(c.labels(1, "connected") == 1 && c.labels(2, "connected") == 1);
    }
    {   // a node that starts empty takes a store near its 1 MiB budget from its
        // peer quickly: output that stopped at the stream's mark goes on at once
        Cluster c(2, {});
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        const std::string value(3900, 'v');
        for (int i = 0; i < 160; ++i) {
            auto w = c.create(1, "c", "k" + std::to_string(i), value);
            CHECK(wait_for([&] { return w->done.load(); }, 5) && w->result == rl::Result::ok);
        }
        c.stop(2);
        const uint64_t t0 = steady_ms();
        c.start(2);
        CHECK(wait_for([&] {
            return c.all_serving() && c.read(2, "c", "k0").value == value && c.read(2, "c", "k159").value == value;
        }, 20));
        CHECK(steady_ms() - t0 < 1000);
    }
    {   // a peer that offers its next key twice on one connection is dropped,
        // and what it sends cannot queue answers on this node
        Cluster c(2, {});
        c.start(1);
        RawPeer r(c.dir(2, 1));
        for (int i = 0; i < 1000 && !r.established() && !r.ended(); ++i) r.pump(5);
        CHECK(r.established());
        CHECK(wait_for([&] {
            r.pump(5);
            return c.labels(1, "connected") == 1;
        }, 5));
        const peer::Pin next = peer::random_nonce();
        for (int i = 0; i < 200; ++i) r.send(key_frame(rl::Type::key_offer, next));
        for (int i = 0; i < 400 && !r.ended() && c.downs(1, rl::Cause::rotation_conflict) == 0; ++i) r.pump(5);
        CHECK(c.labels(1, "key_received") == 1);
        CHECK(c.labels(1, "rotation_conflict") == 1 && c.downs(1, rl::Cause::rotation_conflict) == 1);
        CHECK(c.profile(1, 2).remote_next == next);   // the first offer was taken
    }
    {   // a key offer of the receiver's own key, or of the key it knows the
        // peer by now, is a conflict, and nothing is saved for it
        Cluster c(2, {});
        c.start(1);
        const auto held = c.profile(1, 2);
        const peer::Pin offers[] = {held.local_pin, held.remote_pin};
        for (unsigned i = 0; i < 2; ++i) {
            RawPeer r(c.dir(2, 1));
            r.establish(c, 1, i + 1);
            r.send(key_frame(rl::Type::key_offer, offers[i]));
            for (int k = 0; k < 400 && !r.ended() && c.downs(1, rl::Cause::rotation_conflict) == i; ++k) r.pump(5);
            CHECK(c.downs(1, rl::Cause::rotation_conflict) == i + 1);
            for (int k = 0; k < 1000 && !r.ended(); ++k) r.pump(5);
            CHECK(r.ended());
        }
        CHECK(c.labels(1, "key_received") == 0 && c.profile(1, 2).remote_next == peer::Pin{});
    }
    {   // the listener takes a connection only from the address of the pair's remote
        Cluster c(2, {});
        c.start(1);
        std::unique_ptr<RawPeer> r;
        try {
            r = std::make_unique<RawPeer>(c.dir(2, 1), "127.0.0.2:1");   // the port is not used
        } catch (const peer::Error& e) {
            // Only where the system has no second loopback address.
            CHECK(std::string(e.what()) == "cannot bind outgoing interface");
        }
        if (r) {
            for (int i = 0; i < 1000 && !r->ended(); ++i) r->pump(5);
            CHECK(r->ended() && !r->established());
            CHECK(wait_for([&] { return c.labels(1, "address_refused") == 1; }, 5));
            CHECK(c.labels(1, "connected") == 0 && c.count(1, rl::Event::link_up) == 0);
        }
    }
    {   // a link the engine drops is closed without being reported down again
        Cluster c(2, {});
        c.start(1);
        RawPeer r(c.dir(2, 1));
        r.establish(c, 1);
        r.send(std::string(1, '\xEE'));   // no frame of the link is this short
        for (int i = 0; i < 1000 && !r.ended(); ++i) r.pump(5);
        CHECK(r.ended());
        CHECK(wait_for([&] { return c.disconnects(1).size() == 1; }, 5));
        CHECK(c.disconnects(1)[0] == 0);
        CHECK(c.count(1, rl::Event::link_down) == 1 && c.downs(1, rl::Cause::bad_frame) == 1);
    }
    {   // a drop for a cause other than planned sends what the engine queued
        // before it: a hello of another protocol version gets its refuse
        Cluster c(2, {});
        c.start(1);
        RawPeer r(c.dir(2, 1));
        r.establish(c, 1);
        rl::Msg m;
        m.type = rl::Type::hello;
        m.proto = rl::protocol + 1;
        m.node = 2;
        m.generation = 1;
        m.wall_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        m.tolerance_s = 5;
        m.chunk_bytes = rl::NodeSpec{}.chunk_bytes;
        m.members = {1, 2};
        m.stores = 1;
        std::string hello;
        rl::encode(m, hello);
        r.send(hello);
        for (int i = 0; i < 1000 && !r.ended(); ++i) r.pump(5);
        CHECK(r.ended());
        CHECK(c.downs(1, rl::Cause::version) >= 1);
        const auto& types = r.types();
        CHECK(std::find(types.begin(), types.end(), static_cast<peer::Byte>(rl::Type::refuse)) != types.end());
    }
    {   // a dropped link whose far end reads nothing more is closed once
        // peer_wait has passed, not when its output drains
        Options o;
        o.relay = true;
        o.timing.keepalive = 1500;
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        c.relay(1, 2).stall(true);
        sleep_ms(50);
        // Writes until the link allowance is full, which it becomes only once
        // the sockets between the nodes (several MB on loopback) hold all they
        // can and node 1's output has stopped.
        const std::string value(3900, 'v');
        unsigned refused_in_a_row = 0;
        const uint64_t until = steady_ms() + 2500;   // the keepalive bound drops the link at 3000
        for (int i = 0; refused_in_a_row < 200 && steady_ms() < until; ++i) {
            auto w = c.put(1, i < 160 ? rs::Op::create : rs::Op::update, "c", "k" + std::to_string(i % 160), value);
            if (w->done && w->result == rl::Result::ok) refused_in_a_row = 0;
            else ++refused_in_a_row;
            if (i % 20 == 0) sleep_ms(1);
        }
        CHECK(refused_in_a_row == 200);
        CHECK(wait_for([&] { return c.downs(1, rl::Cause::keepalive) == 1; }, 10));
        const uint64_t down_at = c.last_down(1);
        CHECK(wait_for([&] { return c.disconnects(1).size() == 1; }, 5));
        const uint64_t closed_at = c.disconnect_times(1)[0];
        CHECK(c.disconnects(1)[0] == 0);
        // It waited for its output, which never drained, for peer_wait (800 ms).
        CHECK(closed_at - down_at >= 600 && closed_at - down_at < 800 + 700);
    }
    {   // a second connection for a pair waits until the first has ended, and
        // only then takes its place
        Options o;
        o.timing.peer_wait = 3000;   // the engine does not end the first for want of a hello meanwhile
        Cluster c(2, o);
        c.start(1);
        auto first = std::make_unique<RawPeer>(c.dir(2, 1));
        first->establish(c, 1);
        RawPeer second(c.dir(2, 1));
        const uint64_t until = steady_ms() + 200;
        while (steady_ms() < until) {
            first->pump(5);
            second.pump(5);
        }
        CHECK(!second.established() && !second.ended());
        CHECK(c.labels(1, "connected") == 1 && c.disconnects(1).empty());
        first.reset();   // the first connection ends
        for (int i = 0; i < 1000 && !second.established() && !second.ended(); ++i) second.pump(5);
        CHECK(second.established());
        CHECK(wait_for([&] {
            second.pump(5);
            return c.labels(1, "connected") == 2;
        }, 5));
        // The first was reported to the engine as lost before the second came up.
        CHECK(c.disconnects(1).size() == 1 && c.disconnects(1)[0] == 1);
    }
    {   // after a planned drop the engine is asked for no further frame, and the
        // connection closes
        Options o;
        o.planned = {1};
        Cluster c(2, o);
        std::atomic<unsigned> empties{0}, at_drop{UINT32_MAX};
        c.on_empty = [&](unsigned node, uint16_t) {
            if (node == 1) ++empties;
        };
        c.on_drop = [&](unsigned node) {
            if (node == 1) at_drop = empties.load();
        };
        c.start(1);
        RawPeer r(c.dir(2, 1));
        r.establish(c, 1);
        r.send(std::string(1, '\xEE'));
        for (int i = 0; i < 1000 && !r.ended(); ++i) r.pump(5);
        CHECK(r.ended());
        CHECK(wait_for([&] { return c.disconnects(1).size() == 1; }, 5));
        CHECK(at_drop.load() != UINT32_MAX && empties.load() == at_drop.load());
    }
    {   // a drop with reconnect_now is followed by the next attempt as soon as the
        // connection is closed, without back-off, and by no second link_down
        Options o;
        o.relay = true;
        o.timing.keepalive = 500;
        o.timing.backoff_min = 6000;
        o.timing.backoff_max = 12000;
        o.reconnect_now = {2};
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        c.relay(1, 2).pause(true);
        CHECK(wait_for([&] { return c.downs(2, rl::Cause::keepalive) == 1; }, 5));
        const uint64_t down_at = c.last_down(2);
        CHECK(wait_for([&] { return c.first_dial(2, down_at) != 0; }, 5));
        CHECK(c.first_dial(2, down_at) - down_at < 2000);   // back-off waits at least 3000
        CHECK(c.disconnects(2).size() == 1 && c.disconnects(2)[0] == 0);
        CHECK(c.count(2, rl::Event::link_down) == 1);
    }
    {   // after a link that was up for backoff_max, back-off starts again from backoff_min
        Options o;
        o.timing.backoff_min = 50;
        o.timing.backoff_max = 800;
        o.relay = true;
        Cluster c(2, o);
        c.relay(1, 2).refuse(true);
        c.start_all();
        sleep_ms(3000);   // the attempts fail until the back-off is at backoff_max
        CHECK(c.dial_gaps(2, 0).size() >= 5);
        c.relay(1, 2).refuse(false);
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        sleep_ms(1000);   // up for longer than backoff_max
        c.relay(1, 2).refuse(true);
        const uint64_t cut_at = steady_ms();
        c.relay(1, 2).cut();
        CHECK(wait_for([&] { return c.first_dial(2, cut_at) != 0; }, 5));
        CHECK(c.first_dial(2, cut_at) - cut_at < 250);   // without the reset at least 400
    }
    {   // a lost connection is redialled with back-off, and the peer is not hammered
        Options o;
        o.timing.backoff_min = 50;
        o.timing.backoff_max = 400;
        o.relay = true;
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        sleep_ms(500);   // up for longer than backoff_max, so the attempts count from 0 again
        const uint64_t cut_at = steady_ms();
        c.relay(1, 2).refuse(true);
        c.relay(1, 2).cut();
        sleep_ms(2000);
        auto gaps = c.dial_gaps(2, cut_at);   // times between node 2's connection attempts
        CHECK(gaps.size() >= 4 && gaps.size() <= 30);
        CHECK(gaps.back() >= 200 && *std::max_element(gaps.begin(), gaps.end()) <= 400 + 50);
        CHECK(c.labels(2, "handshake_failed") >= gaps.size());
        c.relay(1, 2).refuse(false);
        CHECK(wait_for([&] { return c.linked(1, 2); }, 5));
        CHECK(c.downs(1, rl::Cause::lost) == 1 && c.downs(2, rl::Cause::lost) == 1);
        // Each refused attempt ended before link_up with no key fault, so it
        // was only counted: none of them reaches the engine as a pin refusal.
        CHECK(c.downs(2, rl::Cause::pin) == 0 && c.count(2, rl::Event::link_refused) == 0);
    }
    {   // a paused peer is dropped by the keepalive bound, not kept forever, and relinks after
        Options o;
        o.relay = true;
        o.timing.keepalive = 500;
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        c.relay(1, 2).pause(true);
        auto w = c.create(1, "c", "k", "v");
        CHECK(wait_for([&] { return w->done.load(); }, 3) && w->result == rl::Result::ok);
        CHECK(wait_for([&] { return c.downs(1, rl::Cause::keepalive) == 1; }, 3));
        c.relay(1, 2).pause(false);
        CHECK(wait_for([&] { return c.linked(1, 2) && c.read(2, "c", "k").value == "v"; }, 10));
    }
    {   // key rotation, forced by an old creation time at both ends of the pair
        Options o;
        o.rotate_after_s = 3600;
        Cluster c(2, o);
        c.age_enrollment(1, 2, 7200);
        c.age_enrollment(2, 1, 7200);   // both ends of the pair are due, as in real use
        const auto before1 = c.profile(1, 2), before2 = c.profile(2, 1);
        c.start_all();
        // Each side offers, each acknowledges, and each makes its new key its
        // own. The new keys are used from the next connection on, which the
        // planned re-handshake that follows each key_ack makes (reason 2), so
        // the step between is over too soon to be seen from here: the lines
        // show it instead.
        auto rotated = [&](unsigned a, unsigned b, const peer::Profile& old) {
            auto mine = c.profile(a, b);
            auto theirs = c.profile(b, a);
            return mine.local_pin != old.local_pin && mine.retired == peer::Pin{} &&
                   theirs.remote_pin == mine.local_pin && theirs.remote_next == peer::Pin{};
        };
        CHECK(wait_for([&] { return rotated(1, 2, before1) && rotated(2, 1, before2) && c.linked(1, 2); }, 20));
        // Each line follows the save that the profiles above show.
        for (unsigned n : {1u, 2u}) {
            CHECK(wait_for([&] {
                return c.labels(n, "key_offered") == 1 && c.labels(n, "key_received") == 1 &&
                       c.labels(n, "key_current") == 1 && c.labels(n, "key_retired") == 1 &&
                       c.count(n, rl::Event::rehandshake_end) >= 1;
            }, 5));
        }
        CHECK(c.count(1, rl::Event::link_down) == 0 && c.count(2, rl::Event::link_down) == 0);   // no loss
        CHECK(!opens(before1, before1.key_name) && !opens(before2, before2.key_name));
        CHECK(c.downs(1, rl::Cause::pin) == 0 && c.downs(2, rl::Cause::pin) == 0);
        CHECK(c.downs(1, rl::Cause::rotation_conflict) == 0 && c.downs(2, rl::Cause::rotation_conflict) == 0);
        CHECK(c.count(1, rl::Event::link_refused) == 0 && c.count(2, rl::Event::link_refused) == 0);
        CHECK(c.labels(1, "key_staged") == 1 && c.labels(2, "key_staged") == 1);   // the new keys are not due
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
    }
    {   // a save of the peer's offered key that fails once the record is
        // written ends the connection, and the record read back names the
        // key; the next offer is saved again before it is acknowledged
        Options o;
        o.rotate_after_s = 3600;
        o.save_faults[1] = {1, true};
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);   // node 2 offers, node 1 receives
        const auto before2 = c.profile(2, 1);
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_current") == 1; }, 20));
        // The save that threw is not counted; the one before the key_ack is:
        // the key_ack never follows a save that threw. The re-handshake node 2
        // asks for after the key_ack can already have made node 1 take the new
        // key, with one more save and its peer_key_current line.
        CHECK(wait_for([&] {   // until that line, if any, follows its save
            const unsigned taken = c.labels(1, "peer_key_current");
            return c.saves(1) == 1 + taken;
        }, 5));
        CHECK(c.labels(1, "rotation_failed") == 1 && c.labels(1, "key_received") == 1);
        bool rotation_save = false;
        for (uint64_t r : c.disconnect_reasons(1)) rotation_save = rotation_save || r == rl::Net::end_rotation_save;
        CHECK(rotation_save);
        // The next connection uses node 2's new key, which node 1 takes: on
        // that re-handshake, or at the latest on the connection after a
        // restart of node 1. The saved records show it; the lines of a node
        // start anew with its restart, so they cannot count it across one.
        c.stop(1);
        c.start(1);
        CHECK(wait_for([&] {
            const auto mine = c.profile(2, 1);
            return mine.local_pin != before2.local_pin && c.profile(1, 2).remote_pin == mine.local_pin &&
                   c.profile(1, 2).remote_next == peer::Pin{} && c.labels(1, "peer_key_current") <= 1 &&
                   c.linked(1, 2);
        }, 20));
        CHECK(c.downs(1, rl::Cause::pin) == 0 && c.downs(2, rl::Cause::pin) == 0);
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
    }
    {   // a reader of peer.conf and a save never get in each other's way: on Windows the read
        // shares delete and the save replaces by handle (where the system and volume support it,
        // as NTFS on Windows 10 does), so every save and every load succeeds
        Cluster c(2, {});
        const peer::Profile p = c.profile(1, 2);
        std::atomic<bool> done{false};
        std::atomic<unsigned> reads{0}, failed_reads{0};
        std::thread reader([&] {
            while (!done) {
                try {
                    peer::Profile::load(c.dir(1, 2));
                    ++reads;
                } catch (const std::exception& e) {
                    if (failed_reads++ == 0) std::fprintf(stderr, "load failed: %s\n", e.what());
                }
            }
        });
        CHECK(wait_for([&] { return reads.load() > 0; }, 5));   // the reader runs before the saves
        unsigned failed = 0;
        for (int i = 0; i < 50; ++i) {
            try {
                p.save();
            } catch (const std::exception& e) {
                if (failed++ == 0) std::fprintf(stderr, "save failed: %s\n", e.what());
            }
        }
        done = true;
        reader.join();
        CHECK(failed == 0 && failed_reads.load() == 0 && reads.load() > 0);
    }
    {   // a stage save that fails leaves the connection up, and the step is tried again on it after
        // Timing::rotation_retry: only node 2 is due, so no other re-handshake comes to rescue it
        Options o;
        o.rotate_after_s = 3600;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {1, false};
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_current") == 1; }, 20));
        CHECK(c.labels(2, "rotation_failed") == 1 && c.labels(2, "key_staged") == 1);
        CHECK(c.labels(2, "key_offered") == 1 && c.count(2, rl::Event::link_down) == 0);
        CHECK(c.downs(1, rl::Cause::rotation_conflict) == 0 && c.downs(2, rl::Cause::rotation_conflict) == 0);
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        // The key the failed stage made is gone: once the old key is retired, one key is left.
        CHECK(wait_for([&] { return c.labels(2, "key_retired") == 1; }, 20));
        CHECK(key_files(c.dir(2, 1)).size() == 1);
    }
    {   // a stage save that fails after the record is written: the record names the new key, so the
        // key stays, and the retry offers it after a save that returns
        Options o;
        o.rotate_after_s = 3600;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {1, true};
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_current") == 1; }, 20));
        CHECK(c.labels(2, "rotation_failed") == 1 && c.labels(2, "key_staged") == 0);
        CHECK(c.labels(2, "key_offered") == 1 && c.count(2, rl::Event::link_down) == 0);
        CHECK(wait_for([&] { return c.labels(2, "key_retired") == 1; }, 20));
        CHECK(key_files(c.dir(2, 1)).size() == 1);
    }
    {   // a key a failed stage made that cannot be removed: no new key is made while it stays, and each
        // attempt writes key_remove_failed and rotation_failed; once it goes, the rotation goes on
        Options o;
        o.rotate_after_s = 3600;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {1, false, 0, 2};   // the stage save, then two removals of its key
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_current") == 1; }, 20));
        CHECK(c.labels(2, "key_remove_failed") == 2 && c.labels(2, "rotation_failed") == 2);
        CHECK(c.labels(2, "key_staged") == 1 && c.count(2, rl::Event::link_down) == 0);
        CHECK(wait_for([&] { return c.labels(2, "key_retired") == 1; }, 20));
        CHECK(key_files(c.dir(2, 1)).size() == 1);
    }
    {   // a record or a key with a second link is refused on read
        Cluster c(2, {});
        const peer::Profile p = c.profile(1, 2);
        const std::filesystem::path record = std::filesystem::path(c.dir(1, 2)) / "peer.conf";
        std::filesystem::create_hard_link(record, record.string() + ".link");
        bool refused = false;
        try {
            peer::Profile::load(c.dir(1, 2));
        } catch (const peer::Error&) {
            refused = true;
        }
        CHECK(refused);
        std::filesystem::remove(record.string() + ".link");
        CHECK(peer::Profile::load(c.dir(1, 2)).local_pin == p.local_pin);
        const std::filesystem::path key = key_file(p, p.key_name);
        CHECK(!key.empty() && opens(p, p.key_name));
        std::filesystem::create_hard_link(key, key.string() + ".link");
        CHECK(!opens(p, p.key_name));
        std::filesystem::remove(key.string() + ".link");
        CHECK(opens(p, p.key_name));
    }
    {   // a promote save (node 1, step 1) and a retire save (node 2, step 2) that fail are tried again
        // on the same connection: node 2 already uses its new key, node 1 holds it as the next one
        Options o;
        o.timing.rotation_retry = 50;
        o.save_faults[1] = {1, false};
        o.save_faults[2] = {1, false};
        Cluster c(2, o);
        const peer::Pin old_name = c.profile(2, 1).key_name;
        c.replace_enrollment_with_stranger(2, 1);
        auto two = c.profile(2, 1);
        two.retired = old_name;
        two.save();
        auto one = c.profile(1, 2);
        one.remote_next = two.local_pin;
        one.save();
        c.start_all();
        CHECK(wait_for([&] {
            return c.labels(1, "peer_key_current") == 1 && c.labels(2, "key_retired") == 1 && c.linked(1, 2);
        }, 20));
        CHECK(c.labels(1, "rotation_failed") == 1 && c.labels(2, "rotation_failed") == 1);
        const auto after1 = c.profile(1, 2), after2 = c.profile(2, 1);
        CHECK(after1.remote_pin == two.local_pin && after1.remote_next == peer::Pin{});
        CHECK(after2.retired == peer::Pin{} && !opens(after2, old_name));
        CHECK(c.count(1, rl::Event::link_down) == 0 && c.count(2, rl::Event::link_down) == 0);
    }
    {   // a promote save that throws once the record is written (as one that is not durable does):
        // the record read back holds the new key already, so the retry saves it again first
        Options o;
        o.timing.rotation_retry = 50;
        o.save_faults[1] = {1, true};
        Cluster c(2, o);
        c.replace_enrollment_with_stranger(2, 1);
        const auto two = c.profile(2, 1);
        auto one = c.profile(1, 2);
        one.remote_next = two.local_pin;
        one.save();
        c.start_all();
        CHECK(wait_for([&] { return c.labels(1, "rotation_failed") == 1 && c.linked(1, 2); }, 20));
        CHECK(wait_for([&] { return c.saves(1) == 1; }, 20));   // the save owed, made on the same link
        const auto after1 = c.profile(1, 2);
        CHECK(after1.remote_pin == two.local_pin && after1.remote_next == peer::Pin{});
        CHECK(c.labels(1, "rotation_failed") == 1 && c.count(1, rl::Event::link_down) == 0);
    }
    {   // a retire save that fails twice: the save it owes is made first on the retry, and when that
        // fails too it is reported as the retire step's, not the promote's
        Options o;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {2, false};
        Cluster c(2, o);
        const peer::Pin old_name = c.profile(2, 1).key_name;
        c.replace_enrollment_with_stranger(2, 1);
        auto two = c.profile(2, 1);
        two.retired = old_name;
        two.save();
        auto one = c.profile(1, 2);
        one.remote_next = two.local_pin;
        one.save();
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_retired") == 1 && c.linked(1, 2); }, 20));
        CHECK(c.rotation_steps(2) == std::vector<uint64_t>({2, 2}));
        CHECK(c.profile(2, 1).retired == peer::Pin{} && !opens(c.profile(2, 1), old_name));
    }
    {   // an offer save (step 4) that fails is tried again on the same connection: node 2 holds a
        // staged key from before, so the save before its offer is its first
        Options o;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {1, false};
        Cluster c(2, o);
        auto two = c.profile(2, 1);
        two.staged_pin = new_key(two, two.staged_name);
        two.save();
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "key_current") == 1 && c.linked(1, 2); }, 20));
        CHECK(c.labels(2, "rotation_failed") == 1 && c.labels(2, "key_offered") == 1);
        CHECK(c.labels(2, "key_staged") == 0 && c.profile(2, 1).local_pin == two.staged_pin);
        CHECK(c.count(2, rl::Event::link_down) == 0);
    }
    {   // a failed step whose record cannot be read back stops the rotation for the peer: it is not
        // tried again, and the link goes on with the keys it has
        Options o;
        o.rotate_after_s = 3600;
        o.timing.rotation_retry = 50;
        o.save_faults[2] = {1, false, 1};
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);
        const auto before2 = c.profile(2, 1);
        c.start_all();
        CHECK(wait_for([&] { return c.labels(2, "rotation_failed") == 1 && c.linked(1, 2); }, 20));
        // No further pass of the rotation over twenty retry intervals and more. The staged key and
        // its in-memory pin stay as the failed stage left them.
        const unsigned runs = c.rotation_runs(2);
        CHECK(!wait_for([&] { return c.rotation_runs(2) > runs || c.labels(2, "rotation_failed") > 1; }, 1));
        CHECK(c.labels(2, "rotation_failed") == 1 && c.labels(2, "key_staged") == 0);
        CHECK(c.labels(2, "key_offered") == 0 && c.profile(2, 1).local_pin == before2.local_pin);
        CHECK(c.linked(1, 2) && c.count(2, rl::Event::link_down) == 0);
    }
    {   // a key offer that does not fit what the receiver holds drops the link
        Options o;
        o.rotate_after_s = 3600;
        Cluster c(2, o);
        c.age_enrollment(2, 1, 7200);
        // Node 1 already holds a different next key for node 2.
        auto p = c.profile(1, 2);
        p.remote_next = peer::random_nonce();
        p.save();
        c.start_all();
        CHECK(wait_for([&] { return c.labels(1, "rotation_conflict") >= 1; }, 10));
        CHECK(wait_for([&] { return c.downs(1, rl::Cause::rotation_conflict) >= 1; }, 5));
        CHECK(c.profile(1, 2).remote_next == p.remote_next);   // nothing was saved for it
    }
    {   // a wall clock that is off is refused as such
        Options o;
        o.wall_offset_ms[2] = 9000;
        Cluster c(2, o);
        c.start_all();
        sleep_ms(1500);
        CHECK(c.engine_reason(1, 0) == rl::Cause::clock && c.state(1, 0) == rl::State::joining);
    }
    {   // an unknown key is refused and reported as such
        Cluster c(2, {});
        c.replace_enrollment_with_stranger(2, 1);
        c.start_all();
        sleep_ms(1500);
        CHECK(c.engine_reason(1, 0) == rl::Cause::pin && c.state(1, 0) == rl::State::joining);
        CHECK(c.labels(1, "handshake_failed") >= 1 && c.count(1, rl::Event::link_up) == 0);
    }
    {   // stop returns promptly while a peer is silent
        Options o;
        o.relay = true;
        Cluster c(2, o);
        c.start_all();
        CHECK(wait_for([&] { return c.all_serving(); }, 20));
        c.relay(1, 2).pause(true);
        const uint64_t t0 = steady_ms();
        c.stop(1);
        CHECK(steady_ms() - t0 < 2 * 800);
    }
    {   // two entries for one node, or for one directory, are refused
        Cluster c(3, {});
        struct Quiet : rl::Sink {
            void line(const char*, uint16_t, unsigned, const rl::Counter*, size_t) noexcept override {}
        } sink;
        rl::Timing t;
        CHECK(throws_with("two peers name one node", [&] {
            rl::Net({{2, c.dir(1, 2)}, {2, c.dir(1, 3)}}, t, 65600, 3600, sink);
        }));
        CHECK(throws_with("two peers name one enrollment", [&] {
            rl::Net({{2, c.dir(1, 2)}, {3, c.dir(1, 2)}}, t, 65600, 3600, sink);
        }));
        // The enrollment is locked while a Net holds it.
        rl::Net held({{2, c.dir(1, 2)}}, t, 65600, 3600, sink);
        CHECK(throws_with("instance already active", [&] {
            rl::Net({{2, c.dir(1, 2)}}, t, 65600, 3600, sink);
        }));
    }
    return 0;
}
