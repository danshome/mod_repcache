// SPDX-License-Identifier: Apache-2.0
#include "rl_node.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <utility>

#include "bytes.hpp"
#include "peer.hpp"

namespace rl {
namespace {

// The names an event's two numbers are written under; null for one it does
// not carry.
std::pair<const char*, const char*> fields_of(Event e) {
    switch (e) {
    case Event::link_up: return {"stores", nullptr};
    case Event::link_down: return {"cause", "loss"};
    case Event::link_refused:
    case Event::store_refused: return {"cause", nullptr};
    case Event::exchange_begin: return {"round", "mode"};
    case Event::exchange_end: return {"items", "mode"};
    case Event::copy_discarded:
    case Event::recovered: return {"records", nullptr};
    case Event::item_refused: return {"why", "stream"};
    case Event::rehandshake_begin:
    case Event::rehandshake_end: return {"reason", nullptr};
    case Event::dropped_frame: return {"type", "length"};
    case Event::kept_refused: return {"entry", "cause"};
    case Event::started_empty:
    case Event::swept:
    case Event::delete_unsaved:
    case Event::deletes_acked:
    case Event::peer_lost:
    case Event::peer_left:
    case Event::left:
    case Event::by_operator: break;
    }
    return {nullptr, nullptr};
}

// The specification as the node gives it to its engine: the generation the
// node chose, and no deletion entries but those it reads itself.
NodeSpec as_built(NodeSpec spec, uint64_t generation) {
    spec.generation = generation;
    for (StoreSpec& s : spec.stores) {
        s.kept_deletes.clear();
        s.deletes_damaged = false;
    }
    return spec;
}

// A fresh random generation, never 0.
uint64_t fresh_generation() {
    uint64_t g = 0;
    while (g == 0) g = rs::get_be(peer::random_id().data(), 8);
    return g;
}

// What is wrong with the configuration as a whole, for which every store is
// Failed.
Cause whole_problem(const NodeConfig& c) {
    const Cause engine = Engine::validate(as_built(c.spec, 1));
    if (engine != Cause::none) return engine;
    std::vector<uint16_t> others;
    for (uint16_t m : c.spec.members)
        if (m != c.spec.node) others.push_back(m);
    if (c.peers.size() != others.size()) return Cause::config;
    for (uint16_t m : others) {
        if (std::count_if(c.peers.begin(), c.peers.end(), [m](const PeerSpec& p) { return p.node == m; }) != 1)
            return Cause::config;
    }
    // Rotation would be due all the time.
    if (c.rotate_after_s == 0) return Cause::config;
    // A bound below one entry of any size refuses every delete.
    if (!others.empty() && (c.deletion_dir.empty() || c.deletion_max_bytes < DeletionFile::least_bytes()))
        return Cause::config;
    return Cause::none;
}

}  // namespace

struct Node::Impl : Host {
    struct Hosted {
        std::string name;
        std::atomic<uint8_t> word{static_cast<uint8_t>(State::failed)};
        std::shared_ptr<rs::Store> store;           // always through std::atomic_load and atomic_store
        std::unique_ptr<DeletionFile> file;         // null without a deletion_dir, or when it would not open
        // Set, under mutex, once the deletion file failed (DeletionFile::failed):
        // the node writes the store's Failed state line at once, Node::write
        // then has the engine fail the store (Engine::fail), and the engine's
        // own state line for it, which repeats that one, is not written.
        bool file_failed = false;
        uint64_t damaged_dropped = 0, no_room_dropped = 0, deletes_kept = 0, deletes_unsaved = 0,
                 deletes_acked = 0, torn = 0, drops_failed = 0;
    };
    struct PeerCount {
        PeerReport report;
    };

    NodeConfig config;
    Sink& sink;
    Cause invalid = Cause::none;
    mutable std::mutex mutex;                    // held for every engine call and every Host call
    std::condition_variable left_signal;         // Event::left, under mutex
    // deletion_dir's lock, taken before any of its files is opened and
    // released after they are closed.
    std::unique_ptr<DirLock> dir_lock;
    std::vector<std::unique_ptr<Hosted>> hosted;
    std::vector<PeerCount> peers;
    std::unique_ptr<Engine> engine;              // null when the configuration does not validate
    std::unique_ptr<Net> net;                    // reset before the engine: it calls into it
    bool started = false, stopped = false;
    uint64_t left_acked = 0, left_sent = 0;
    int64_t wall_offset_ms;                      // the test seam's, 0 otherwise

    Impl(NodeConfig c, Sink& s, int64_t offset) : config(std::move(c)), sink(s), wall_offset_ms(offset) {}

    // Net::now when there is a transport; the same clocks otherwise.
    Now now() const { return net ? net->now() : clock_now(wall_offset_ms); }

    // Net::wake, whose failure is written rather than thrown: what was asked
    // is done already, and the transport takes it within poll_max anyway.
    void wake() noexcept {
        try {
            net->wake();
        } catch (const std::exception& e) {
            error_line(Net::error_wake, error_code(e));
        }
    }

    // A net_error line, as Net writes them: one of Net::error_*, and the
    // system error code or 0.
    void error_line(uint64_t reason, uint64_t error) noexcept {
        const Counter fields[] = {{"reason", reason}, {"error", error}};
        sink.line("net_error", 0, 0, fields, 2);
    }

    PeerCount* peer_of(uint16_t node) {
        for (PeerCount& p : peers)
            if (p.report.node == node) return &p;
        return nullptr;
    }

    // The deletion_file line: what went wrong with the store's file, as
    // DeletionFile::Problem says. Nothing when nothing did.
    void file_line(unsigned store, const DeletionFile::Problem& problem) {
        if (problem.reason == 0) return;
        const Counter fields[] = {{"reason", problem.reason}, {"error", problem.os_error}};
        sink.line("deletion_file", 0, store, fields, 2);
    }

    // ----- Host

    void ready(uint16_t peer) override {
        if (net) net->ready(peer);
    }
    void drop(uint16_t peer, Cause cause, bool reconnect_now) override {
        if (net) net->drop(peer, cause, reconnect_now);
    }
    void state(unsigned store, State s, Cause cause, uint64_t records) override {
        if (store < hosted.size()) {
            if (hosted[store]->file_failed) return;
            hosted[store]->word.store(static_cast<uint8_t>(s), std::memory_order_release);
        }
        const Counter fields[] = {{"state", static_cast<uint64_t>(s)}, {"cause", static_cast<uint64_t>(cause)},
                                  {"records", records}};
        sink.line("state", 0, store, fields, 3);
    }
    void store(unsigned store, std::shared_ptr<rs::Store> s) override {
        if (store < hosted.size()) std::atomic_store(&hosted[store]->store, std::move(s));
    }
    void event(Event e, unsigned store, uint16_t peer, uint64_t a, uint64_t b) override {
        Hosted* h = store < hosted.size() ? hosted[store].get() : nullptr;
        PeerCount* p = peer_of(peer);
        switch (e) {
        case Event::swept:
            return;   // with every sweep: not written
        case Event::deletes_acked:
            if (h) ++h->deletes_acked;
            return;   // with every acknowledgement: counted only
        case Event::left:
            left_acked = a;
            left_sent = b;
            left_signal.notify_all();
            return;   // stop writes it once the leave is over
        case Event::item_refused:
            if (h) ++(a == 1 ? h->no_room_dropped : h->damaged_dropped);
            break;
        case Event::delete_unsaved:
            if (h) ++h->deletes_unsaved;
            break;
        case Event::link_up:
            if (p) {
                p->report.linked = true;
                p->report.left = false;
                ++p->report.links;
            }
            break;
        case Event::link_down:
            if (p) {
                p->report.linked = false;
                p->report.last_down = static_cast<Cause>(a);
                if (b != 0) ++p->report.losses;   // whatever state the stores are in
            }
            break;
        case Event::peer_left:
            if (p) p->report.left = true;
            break;
        default:
            break;
        }
        const auto names = fields_of(e);
        Counter fields[2];
        size_t count = 0;
        if (names.first) fields[count++] = {names.first, a};
        if (names.second) fields[count++] = {names.second, b};
        sink.line(name(e), peer, store, fields, count);
    }
    bool keep_delete(unsigned store, uint64_t id, const rs::Item& item) override {
        if (store >= hosted.size() || !hosted[store]->file) return false;
        Hosted& h = *hosted[store];
        if (h.file_failed) return false;
        if (!h.file->append(id, item)) {
            file_line(store, h.file->problem());
            // The file may now hold this refused delete, and would bring it
            // back at the next start: the store serves nothing more.
            if (h.file->failed()) {
                const std::shared_ptr<rs::Store> held = std::atomic_load(&h.store);
                state(store, State::failed, Cause::deletion_file, held ? held->records() : 0);
                h.file_failed = true;
            }
            return false;
        }
        ++h.deletes_kept;
        return true;
    }
    void drop_deletes(unsigned store, uint64_t through) override {
        if (store >= hosted.size() || !hosted[store]->file) return;
        Hosted& h = *hosted[store];
        if (!h.file->drop_through(through)) ++h.drops_failed;
        // Also a directory sync that failed after the drop was done.
        file_line(store, h.file->problem());
    }
};

Cause Node::validate(const NodeConfig& c) {
    const Cause whole = whole_problem(c);
    if (whole != Cause::none) return whole;
    // The store-level checks are the engine's own, which an engine made from
    // the specification answers: what it leaves Failed, the constructor's
    // engine leaves Failed too. Nothing is opened for it.
    struct Quiet : Host {
        void ready(uint16_t) override {}
        void drop(uint16_t, Cause, bool) override {}
        void state(unsigned, State, Cause, uint64_t) override {}
        void store(unsigned, std::shared_ptr<rs::Store>) override {}
        void event(Event, unsigned, uint16_t, uint64_t, uint64_t) override {}
        bool keep_delete(unsigned, uint64_t, const rs::Item&) override { return false; }
        void drop_deletes(unsigned, uint64_t) override {}
    } quiet;
    const Engine engine(as_built(c.spec, 1), quiet, clock_now(0));
    for (unsigned i = 0; i < c.spec.stores.size(); ++i)
        if (engine.state(i) == State::failed) return engine.reason(i);
    return Cause::none;
}

Node::Node(NodeConfig given, Sink& sink) : Node(std::move(given), sink, 0) {}

Node::Node(NodeConfig given, Sink& sink, int64_t wall_offset_ms)
    : impl_(std::make_unique<Impl>(std::move(given), sink, wall_offset_ms)) {
    Impl& n = *impl_;
    n.config.spec = as_built(std::move(n.config.spec), fresh_generation());
    NodeSpec spec = n.config.spec;
    for (const StoreSpec& s : spec.stores) {
        auto h = std::make_unique<Impl::Hosted>();
        h->name = s.name;
        n.hosted.push_back(std::move(h));
    }
    n.invalid = whole_problem(n.config);
    if (n.invalid != Cause::none) {
        std::lock_guard<std::mutex> lock(n.mutex);
        for (unsigned i = 0; i < n.hosted.size(); ++i) n.state(i, State::failed, n.invalid, 0);
        return;
    }
    for (uint16_t m : spec.members) {
        if (m == spec.node) continue;
        Impl::PeerCount p;
        p.report.node = m;
        n.peers.push_back(p);
    }
    // Each store's deletion file. One that cannot be read back, or a
    // directory where one cannot be kept, leaves the store Failed with cause
    // deletion_file: merged, the peer would bring back what it deleted. The
    // directory is locked first, so that a second node on it, such as one
    // started while this one runs, throws before it reads or cuts any file.
    if (!n.config.deletion_dir.empty()) {
        uint64_t lock_error = 0;
        const DirLock::Took took = DirLock::take(n.config.deletion_dir, n.dir_lock, lock_error);
        peer::require(took != DirLock::Took::held, "deletion directory already in use");
        for (size_t i = 0; i < spec.stores.size(); ++i) {
            StoreSpec& s = spec.stores[i];
            Impl::Hosted& h = *n.hosted[i];
            const unsigned store = static_cast<unsigned>(i);
            if (!n.dir_lock) {
                s.deletes_damaged = true;
                n.file_line(store, {DeletionFile::lock_failed, lock_error});
                continue;
            }
            const std::string path =
                (std::filesystem::path(n.config.deletion_dir) / (peer::hex(s.name) + ".del")).string();
            std::vector<std::pair<uint64_t, rs::Item>> entries;
            DeletionFile::Problem why;
            if (DeletionFile::open(path, n.config.deletion_max_bytes, s.config.binding, h.file, entries, &why) ==
                DeletionFile::Opened::ok) {
                h.torn = h.file->torn();
                if (h.torn) {
                    const Counter kept{"entries", entries.size()};
                    sink.line("deletion_torn", 0, store, &kept, 1);
                }
                s.kept_deletes = std::move(entries);
            } else {
                s.deletes_damaged = true;
                n.file_line(store, why);
            }
        }
    }
    const Timing timing = spec.timing;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine = std::make_unique<Engine>(std::move(spec), n, n.now());
    }
    n.net.reset(new Net(n.config.peers, timing, n.engine->frame_limit(), n.config.rotate_after_s, sink,
                        n.wall_offset_ms));
}

Node::~Node() {
    Impl& n = *impl_;
    try {
        stop();
    } catch (const std::exception& e) {
        // Not the transport's join, which never throws: something of the
        // leave itself, such as memory. The transport still stops below.
        n.error_line(Net::error_stop, error_code(e));
    }
    n.net.reset();
    std::lock_guard<std::mutex> lock(n.mutex);
    n.engine.reset();
}

void Node::start() {
    Impl& n = *impl_;
    if (!n.engine || n.started || n.stopped) return;
    n.started = true;
    n.net->start(*n.engine, n.mutex);
}

void Node::stop() {
    Impl& n = *impl_;
    if (!n.engine || n.stopped) return;
    // On the transport thread (a Sink callback, against its contract) the
    // locks below could deadlock and the join could never succeed.
    if (n.net) n.net->require_off_thread();
    n.stopped = true;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine->leave(n.now());
    }
    n.wake();
    // The engine ends the leave, by Timing::leave at the latest, and reports
    // Event::left when it does. If the transport has not ticked it by then,
    // the tick here does.
    uint64_t acked = 0, sent = 0;
    {
        std::unique_lock<std::mutex> lock(n.mutex);
        if (!n.left_signal.wait_for(lock, std::chrono::milliseconds(n.config.spec.timing.leave),
                                    [&n] { return n.engine->left(); }))
            n.engine->tick(n.now());
        acked = n.left_acked;
        sent = n.left_sent;
    }
    const Counter fields[] = {{"acked", acked}, {"sent", sent}};
    n.sink.line("left", 0, 0, fields, 2);
    n.net->stop();
}

size_t Node::stores() const { return impl_->hosted.size(); }

int Node::store_index(std::string_view name) const {
    const auto& hosted = impl_->hosted;
    for (size_t i = 0; i < hosted.size(); ++i)
        if (hosted[i]->name == name) return static_cast<int>(i);
    return -1;
}

State Node::state(unsigned store) const {
    const auto& hosted = impl_->hosted;
    if (store >= hosted.size()) return State::failed;
    return static_cast<State>(hosted[store]->word.load(std::memory_order_acquire));
}

const std::atomic<uint8_t>* Node::state_word(unsigned store) const {
    const auto& hosted = impl_->hosted;
    return store < hosted.size() ? &hosted[store]->word : nullptr;
}

Read Node::read(unsigned store, std::string_view context, std::string_view key) const {
    const Impl& n = *impl_;
    if (store >= n.hosted.size()) return Read{};
    const State s = state(store);
    if (s != State::serving) return Read{};
    const std::shared_ptr<rs::Store> held = std::atomic_load(&n.hosted[store]->store);
    // Only the wall clock: the same one Net::now reads, with the same offset.
    return read_gated(s, held.get(), context, key, static_cast<int64_t>(wall_now(n.wall_offset_ms) / 1000));
}

Written Node::write(unsigned store, rs::Op op) {
    Impl& n = *impl_;
    if (!n.engine || store >= n.hosted.size()) return Written{};
    Written w;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        if (n.hosted[store]->file_failed) return w;
        w = n.engine->submit(store, std::move(op), n.now());
        // keep_delete saw the deletion file fail; the engine cannot be called
        // from inside it, so the store is failed here, once submit is over.
        if (n.hosted[store]->file_failed) n.engine->fail(store, Cause::deletion_file, n.now());
    }
    n.wake();   // never throws: the write is answered as it was made
    return w;
}

Result Node::touch(unsigned store, std::string_view context, int64_t expires) {
    Impl& n = *impl_;
    if (!n.engine || store >= n.hosted.size()) return Result::unavailable;
    Result r = Result::unavailable;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        if (n.hosted[store]->file_failed) return r;
        r = n.engine->touch(store, context, expires, n.now());
    }
    n.wake();
    return r;
}

void Node::serve_alone() {
    Impl& n = *impl_;
    if (!n.engine) return;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine->serve_alone(n.now());
    }
    n.wake();
}

Report Node::report() const {
    const Impl& n = *impl_;
    Report r;
    std::lock_guard<std::mutex> lock(n.mutex);
    for (size_t i = 0; i < n.hosted.size(); ++i) {
        const Impl::Hosted& h = *n.hosted[i];
        StoreReport s;
        s.name = h.name;
        s.state = static_cast<State>(h.word.load(std::memory_order_acquire));
        s.reason = h.file_failed ? Cause::deletion_file
                   : n.engine    ? n.engine->reason(static_cast<unsigned>(i))
                                 : n.invalid;
        if (n.engine) s.link = n.engine->link_usage(static_cast<unsigned>(i));
        if (const std::shared_ptr<rs::Store> held = std::atomic_load(&h.store)) {
            s.records = held->records();
            s.usage = held->usage();
        }
        s.damaged_dropped = h.damaged_dropped;
        s.no_room_dropped = h.no_room_dropped;
        s.deletes_kept = h.deletes_kept;
        s.deletes_unsaved = h.deletes_unsaved;
        s.deletes_acked = h.deletes_acked;
        s.torn = h.torn;
        s.drops_failed = h.drops_failed;
        r.stores.push_back(std::move(s));
    }
    for (const Impl::PeerCount& p : n.peers) r.peers.push_back(p.report);
    return r;
}

bool Node::running() const { return impl_->net && impl_->net->running(); }

uint64_t Node::generation() const { return impl_->config.spec.generation; }

}  // namespace rl
