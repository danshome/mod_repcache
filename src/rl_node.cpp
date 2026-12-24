// SPDX-License-Identifier: Apache-2.0
#include "rl_node.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <utility>

namespace rl {
namespace {

uint64_t steady_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::string hex(std::string_view bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : bytes) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

// The names an event's two numbers are written under; null for one it does
// not carry.
std::pair<const char*, const char*> fields_of(Event e) {
    switch (e) {
    case Event::link_up: return {"stores", nullptr};
    case Event::link_down:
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

}  // namespace

struct Node::Impl : Host {
    struct Hosted {
        std::string name;
        std::atomic<uint8_t> word{static_cast<uint8_t>(State::failed)};
        std::shared_ptr<rs::Store> store;           // always through std::atomic_load and atomic_store
        std::unique_ptr<DeleteFile> file;           // null without a deletion_dir, or when it would not open
        // Set, under mutex, once the deletion file failed (DeleteFile::failed):
        // the node writes the store's Failed state line at once, Node::write
        // then has the engine fail the store (Engine::fail), and the engine's
        // own state line for it, which repeats that one, is not written.
        bool file_failed = false;
        uint64_t damaged_dropped = 0, no_room_dropped = 0, deletes_kept = 0, deletes_unsaved = 0,
                 deletes_acked = 0, torn = 0, drops_failed = 0;
    };
    struct PeerCount {
        PeerReport report;
        bool lost_counted = false;   // the loss of this link is counted already
    };

    NodeConfig config;
    Sink& sink;
    Cause invalid = Cause::none;
    mutable std::mutex mutex;                    // held for every engine call and every Host call
    std::condition_variable left_signal;         // Event::left, under mutex
    std::vector<std::unique_ptr<Hosted>> hosted;
    std::vector<PeerCount> peers;
    std::unique_ptr<Engine> engine;              // null when the configuration does not validate
    std::unique_ptr<Net> net;                    // reset before the engine: it calls into it
    bool started = false, stopped = false;
    uint64_t left_acked = 0, left_sent = 0;
    int64_t wall_offset_ms;                      // the test seam's, 0 otherwise

    Impl(NodeConfig c, Sink& s, int64_t offset) : config(std::move(c)), sink(s), wall_offset_ms(offset) {}

    // Net::now when there is a transport; the same clocks otherwise.
    Now now() const {
        if (net) return net->now();
        const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        const int64_t shifted = static_cast<int64_t>(wall) + wall_offset_ms;
        return Now{shifted > 0 ? static_cast<uint64_t>(shifted) : 1, steady_ms()};
    }

    PeerCount* peer_of(uint16_t node) {
        for (PeerCount& p : peers)
            if (p.report.node == node) return &p;
        return nullptr;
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
                p->lost_counted = false;
                ++p->report.links;
            }
            break;
        case Event::link_down:
            if (p) {
                p->report.linked = false;
                p->report.last_down = static_cast<Cause>(a);
            }
            break;
        case Event::peer_lost:
            // Said by every Serving store; one loss of the link.
            if (p && !p->lost_counted) {
                p->lost_counted = true;
                ++p->report.losses;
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
        if (store < hosted.size() && hosted[store]->file && !hosted[store]->file->drop_through(through))
            ++hosted[store]->drops_failed;
    }
};

Cause Node::validate(const NodeConfig& c) {
    const Cause engine = Engine::validate(c.spec);
    if (engine != Cause::none) return engine;
    std::vector<uint16_t> others;
    for (uint16_t m : c.spec.members)
        if (m != c.spec.node) others.push_back(m);
    if (c.peers.size() != others.size()) return Cause::config;
    for (uint16_t m : others) {
        if (std::count_if(c.peers.begin(), c.peers.end(), [m](const PeerSpec& p) { return p.node == m; }) != 1)
            return Cause::config;
    }
    if (!others.empty() && c.deletion_dir.empty()) return Cause::config;
    return Cause::none;
}

Node::Node(NodeConfig given, Sink& sink) : Node(std::move(given), sink, 0) {}

Node::Node(NodeConfig given, Sink& sink, int64_t wall_offset_ms)
    : impl_(std::make_unique<Impl>(std::move(given), sink, wall_offset_ms)) {
    Impl& n = *impl_;
    NodeSpec spec = n.config.spec;
    for (const StoreSpec& s : spec.stores) {
        auto h = std::make_unique<Impl::Hosted>();
        h->name = s.name;
        n.hosted.push_back(std::move(h));
    }
    n.invalid = validate(n.config);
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
    // deletion_file: merged, the peer would bring back what it deleted.
    if (!n.config.deletion_dir.empty()) {
        for (size_t i = 0; i < spec.stores.size(); ++i) {
            StoreSpec& s = spec.stores[i];
            Impl::Hosted& h = *n.hosted[i];
            const std::string path =
                (std::filesystem::path(n.config.deletion_dir) / (hex(s.name) + ".del")).string();
            std::vector<std::pair<uint64_t, rs::Item>> entries;
            if (DeleteFile::open(path, n.config.deletion_max_bytes, s.config.binding, h.file, entries) ==
                DeleteFile::Opened::ok) {
                s.kept_deletes = std::move(entries);
                h.torn = h.file->torn();
            } else {
                s.deletes_damaged = true;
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
    stop();
    Impl& n = *impl_;
    n.net.reset();
    std::lock_guard<std::mutex> lock(n.mutex);
    n.engine.reset();
}

void Node::start() {
    Impl& n = *impl_;
    if (!n.engine || n.started) return;
    n.started = true;
    n.net->start(*n.engine, n.mutex);
}

void Node::stop() {
    Impl& n = *impl_;
    if (!n.engine || n.stopped) return;
    n.stopped = true;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine->leave(n.now());
    }
    n.net->wake();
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
    return read_gated(s, held.get(), context, key, static_cast<int64_t>(n.now().wall_ms / 1000));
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
    n.net->wake();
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
    n.net->wake();
    return r;
}

void Node::serve_alone() {
    Impl& n = *impl_;
    if (!n.engine) return;
    {
        std::lock_guard<std::mutex> lock(n.mutex);
        n.engine->serve_alone(n.now());
    }
    n.net->wake();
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

}  // namespace rl
