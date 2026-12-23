// SPDX-License-Identifier: Apache-2.0
#include <rl_node.hpp>

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>

namespace rl {

Cause Node::validate(const NodeConfig& c) {
    if (Engine::validate(c.spec) != Cause::none) return Cause::config;
    std::map<uint16_t, int> seen;
    for (const auto& p : c.peers) ++seen[p.node];
    if (seen.size() != c.peers.size() || seen.size() + 1 != c.spec.members.size()) return Cause::config;
    for (uint16_t m : c.spec.members)
        if (m != c.spec.node && !seen.count(m)) return Cause::config;
    return Cause::none;
}

Node::Node(NodeConfig c, Sink& sink)
    : config_(std::move(c)), sink_(sink), clock_(config_.spec.node), hosted_(config_.spec.stores.size()) {
    // Stands for an enrollment that cannot be used: the real transport throws.
    for (const auto& p : config_.peers)
        if (p.enrollment.find("unusable") != std::string::npos) throw std::runtime_error("unsafe enrollment path");
    const bool good = validate(config_) == Cause::none;
    std::lock_guard<std::mutex> guard(mutex_);
    for (unsigned i = 0; i < hosted_.size(); ++i) {
        const auto& s = config_.spec.stores[i].config;
        const bool ok = good && rs::Store::validate(s) == rs::Status::ok;
        if (ok) hosted_[i].store = std::make_shared<rs::Store>(s);
        set(i, ok ? State::joining : State::failed, ok ? Cause::start : Cause::config);
    }
}
Node::~Node() { stop(); }

void Node::start() { thread_ = std::thread([this] { control(); }); }

void Node::stop() {
    done_ = true;
    if (thread_.joinable()) thread_.join();
    std::lock_guard<std::mutex> guard(mutex_);
    for (unsigned i = 0; i < hosted_.size(); ++i)
        if (state(i) == State::serving || state(i) == State::draining) set(i, State::frozen, Cause::leave);
}
size_t Node::stores() const { return hosted_.size(); }
int Node::store_index(std::string_view name) const {
    for (size_t i = 0; i < hosted_.size(); ++i)
        if (config_.spec.stores[i].name == name) return static_cast<int>(i);
    return -1;
}
State Node::state(unsigned s) const { return static_cast<State>(hosted_[s].word.load(std::memory_order_acquire)); }
const std::atomic<uint8_t>* Node::state_word(unsigned s) const { return &hosted_[s].word; }
Read Node::read(unsigned s, std::string_view context, std::string_view key) const {
    return read_gated(state(s), hosted_[s].store.get(), context, key, std::time(nullptr));
}
void Node::submit(unsigned s, rs::Op op, Done done) {
    std::unique_lock<std::mutex> guard(mutex_);
    int32_t version = 0;
    Result r = Result::unavailable;
    if (state(s) == State::serving && hosted_[s].store) {   // a test can force a store that has nothing behind it
        op.stamp = clock_.next(static_cast<uint64_t>(std::time(nullptr)) * 1000);
        r = static_cast<Result>(hosted_[s].store->apply(op, std::time(nullptr), &version));
    }
    guard.unlock();
    done(r, version);
}
Result Node::touch(unsigned s, std::string_view context, int64_t expires) {
    rs::Op op;
    op.kind = rs::Op::touch;
    op.context = context;
    op.expires = expires;
    Result out = Result::unavailable;
    submit(s, op, [&](Result r, int32_t) { out = r; });
    return out;
}
void Node::serve_alone() {
    std::lock_guard<std::mutex> guard(mutex_);
    for (unsigned i = 0; i < hosted_.size(); ++i)
        if (state(i) == State::joining || state(i) == State::frozen || state(i) == State::draining)
            set(i, State::serving, Cause::by_operator);
}
Report Node::report() const {
    std::lock_guard<std::mutex> guard(mutex_);
    Report r;
    for (unsigned i = 0; i < hosted_.size(); ++i) {
        StoreReport s{};
        s.name = config_.spec.stores[i].name;
        s.state = state(i);
        s.reason = hosted_[i].cause;
        if (hosted_[i].store) {
            s.records = hosted_[i].store->records();
            for (unsigned k = 0; k < config_.spec.stores[i].config.classes.size(); ++k)
                s.classes.push_back(hosted_[i].store->usage(k));
        }
        r.stores.push_back(std::move(s));
    }
    for (const auto& p : config_.peers) r.peers.push_back(PeerReport{p.node, false, false, Cause::none, 0, 0});
    return r;
}
void Node::force(unsigned s, State to, Cause why) {
    std::lock_guard<std::mutex> guard(mutex_);
    set(s, to, why);
}
void Node::set(unsigned i, State to, Cause why) {
    hosted_[i].cause = why;
    hosted_[i].word.store(static_cast<uint8_t>(to), std::memory_order_release);
    const Counter f[] = {{"state", static_cast<uint64_t>(to)}, {"cause", static_cast<uint64_t>(why)},
                         {"records", hosted_[i].store ? hosted_[i].store->records() : 0}};
    sink_.line("state", 0, i, f, 3);
}

std::string Node::command(const std::string& line) {
    std::istringstream in(line);
    std::string verb, name;
    in >> verb;
    if (verb == "crash") std::abort();
    if (verb == "hang") {   // the engine's lock is never given back
        mutex_.lock();
        for (;;) std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    in >> name;
    const int s = store_index(name);
    if (s < 0) return "no store";
    if (verb == "state") {
        unsigned to = 0, why = 0;
        in >> to >> why;
        force(static_cast<unsigned>(s), static_cast<State>(to), static_cast<Cause>(why));
        return "ok";
    }
    if (verb == "drain") {   // as a node that lost its writer; its writes are refused
        force(static_cast<unsigned>(s), State::draining, Cause::peer_lost);
        return "ok";
    }
    if (verb == "fill") {
        size_t count = 0, bytes = 0, made = 0;
        in >> count >> bytes;
        for (size_t i = 0; i < count; ++i) {
            rs::Op op;
            op.context = "context-" + std::to_string(i / 4);
            op.key = "key-" + std::to_string(i % 4);
            op.value = std::string(bytes, 'x');
            op.expires = std::time(nullptr) + 600;
            Result got = Result::unavailable;
            auto done = [&](Result r, int32_t) { got = r; };
            submit(static_cast<unsigned>(s), op, done);
            if (got == Result::exists) {
                op.kind = rs::Op::update;
                submit(static_cast<unsigned>(s), op, done);
            }
            if (got != Result::ok) break;
            ++made;
        }
        return std::to_string(made);
    }
    return "no verb";
}

// The file named by REPCACHE_STAND_IN holds one line, "<number> <command>".
// A number other than the last one seen is carried out once and answered in
// <file>.reply. What the file holds when the node starts is not carried out,
// so an owner that was started again does not repeat what ended the last one.
void Node::control() {
    const char* path = std::getenv("REPCACHE_STAND_IN");
    if (!path) return;
    auto get = [&](std::string& number, std::string& rest) {
        std::ifstream in(path);
        return static_cast<bool>(in >> number) && static_cast<bool>(std::getline(in, rest)) && !in.eof();
    };
    std::string last, number, rest;
    get(last, rest);
    while (!done_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (!get(number, rest) || number == last) continue;
        last = number;
        const std::string answer = command(rest);
        std::ofstream(std::string(path) + ".reply", std::ios::trunc) << number << ' ' << answer << '\n';
    }
}
}  // namespace rl
