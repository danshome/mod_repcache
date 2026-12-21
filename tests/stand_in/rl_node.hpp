// SPDX-License-Identifier: Apache-2.0
#pragma once
// Test only. The public interface of rl::Node over local stores with no peers,
// so that what hosts a node can be built and tested without the link.
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "rl_engine.hpp"

namespace rl {
struct PeerSpec { uint16_t node = 0; std::string enrollment; };
struct Counter { const char* name; uint64_t value; };
struct Sink {
    virtual ~Sink() = default;
    virtual void line(const char* label, uint16_t peer, unsigned store, const Counter* fields, size_t count) = 0;
};
struct NodeConfig { NodeSpec spec; std::vector<PeerSpec> peers; uint64_t rotate_after_s = 60 * 86400;
                    int64_t wall_offset_ms = 0; };
struct PeerReport { uint16_t node; bool linked, left; Cause last_down; uint64_t links, losses; };
struct StoreReport { std::string name; State state; Cause reason; uint64_t records; std::vector<rs::ClassUsage> classes; LinkUsage link;
                     uint64_t corrupt, merge_refused, merge_invalid, commits, aborts, in_doubt; };
struct Report { std::vector<StoreReport> stores; std::vector<PeerReport> peers; };
class Node {
public:
    static Cause validate(const NodeConfig&);
    Node(NodeConfig, Sink&);
    ~Node();
    void start();
    void stop();
    size_t stores() const;
    int store_index(std::string_view name) const;
    State state(unsigned store) const;
    const std::atomic<uint8_t>* state_word(unsigned store) const;
    Read read(unsigned store, std::string_view context, std::string_view key) const;
    void submit(unsigned store, rs::Op, Done);
    Result touch(unsigned store, std::string_view context, int64_t expires);
    void serve_alone();
    Report report() const;

    // Not in the real class. Reached only through the control file.
    void force(unsigned store, State, Cause);
    std::string command(const std::string& line);

private:
    struct Hosted { std::atomic<uint8_t> word{0}; std::shared_ptr<rs::Store> store; Cause cause = Cause::none; };
    void set(unsigned store, State, Cause);
    void control();
    NodeConfig config_;
    Sink& sink_;
    mutable std::mutex mutex_;
    rs::Clock clock_;
    std::vector<Hosted> hosted_;
    std::atomic<bool> done_{false};
    std::thread thread_;
};
}  // namespace rl
