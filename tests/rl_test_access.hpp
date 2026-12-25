// SPDX-License-Identifier: Apache-2.0
#pragma once
// The one test seam into the node's private hooks. Only the tests include it;
// the production interfaces carry nothing for tests.
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

#include "rl_dfile.hpp"
#include "rl_net.hpp"
#include "rl_node.hpp"

namespace rl {

struct TestAccess {
    // A node, or a transport, whose wall clock reads wall_offset_ms ahead.
    static std::unique_ptr<Node> node(NodeConfig config, Sink& sink, int64_t wall_offset_ms) {
        return std::unique_ptr<Node>(new Node(std::move(config), sink, wall_offset_ms));
    }
    static std::unique_ptr<Net> net(std::vector<PeerSpec> peers, const Timing& timing, size_t frame_limit,
                                    uint64_t rotate_after_s, Sink& sink, int64_t wall_offset_ms) {
        return std::unique_ptr<Net>(new Net(std::move(peers), timing, frame_limit, rotate_after_s, sink, wall_offset_ms));
    }
    // Before start: called on the transport thread, without the engine mutex,
    // each time next_frame(peer) has said false.
    static void set_empty_hook(Net& net, std::function<void(uint16_t peer)> hook) {
        net.set_empty_hook(std::move(hook));
    }
    // Before start: the next n saves of a key rotation step throw, before
    // the record is written or, with after, once it is; the next `reloads`
    // reads of the record after a failed step fail; the next `removes`
    // removals of a key a failed stage left fail. And how many saves returned,
    // and how many passes a rotation made over a connection.
    static void fail_rotation_saves(Net& net, unsigned n, bool after, unsigned reloads = 0,
                                    unsigned removes = 0) {
        net.set_save_faults(n, after, reloads, removes);
    }
    static unsigned rotation_runs(const Net& net) { return net.rotation_runs(); }
    static unsigned rotation_saves(const Net& net) { return net.saves(); }
    // The next n wake signals of any Net fail: wake() throws, and the signal
    // of ready() and drop() writes net_error.
    static void fail_wakes(unsigned n) { Net::wake_faults_ = n; }
    // The node's transport thread runs, and the generation it drew.
    static bool running(const Node& node) { return node.running(); }
    static uint64_t generation(const Node& node) { return node.generation(); }
    // The next n directory syncs of any deletion file fail.
    static void fail_syncs(unsigned n) { DeletionFile::sync_faults_ = n; }
    static unsigned faults_left() { return DeletionFile::sync_faults_; }
};

}  // namespace rl
