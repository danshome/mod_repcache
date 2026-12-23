// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <rl_node.hpp>   // angle brackets: tests put a stand-in before src/ on the include path

#include <string>
#include <string_view>
#include <vector>

namespace ro {
// Everything one owner runs with. Two that encode to the same bytes are the
// same configuration.
struct HostConfig {
    // Two fields are not encoded and stay 0: spec.generation, which the owner
    // makes, and wall_offset_ms, which no directive sets.
    rl::NodeConfig node;
    std::string log;                // file name prefix of the owner's own log
    std::string endpoint;           // Unix socket path, or pipe name on Windows
    std::string helper;             // Windows: the owner's executable
    uint32_t uid = 0, gid = 0, operator_uid = 0;   // Unix accounts, resolved in the parent
    std::string user;               // the owner's account by name; empty when it has none
    std::vector<uint32_t> groups;   // every group of that account, looked up in the parent
    bool apart_workers = false, apart_operator = false;   // whether the accounts really differ
    // How long gated requests are still admitted after a store began to drain.
    // The owner keeps this time, not the link: RepCacheNodeTiming drain.
    uint32_t drain_ms = 60000;
};
std::string encode(const HostConfig&);
// "", or bad_health_path: a path that a request line can carry exactly as
// written, and that Apache does not change before the gate compares it.
constexpr const char* bad_health_path =
    "RepCacheHealthPath takes a path of 1 to 1024 bytes that begins with / but not //, has no . or .. segment and has no %, \\, "
    "space, control character, ?, # or byte above 126";
std::string health_path(const std::string& path);
bool decode(std::string_view, HostConfig&);      // false, and the result unspecified, for anything encode did not make

// Collects directives. Every call returns "" or what is wrong with it.
class Builder {
public:
    std::string node(const std::string& directive, const std::vector<std::string>& args);
    std::string begin_store(const std::string& name);
    std::string store(const std::string& directive, const std::vector<std::string>& args);
    std::string end_store();
    std::string finish();            // cross references and derived values; call once, after the last directive
    bool any() const { return any_; }
    bool has_store(std::string_view name) const;
    HostConfig config;

private:
    struct Names { std::vector<std::pair<std::string, std::string>> contexts; std::string fallback; bool retention = false; };
    bool any_ = false, in_store_ = false;
    std::vector<Names> names_;
    std::vector<std::string> seen_;
};
// Why the node would hold this store Failed for its own settings, or "".
// The node's settings are taken as sound: finish refuses any other. members
// counts this node, so it is 1 for a node without peers.
std::string explain(const rl::StoreSpec&, const rl::Timing&, size_t members);
}  // namespace ro
