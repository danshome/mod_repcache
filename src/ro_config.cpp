// SPDX-License-Identifier: Apache-2.0
#include "ro_config.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <set>

#include "ro_page.hpp"
#include "rs_wire.hpp"

namespace ro {
namespace {
bool word(const std::string& s, size_t most) {
    return !s.empty() && s.size() <= most &&
           s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == std::string::npos;
}
// Decimal digits, then for a size one of K, M or G.
bool number(const std::string& s, uint64_t least, uint64_t most, uint64_t& out, bool size = false) {
    std::string d = s;
    uint64_t unit = 1;
    if (size && !d.empty()) {
        const char c = d.back();
        unit = c == 'K' ? 1ull << 10 : c == 'M' ? 1ull << 20 : c == 'G' ? 1ull << 30 : 1;
        if (unit != 1) d.pop_back();
    }
    if (d.empty() || d.size() > 19 || d.find_first_not_of("0123456789") != std::string::npos) return false;
    const uint64_t n = std::stoull(d);
    if (n > std::numeric_limits<uint64_t>::max() / unit) return false;
    out = n * unit;
    return out >= least && out <= most;
}
constexpr uint64_t u32 = std::numeric_limits<uint32_t>::max();
struct Field { const char* name; uint32_t rl::Timing::*at; };
constexpr Field timing[] = {
    {"peer_wait", &rl::Timing::peer_wait}, {"startup_wait", &rl::Timing::startup_wait},
    {"backoff_min", &rl::Timing::backoff_min}, {"backoff_max", &rl::Timing::backoff_max},
    {"touch_batch", &rl::Timing::touch_batch}, {"keepalive", &rl::Timing::keepalive},
    {"refresh", &rl::Timing::refresh}, {"refresh_stagger", &rl::Timing::refresh_stagger},
    {"resume_wait", &rl::Timing::resume_wait}, {"exchange_stall", &rl::Timing::exchange_stall},
    {"busy_retry", &rl::Timing::busy_retry}, {"sweep", &rl::Timing::sweep}};
static_assert(sizeof(rl::Timing) == std::size(timing) * sizeof(uint32_t), "every timing has a name here");

struct Out {
    std::string bytes;
    void n(uint64_t v) { for (int i = 7; i >= 0; --i) bytes.push_back(static_cast<char>(v >> (8 * i))); }
    void s(const std::string& v) { n(v.size()); bytes += v; }
};
struct In {
    std::string_view left;
    bool ok = true;
    uint64_t n() {
        if (left.size() < 8) { ok = false; return 0; }
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = v << 8 | static_cast<unsigned char>(left[i]);
        left.remove_prefix(8);
        return v;
    }
    std::string s() {
        const uint64_t size = n();
        if (!ok || size > left.size()) { ok = false; return {}; }
        std::string v(left.substr(0, size));
        left.remove_prefix(size);
        return v;
    }
    // Nothing that is counted takes less than eight bytes.
    uint64_t count(uint64_t most) {
        const uint64_t v = n();
        if (v > most || v > left.size() / 8) ok = false;
        return ok ? v : 0;
    }
};
constexpr uint64_t format = 0x7265706f776e0002;   // 2: the drain limit
constexpr uint64_t longest_drain_ms = 3600000;
}  // namespace

std::string encode(const HostConfig& c) {
    Out o;
    const rl::NodeSpec& n = c.node.spec;
    o.n(format);
    o.n(n.node);
    std::vector<uint16_t> members = n.members;
    std::sort(members.begin(), members.end());
    o.n(members.size());
    for (uint16_t m : members) o.n(m);
    o.n(n.strict);
    o.n(n.chunk_bytes);
    for (const Field& f : timing) o.n(n.timing.*f.at);
    o.n(c.node.rotate_after_s);
    o.n(c.node.peers.size());
    for (const auto& p : c.node.peers) { o.n(p.node); o.s(p.enrollment); }
    o.n(n.stores.size());
    for (const auto& s : n.stores) {
        const rs::Config& k = s.config;
        o.s(s.name);
        o.n(s.link_allowance);
        o.s(k.binding);
        o.n(k.classes.size());
        for (const auto& l : k.classes) { o.s(l.name); o.n(l.bytes); o.n(l.max_value); }
        o.n(k.contexts.size());
        for (const auto& x : k.contexts) { o.s(x.first); o.n(x.second); }
        o.n(k.default_class);
        o.n(k.max_context);
        o.n(k.max_key);
        o.n(static_cast<uint64_t>(k.tombstone_seconds));
        o.n(static_cast<uint64_t>(k.clock_tolerance));
        o.n(k.max_lifetime);
        o.n(k.sweep_grace);
    }
    o.s(c.log);
    o.s(c.endpoint);
    o.s(c.helper);
    o.s(c.user);
    o.n(c.groups.size());
    for (uint32_t g : c.groups) o.n(g);
    o.n(c.uid);
    o.n(c.gid);
    o.n(c.operator_uid);
    o.n(c.apart_workers);
    o.n(c.apart_operator);
    o.n(c.drain_ms);
    return o.bytes;
}

bool decode(std::string_view bytes, HostConfig& c) {
    In i{bytes};
    c = HostConfig{};
    rl::NodeSpec& n = c.node.spec;
    if (i.n() != format) return false;
    n.node = static_cast<uint16_t>(i.n());
    for (uint64_t k = i.count(65535); k && i.ok; --k) n.members.push_back(static_cast<uint16_t>(i.n()));
    n.strict = i.n() != 0;
    n.chunk_bytes = static_cast<uint32_t>(i.n());
    for (const Field& f : timing) n.timing.*f.at = static_cast<uint32_t>(i.n());
    c.node.rotate_after_s = i.n();
    for (uint64_t k = i.count(65535); k && i.ok; --k) {
        rl::PeerSpec p;
        p.node = static_cast<uint16_t>(i.n());
        p.enrollment = i.s();
        c.node.peers.push_back(std::move(p));
    }
    for (uint64_t k = i.count(max_stores); k && i.ok; --k) {
        rl::StoreSpec s;
        s.name = i.s();
        s.link_allowance = i.n();
        s.config.binding = i.s();
        for (uint64_t m = i.count(65535); m && i.ok; --m) {
            rs::ClassConfig l;
            l.name = i.s();
            l.bytes = i.n();
            l.max_value = static_cast<uint32_t>(i.n());
            s.config.classes.push_back(std::move(l));
        }
        for (uint64_t m = i.count(1u << 20); m && i.ok; --m) {
            std::string name = i.s();
            s.config.contexts.emplace_back(std::move(name), static_cast<unsigned>(i.n()));
        }
        s.config.default_class = static_cast<unsigned>(i.n());
        s.config.max_context = static_cast<uint32_t>(i.n());
        s.config.max_key = static_cast<uint32_t>(i.n());
        s.config.tombstone_seconds = static_cast<int64_t>(i.n());
        s.config.clock_tolerance = static_cast<int64_t>(i.n());
        s.config.max_lifetime = static_cast<uint32_t>(i.n());
        s.config.sweep_grace = static_cast<uint32_t>(i.n());
        n.stores.push_back(std::move(s));
    }
    c.log = i.s();
    c.endpoint = i.s();
    c.helper = i.s();
    c.user = i.s();
    for (uint64_t k = i.count(65536); k && i.ok; --k) c.groups.push_back(static_cast<uint32_t>(i.n()));
    c.uid = static_cast<uint32_t>(i.n());
    c.gid = static_cast<uint32_t>(i.n());
    c.operator_uid = static_cast<uint32_t>(i.n());
    c.apart_workers = i.n() != 0;
    c.apart_operator = i.n() != 0;
    c.drain_ms = static_cast<uint32_t>(i.n());
    // A number cut to its field, a flag other than 0 or 1 and members out of
    // order all read as something, but not as what encode writes for it.
    return i.ok && i.left.empty() && encode(c) == bytes;
}

std::string Builder::node(const std::string& d, const std::vector<std::string>& a) {
    any_ = true;
    rl::NodeSpec& n = config.node.spec;
    uint64_t v = 0;
    const bool repeats = d == "RepCacheNodePeer" || d == "RepCacheNodeTiming";
    const std::string once = d == "RepCacheNodeTiming" && !a.empty() ? d + " " + a[0] : d;
    if (d != "RepCacheNodePeer") {
        if (std::find(seen_.begin(), seen_.end(), once) != seen_.end()) return once + " is given twice";
        seen_.push_back(once);
    }
    if (a.size() != (repeats ? 2u : 1u)) return d + (repeats ? " takes two arguments" : " takes one argument");
    if (d == "RepCacheNode") {
        if (!number(a[0], 1, 65535, v)) return "RepCacheNode takes a number from 1 to 65535";
        n.node = static_cast<uint16_t>(v);
    } else if (d == "RepCacheNodePeer") {
        if (!number(a[0], 1, 65535, v)) return "RepCacheNodePeer takes a node number from 1 to 65535";
        if (a[1].empty()) return "RepCacheNodePeer needs the peer's enrollment directory";
        for (const auto& p : config.node.peers)
            if (p.node == v || p.enrollment == a[1]) return "RepCacheNodePeer names a node or a directory twice";
        config.node.peers.push_back({static_cast<uint16_t>(v), a[1]});
    } else if (d == "RepCacheNodeSetting") {
        if (a[0] != "available" && a[0] != "strict") return "RepCacheNodeSetting takes available or strict";
        n.strict = a[0] == "strict";
    } else if (d == "RepCacheNodeTiming" && a[0] == "drain") {
        if (!number(a[1], 1, longest_drain_ms, v))
            return "RepCacheNodeTiming drain takes milliseconds from 1 to " + std::to_string(longest_drain_ms);
        config.drain_ms = static_cast<uint32_t>(v);
    } else if (d == "RepCacheNodeTiming") {
        const auto f = std::find_if(std::begin(timing), std::end(timing), [&](const Field& t) { return a[0] == t.name; });
        if (f == std::end(timing)) return "RepCacheNodeTiming does not know " + a[0];
        // The web server gives a process it started 3 seconds to leave, and
        // the owner's planned leave takes up to twice this.
        const uint64_t most = a[0] == "peer_wait" ? 1200 : u32;
        if (!number(a[1], 1, most, v)) return "RepCacheNodeTiming " + a[0] + " takes milliseconds from 1 to " + std::to_string(most);
        n.timing.*f->at = static_cast<uint32_t>(v);
    } else if (d == "RepCacheNodeChunk") {
        if (!number(a[0], 1024, 64u << 20, v, true)) return "RepCacheNodeChunk takes 1024 bytes to 64M";
        n.chunk_bytes = static_cast<uint32_t>(v);
    } else if (d == "RepCacheNodeRotate") {
        if (!number(a[0], 3600, u32, v)) return "RepCacheNodeRotate takes seconds, 3600 or more";
        config.node.rotate_after_s = v;
    } else if (d == "RepCacheNodeLog") {
        config.log = a[0];
    } else if (d == "RepCacheNodeEndpoint") {
        config.endpoint = a[0];
    } else if (d == "RepCacheNodeHelper") {
        config.helper = a[0];
    } else {
        return "unknown setting " + d;
    }
    return {};
}

std::string Builder::begin_store(const std::string& name) {
    any_ = true;
    if (!word(name, max_name)) return "a store name is 1 to 64 letters, digits, dots, dashes or underscores";
    if (has_store(name)) return "store " + name + " is defined twice";
    if (config.node.spec.stores.size() == max_stores) return "a node holds at most 256 stores";
    rl::StoreSpec s;
    s.name = name;
    config.node.spec.stores.push_back(std::move(s));
    names_.emplace_back();
    in_store_ = true;
    return {};
}

std::string Builder::store(const std::string& d, const std::vector<std::string>& a) {
    if (!in_store_) return d + " belongs inside <RepCacheStore>";
    rl::StoreSpec& s = config.node.spec.stores.back();
    Names& names = names_.back();
    uint64_t v = 0, w = 0;
    auto want = [&](size_t count) { return a.size() == count; };
    if (d == "RepCacheStoreClass") {
        if (!want(3) || !word(a[0], max_name) || !number(a[1], 0, 1ull << 62, v, true) || !number(a[2], 0, u32, w, true))
            return "RepCacheStoreClass takes a name, a budget and the largest value in bytes";
        for (const auto& c : s.config.classes)
            if (c.name == a[0]) return "class " + a[0] + " is defined twice in store " + s.name;
        s.config.classes.push_back({a[0], v, static_cast<uint32_t>(w)});
        return {};
    }
    if (d == "RepCacheStoreContext") {
        if (!want(2) || a[0].empty()) return "RepCacheStoreContext takes an exact context name and a class";
        names.contexts.emplace_back(a[0], a[1]);
        return {};
    }
    if (d == "RepCacheStoreLimits") {
        if (!want(2) || !number(a[0], 0, u32, v, true) || !number(a[1], 0, u32, w, true))
            return "RepCacheStoreLimits takes the largest context and key in bytes";
        s.config.max_context = static_cast<uint32_t>(v);
        s.config.max_key = static_cast<uint32_t>(w);
        return {};
    }
    if (!want(1)) return d + " takes one argument";
    if (d == "RepCacheStoreBinding") { s.config.binding = a[0]; return {}; }
    if (d == "RepCacheStoreDefault") {
        if (a[0].empty()) return "RepCacheStoreDefault takes the name of a class";
        names.fallback = a[0];
        return {};
    }
    if (!number(a[0], 0, d == "RepCacheStoreLinkAllowance" ? 1ull << 62 : u32, v, d == "RepCacheStoreLinkAllowance"))
        return d + " takes a whole number";
    if (d == "RepCacheStoreLifetime") s.config.max_lifetime = static_cast<uint32_t>(v);
    else if (d == "RepCacheStoreRetention") { s.config.tombstone_seconds = static_cast<int64_t>(v); names.retention = true; }
    else if (d == "RepCacheStoreTolerance") s.config.clock_tolerance = static_cast<int64_t>(v);
    else if (d == "RepCacheStoreGrace") s.config.sweep_grace = static_cast<uint32_t>(v);
    else if (d == "RepCacheStoreLinkAllowance") s.link_allowance = v;
    else return "unknown setting " + d;
    return {};
}
std::string Builder::end_store() { in_store_ = false; return {}; }

bool Builder::has_store(std::string_view name) const {
    for (const auto& s : config.node.spec.stores)
        if (s.name == name) return true;
    return false;
}

std::string Builder::finish() {
    if (!any_) return {};
    rl::NodeSpec& n = config.node.spec;
    if (!n.node) return "stores need RepCacheNode";
    if (n.stores.empty()) return "RepCacheNode needs at least one <RepCacheStore>";
    if (config.log.empty()) return "stores need RepCacheNodeLog";
    n.members = {n.node};
    for (const auto& p : config.node.peers) {
        if (p.node == n.node) return "RepCacheNodePeer names this node";
        n.members.push_back(p.node);
    }
    if (n.members.size() > 64) return "a node has at most 63 peers";
    if (n.strict && n.members.size() != 2) return "RepCacheNodeSetting strict needs exactly one peer";
    std::sort(n.members.begin(), n.members.end());
    for (size_t i = 0; i < n.stores.size(); ++i) {
        rs::Config& c = n.stores[i].config;
        auto index = [&](const std::string& name) {
            for (size_t k = 0; k < c.classes.size(); ++k)
                if (c.classes[k].name == name) return static_cast<int>(k);
            return -1;
        };
        for (const auto& x : names_[i].contexts) {
            const int k = index(x.second);
            if (k < 0) return "store " + n.stores[i].name + " has no class " + x.second;
            c.contexts.emplace_back(x.first, static_cast<unsigned>(k));
        }
        if (!names_[i].fallback.empty()) {
            const int k = index(names_[i].fallback);
            if (k < 0) return "store " + n.stores[i].name + " has no class " + names_[i].fallback;
            c.default_class = static_cast<unsigned>(k);
        }
        if (!names_[i].retention)
            c.tombstone_seconds = int64_t{c.max_lifetime} + c.clock_tolerance + 2 * int64_t{c.sweep_grace} + 1;
    }
    // A node the engine refuses as a whole holds every store Failed, so nothing
    // of that kind may get past the configuration test.
    if (uint64_t{n.timing.resume_wait} >= 6 * uint64_t{n.timing.peer_wait})
        return "RepCacheNodeTiming resume_wait must be less than 6 times peer_wait";
    rl::NodeSpec whole = n;
    whole.generation = 1;
    if (rl::Engine::validate(whole) != rl::Cause::none) return "the node settings do not hold together";
    return {};
}

const char* health_path(std::string_view path) noexcept {
    // A path that no request matches would answer as any other page, 200 also
    // while a store drains. So only the characters that RFC 3986 allows in a
    // path are taken, without %: a client, a proxy or Apache may change any
    // other, an escape, an empty segment or a . or .. one on the way.
    constexpr std::string_view allowed = "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@";
    constexpr const char* wrong =
        "RepCacheHealthPath takes a path of 1 to 1024 bytes that begins with /, has no . or .. segment and no empty one except "
        "at the end, and has only letters, digits and /-._~!$&'()*+,;=:@";
    if (path.empty() || path.size() > 1024 || path[0] != '/' || path.find_first_not_of(allowed) != path.npos) return wrong;
    for (size_t at = 0, end; at < path.size(); at = end) {
        end = std::min(path.find('/', at + 1), path.size());
        const std::string_view segment = path.substr(at + 1, end - at - 1);
        if (segment == "." || segment == ".." || (segment.empty() && end < path.size())) return wrong;
    }
    return nullptr;
}

std::string explain(const rl::StoreSpec& s, const rl::Timing& t, size_t members) {
    const rs::Config& c = s.config;
    if (c.binding.empty() || c.binding.size() > 255) return "the binding must be 1 to 255 bytes";
    if (c.classes.empty()) return "a store needs at least one class";
    if (c.max_lifetime == 0) return "the lifetime must not be 0";
    if (c.tombstone_seconds < 2) return "the retention must be at least 2 seconds";
    if (2 * uint64_t{c.sweep_grace} >= static_cast<uint64_t>(c.tombstone_seconds))
        return "the retention must be more than twice the sweep grace";
    // Half of it, 500 ms for each second, must be longer than the three together.
    if (static_cast<uint64_t>(c.tombstone_seconds) <=
        (uint64_t{t.exchange_stall} + t.resume_wait + 2 * uint64_t{t.keepalive}) / 500)
        return "the retention is too short for exchange_stall, resume_wait and keepalive";
    if (members > 1 && c.clock_tolerance == 0) return "a store that has peers needs a clock tolerance";
    if (c.max_context == 0 || c.max_context > 65535 || c.max_key == 0 || c.max_key > 65535)
        return "the context and key limits must be 1 to 65535 bytes";
    for (const auto& k : c.classes) {
        if (k.bytes == 0) return "class " + k.name + " has no budget";
        if (uint64_t{c.max_context} + c.max_key + k.max_value > rs::max_item) return "class " + k.name + " allows values that are too large";
    }
    std::set<std::string_view> names;
    for (const auto& x : c.contexts)
        if (!names.insert(x.first).second) return "a context is given to a class twice";
    if (rs::Store::validate(c) != rs::Status::ok) return "the settings do not hold together";
    return {};
}
}  // namespace ro
