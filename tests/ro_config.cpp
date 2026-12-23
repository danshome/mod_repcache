// SPDX-License-Identifier: Apache-2.0
#include "ro_config.hpp"

#include <cstring>
#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "ro_host.h"
#include "rs_check.hpp"

namespace {
ro::Builder sound() {
    ro::Builder b;
    CHECK(b.node("RepCacheNode", {"1"}).empty());
    CHECK(b.node("RepCacheNodePeer", {"3", "/p/three"}).empty() && b.node("RepCacheNodePeer", {"2", "/p/two"}).empty());
    CHECK(b.node("RepCacheNodeTiming", {"peer_wait", "900"}).empty() && b.node("RepCacheNodeLog", {"/log/store"}).empty());
    CHECK(b.begin_store("sessions").empty());
    CHECK(b.store("RepCacheStoreBinding", {"b1"}).empty() && b.store("RepCacheStoreClass", {"small", "64K", "1024"}).empty());
    CHECK(b.store("RepCacheStoreClass", {"large", "2M", "64K"}).empty() && b.store("RepCacheStoreContext", {"big one", "large"}).empty());
    CHECK(b.end_store().empty());
    return b;
}
// Every setting on its own. A field that is added to one of these structs does
// not compile here until it is named, compared and given an edit below.
bool same(const rs::Config& a, const rs::Config& b) {
    const auto& [binding, classes, contexts, default_class, max_context, max_key, tombstone, tolerance, lifetime, grace] = a;
    if (classes.size() != b.classes.size()) return false;
    for (size_t i = 0; i < classes.size(); ++i) {
        const auto& [name, bytes, max_value] = classes[i];
        if (name != b.classes[i].name || bytes != b.classes[i].bytes || max_value != b.classes[i].max_value) return false;
    }
    return binding == b.binding && contexts == b.contexts && default_class == b.default_class && max_context == b.max_context &&
           max_key == b.max_key && tombstone == b.tombstone_seconds && tolerance == b.clock_tolerance &&
           lifetime == b.max_lifetime && grace == b.sweep_grace;
}
bool same(const rl::Timing& a, const rl::Timing& b) {
    const auto& [peer_wait, startup_wait, backoff_min, backoff_max, touch_batch, keepalive, refresh, refresh_stagger, resume_wait,
                 exchange_stall, busy_retry, sweep] = a;
    return peer_wait == b.peer_wait && startup_wait == b.startup_wait && backoff_min == b.backoff_min && backoff_max == b.backoff_max &&
           touch_batch == b.touch_batch && keepalive == b.keepalive && refresh == b.refresh && refresh_stagger == b.refresh_stagger &&
           resume_wait == b.resume_wait && exchange_stall == b.exchange_stall && busy_retry == b.busy_retry && sweep == b.sweep;
}
bool same(const ro::HostConfig& a, const ro::HostConfig& b) {
    const auto& [node, log, endpoint, helper, uid, gid, operator_uid, user, groups, apart_workers, apart_operator, drain_ms] = a;
    const auto& [spec, peers, rotate, wall_offset] = node;
    const auto& [number, members, strict, stores, timing, chunk, generation] = spec;
    const rl::NodeSpec& other = b.node.spec;
    if (peers.size() != b.node.peers.size() || stores.size() != other.stores.size()) return false;
    for (size_t i = 0; i < peers.size(); ++i)
        if (peers[i].node != b.node.peers[i].node || peers[i].enrollment != b.node.peers[i].enrollment) return false;
    for (size_t i = 0; i < stores.size(); ++i) {
        const auto& [name, config, link_allowance] = stores[i];
        if (name != other.stores[i].name || link_allowance != other.stores[i].link_allowance || !same(config, other.stores[i].config))
            return false;
    }
    return log == b.log && endpoint == b.endpoint && helper == b.helper && uid == b.uid && gid == b.gid && operator_uid == b.operator_uid &&
           user == b.user && groups == b.groups && apart_workers == b.apart_workers && apart_operator == b.apart_operator &&
           drain_ms == b.drain_ms &&
           rotate == b.node.rotate_after_s && wall_offset == b.node.wall_offset_ms && number == other.node && members == other.members &&
           strict == other.strict && same(timing, other.timing) && chunk == other.chunk_bytes && generation == other.generation;
}
struct Quiet : rl::Host {
    void ready(uint16_t) override {}
    void drop(uint16_t, rl::Cause, bool) override {}
    void state(unsigned, rl::State, rl::Cause, uint64_t) override {}
    void store(unsigned, std::shared_ptr<rs::Store>) override {}
    void event(rl::Event, unsigned, uint16_t, uint64_t, uint64_t) override {}
};
}  // namespace

int main() {
    {   // what the directives say reaches the node's settings
        ro::Builder b = sound();
        CHECK(b.finish().empty() && b.any() && b.has_store("sessions") && !b.has_store("other"));
        const auto& n = b.config.node.spec;
        CHECK(n.node == 1 && (n.members == std::vector<uint16_t>{1, 2, 3}) && n.timing.peer_wait == 900 && !n.strict);
        const auto& c = n.stores.at(0).config;
        CHECK(c.classes.size() == 2 && c.classes[0].bytes == 65536 && c.classes[1].max_value == 65536 && c.contexts.at(0).second == 1);
        CHECK(c.tombstone_seconds == 86400 + 5 + 120 + 1 && rs::Store::validate(c) == rs::Status::ok);
        ro::HostConfig out;
        const std::string bytes = ro::encode(b.config);
        CHECK(ro::decode(bytes, out) && ro::encode(out) == bytes && out.node.peers.at(1).enrollment == "/p/two");
        for (size_t i = 0; i < bytes.size(); ++i) CHECK(!ro::decode(std::string_view(bytes).substr(0, i), out));
        CHECK(!ro::decode(bytes + "x", out));
    }
    {   // each of these is refused, with a text
        CHECK(!ro::Builder().node("RepCacheNode", {"0"}).empty() && !ro::Builder().node("RepCacheNode", {"65536"}).empty());
        CHECK(!ro::Builder().node("RepCacheNode", {"-1"}).empty() && !ro::Builder().node("RepCacheNode", {"1x"}).empty());
        CHECK(!ro::Builder().node("RepCacheNodeTiming", {"peer_wait", "1201"}).empty());
        CHECK(!ro::Builder().node("RepCacheNodeTiming", {"no_such", "5"}).empty());
        CHECK(!ro::Builder().begin_store("a b").empty() && !ro::Builder().begin_store(std::string(65, 'a')).empty());
        ro::Builder b = sound();
        CHECK(!b.node("RepCacheNode", {"2"}).empty() && !b.begin_store("sessions").empty());
        CHECK(!b.store("RepCacheStoreBinding", {"b"}).empty());                     // outside a block
        CHECK(!b.node("RepCacheNodePeer", {"2", "/p/other"}).empty() && !b.node("RepCacheNodePeer", {"4", "/p/two"}).empty());
    }
    {   // references that lead nowhere
        ro::Builder b = sound(); b.begin_store("t"); b.store("RepCacheStoreContext", {"c", "none"}); b.end_store();
        CHECK(!b.finish().empty());
        ro::Builder s = sound(); s.node("RepCacheNodeSetting", {"strict"}); CHECK(!s.finish().empty());   // two peers
        ro::Builder e; e.node("RepCacheNode", {"1"}); CHECK(!e.finish().empty());
        for (const char* wait : {"2999", "1000"}) {       // the engine refuses the whole node at 6 * peer_wait and above
            ro::Builder t = sound(); t.config.node.spec.timing.peer_wait = 500;
            CHECK(ro::Builder(t).finish().find("resume_wait") != std::string::npos);
            CHECK(t.node("RepCacheNodeTiming", {"resume_wait", wait}).empty() && t.finish().empty());
        }
        ro::Builder none; CHECK(!none.any() && none.finish().empty());
    }
    {   // numbers are digits, and a suffix does not overflow them
        const auto budget = [](const char* text) {
            ro::Builder b = sound();
            b.begin_store("t");
            return b.store("RepCacheStoreClass", {"c", text, "1"}).empty();
        };
        for (const char* good : {"0", "7", "7K", "3G", "4611686018427387904"}) CHECK(budget(good));
        for (const char* bad : {"", "K", "+1", " 1", "1 ", "-1", "1k", "1KK", "0x10", "1.5", "4611686018427387905",
                                "17179869184G", "99999999999999999999", "18446744073709551617"}) CHECK(!budget(bad));
    }
    {   // what may be given once, and what each limit is
        ro::Builder b = sound();
        CHECK(!b.node("RepCacheNodeTiming", {"peer_wait", "800"}).empty() && b.node("RepCacheNodeTiming", {"sweep", "800"}).empty());
        CHECK(!b.node("RepCacheNodeLog", {"/log/two"}).empty() && !b.node("RepCacheNodePeer", {"5", ""}).empty());
        CHECK(b.node("RepCacheNodeSetting", {"available"}).empty() && !b.node("RepCacheNodeSetting", {"strict"}).empty());
        CHECK(!b.node("RepCacheNodeChunk", {"1023"}).empty() && !ro::Builder().node("RepCacheNodeChunk", {"65M"}).empty());
        CHECK(!ro::Builder().node("RepCacheNodeRotate", {"3599"}).empty() && !ro::Builder().node("RepCacheNodeOther", {"1"}).empty());
        CHECK(!ro::Builder().node("RepCacheNode", {}).empty() && !ro::Builder().node("RepCacheNodeTiming", {}).empty());
        CHECK(b.begin_store("t").empty() && b.store("RepCacheStoreClass", {"c", "1M", "1K"}).empty());
        CHECK(!b.store("RepCacheStoreClass", {"c", "1M", "1K"}).empty() && !b.store("RepCacheStoreOther", {"1"}).empty());
        for (int i = 2; i < 256; ++i) CHECK(b.begin_store("s" + std::to_string(i)).empty());
        CHECK(!b.begin_store("last").empty());
        ro::Builder l = sound();
        CHECK(l.begin_store("t").empty() && l.store("RepCacheStoreLimits", {"300", "2K"}).empty());
        CHECK(l.config.node.spec.stores[1].config.max_context == 300 && l.config.node.spec.stores[1].config.max_key == 2048);
        CHECK(!l.store("RepCacheStoreDefault", {""}).empty() && !l.store("RepCacheStoreLifetime", {"4294967296"}).empty());
    }
    {   // what is missing, too much or at odds in the node
        const auto refused = [](int peers, const char* leave_out) {
            ro::Builder b;
            const std::string out = leave_out;
            if (out != "node") b.node("RepCacheNode", {"1"});
            if (out != "log") b.node("RepCacheNodeLog", {"/log"});
            for (int i = 0; i < peers; ++i) b.node("RepCacheNodePeer", {std::to_string(i + 2), "/p/" + std::to_string(i)});
            if (out != "store") { b.begin_store("s"); b.end_store(); }
            if (out == "strict") b.node("RepCacheNodeSetting", {"strict"});
            if (out == "itself") b.node("RepCacheNodePeer", {"1", "/p/self"});
            return !b.finish().empty();
        };
        CHECK(!refused(0, "") && !refused(63, "") && refused(64, ""));
        CHECK(refused(0, "node") && refused(0, "log") && refused(0, "store") && refused(0, "itself"));
        CHECK(refused(0, "strict") && !refused(1, "strict") && refused(2, "strict"));
        ro::Builder b = sound();
        CHECK(b.begin_store("t").empty() && b.store("RepCacheStoreClass", {"a", "1M", "1"}).empty());
        CHECK(b.store("RepCacheStoreClass", {"b", "1M", "1"}).empty() && b.store("RepCacheStoreDefault", {"b"}).empty());
        CHECK(b.store("RepCacheStoreRetention", {"500"}).empty() && b.end_store().empty() && b.finish().empty());
        CHECK(b.config.node.spec.stores.at(1).config.default_class == 1 && b.config.node.spec.stores.at(1).config.tombstone_seconds == 500);
        ro::Builder d = sound();
        d.begin_store("t"); d.store("RepCacheStoreDefault", {"none"}); d.end_store();
        CHECK(!d.finish().empty());
    }
    {   // the drain limit: a node setting of its own, given once, 1 ms to an hour
        ro::Builder b = sound();
        CHECK(b.config.drain_ms == 60000 && ro::HostConfig{}.drain_ms == 60000);
        for (const char* bad : {"0", "3600001", "", "1x", "-1", " 5", "99999999999999999999"}) {
            const std::string wrong = ro::Builder().node("RepCacheNodeTiming", {"drain", bad});
            CHECK(wrong == "RepCacheNodeTiming drain takes milliseconds from 1 to 3600000");
        }
        CHECK(!ro::Builder().node("RepCacheNodeTiming", {"drain"}).empty());
        for (const char* good : {"1", "3600000"}) {
            ro::Builder g = sound();
            CHECK(g.node("RepCacheNodeTiming", {"drain", good}).empty() && g.config.drain_ms == std::stoul(good));
        }
        CHECK(b.node("RepCacheNodeTiming", {"drain", "2500"}).empty() && b.config.drain_ms == 2500);
        CHECK(b.node("RepCacheNodeTiming", {"drain", "2600"}) == "RepCacheNodeTiming drain is given twice" && b.config.drain_ms == 2500);
        CHECK(b.finish().empty() && b.config.node.spec.timing.peer_wait == 900);   // the link's own bounds are not touched
        ro::Builder plain = sound();
        CHECK(plain.finish().empty() && same(plain.config.node.spec.timing, b.config.node.spec.timing));
        ro::HostConfig out;
        const std::string bytes = ro::encode(b.config);
        CHECK(bytes != ro::encode(plain.config) && ro::decode(bytes, out) && out.drain_ms == 2500 && same(out, b.config));
    }
    {   // a health path is a path as a request carries it, and that Apache keeps as it is until the gate
        for (const char* good : {"/", "/health.html", "/a/b/c", "/Health", "/a;b=c", "/a/", "/.well-known/health", "/a.",
                                 "/..a", "/a../b", "/...", "/a/.b/c", "/-._~!$&'()*+,;=:@/azAZ09"})
            CHECK(!ro::health_path(good) && !ro_health_path(good));
        for (const std::string& bad : {std::string(), std::string("health"), std::string("*"), std::string("http://x/health"),
                                       std::string("/a b"), std::string("/a?b"), std::string("/a#b"), std::string("/a\tb"),
                                       std::string("/a\x7f"), std::string("/a\0b", 4), std::string("/\xc3\xa9"), "/" + std::string(1024, 'a'),
                                       std::string("//x"), std::string("//"), std::string("///x"), std::string("/."), std::string("/.."),
                                       std::string("/./x"), std::string("/../x"), std::string("/a/./b"), std::string("/a/../b"),
                                       std::string("/a/."), std::string("/a/.."), std::string("/a/./"), std::string("/%7Ehealth"),
                                       std::string("/%"), std::string("/a%2Fb"), std::string("/?"), std::string("/#"),
                                       std::string("/a\\b"), std::string("/a\\..\\b"), std::string("/a//b"), std::string("/a//"),
                                       std::string("/a{b"), std::string("/a|b"), std::string("/a}b"), std::string("/a\"b"),
                                       std::string("/a<b"), std::string("/a>b"), std::string("/a[b"), std::string("/a]b"),
                                       std::string("/a^b"), std::string("/a`b")}) {
            const char* wrong = ro::health_path(bad);
            CHECK(wrong && std::string(wrong) == "RepCacheHealthPath takes a path of 1 to 1024 bytes that begins with /, has no . or .. "
                                                 "segment and no empty one except at the end, and has only ASCII letters, digits and "
                                                 "/-._~!$&'()*+,;=:@");
        }
        CHECK(!ro::health_path("/" + std::string(1023, 'a')));
        CHECK(ro_health_path("/a//b") && std::strstr(ro_health_path("/a//b"), "RepCacheHealthPath takes a path"));
    }
    {   // the server takes one peer at most, whatever the settings can hold
        for (int peers = 0; peers < 4; ++peers) {
            ro_builder* b = ro_builder_new();
            const auto node = [&](const char* directive, const std::vector<const char*>& a) {
                return ro_node_setting(b, directive, static_cast<int>(a.size()), a.data());
            };
            CHECK(b && !node("RepCacheNode", {"1"}) && !node("RepCacheNodeLog", {"/log"}));
            for (int i = 0; i < peers; ++i)
                CHECK(!node("RepCacheNodePeer", {std::to_string(i + 2).c_str(), ("/p/" + std::to_string(i)).c_str()}));
            CHECK(!ro_store_begin(b, "s") && !ro_store_end(b));
            const char* wrong = ro_finish(b);
            CHECK(peers < 2 ? !wrong : wrong && std::strstr(wrong, "exactly two servers") && std::strstr(wrong, "RepCacheNodePeer"));
            ro_builder_free(b);
        }
    }
    {   // equal bytes mean the same settings, and decode takes no others
        ro::Builder b = sound();
        CHECK(b.finish().empty());
        const std::string bytes = ro::encode(b.config);
        ro::HostConfig c = b.config, out;
        c.node.spec.members = {3, 1, 2};
        CHECK(ro::encode(c) == bytes);                                                  // the order of members says nothing
        CHECK(ro::decode(bytes, out) && same(out, b.config));
        std::vector<std::function<void(ro::HostConfig&)>> edits = {
            [](ro::HostConfig& x) { x.log += "x"; }, [](ro::HostConfig& x) { x.endpoint += "x"; },
            [](ro::HostConfig& x) { x.helper += "x"; }, [](ro::HostConfig& x) { x.user += "x"; },
            [](ro::HostConfig& x) { x.groups = {7, 4000000000u}; },
            [](ro::HostConfig& x) { ++x.uid; }, [](ro::HostConfig& x) { ++x.gid; }, [](ro::HostConfig& x) { ++x.operator_uid; },
            [](ro::HostConfig& x) { x.apart_workers = true; }, [](ro::HostConfig& x) { x.apart_operator = true; },
            [](ro::HostConfig& x) { ++x.drain_ms; },
            [](ro::HostConfig& x) { ++x.node.rotate_after_s; }, [](ro::HostConfig& x) { ++x.node.spec.timing.sweep; },
            [](ro::HostConfig& x) { ++x.node.spec.chunk_bytes; }, [](ro::HostConfig& x) { x.node.spec.strict = true; },
            [](ro::HostConfig& x) { ++x.node.spec.stores[0].link_allowance; },
            [](ro::HostConfig& x) { ++x.node.spec.stores[0].config.sweep_grace; },
            [](ro::HostConfig& x) { ++x.node.spec.node; }, [](ro::HostConfig& x) { x.node.spec.members.push_back(9); },
            [](ro::HostConfig& x) { ++x.node.spec.members.back(); },
            [](ro::HostConfig& x) { ++x.node.peers[0].node; }, [](ro::HostConfig& x) { x.node.peers[1].enrollment += "x"; },
            [](ro::HostConfig& x) { x.node.peers.pop_back(); }, [](ro::HostConfig& x) { std::swap(x.node.peers[0], x.node.peers[1]); },
            [](ro::HostConfig& x) { x.node.spec.stores.push_back(x.node.spec.stores[0]); },
            [](ro::HostConfig& x) { x.node.spec.stores[0].name += "x"; }};
        for (uint32_t rl::Timing::*at : {&rl::Timing::peer_wait, &rl::Timing::startup_wait, &rl::Timing::backoff_min, &rl::Timing::backoff_max,
                                         &rl::Timing::touch_batch, &rl::Timing::keepalive, &rl::Timing::refresh, &rl::Timing::refresh_stagger,
                                         &rl::Timing::resume_wait, &rl::Timing::exchange_stall, &rl::Timing::busy_retry})     // sweep is above
            edits.push_back([at](ro::HostConfig& x) { ++(x.node.spec.timing.*at); });
        const std::vector<std::function<void(rs::Config&)>> of_store = {
            [](rs::Config& x) { x.binding += "x"; }, [](rs::Config& x) { x.classes.pop_back(); },
            [](rs::Config& x) { x.classes[1].name += "x"; }, [](rs::Config& x) { ++x.classes[0].bytes; },
            [](rs::Config& x) { ++x.classes[1].max_value; }, [](rs::Config& x) { std::swap(x.classes[0], x.classes[1]); },
            [](rs::Config& x) { x.contexts.clear(); }, [](rs::Config& x) { x.contexts[0].first += "x"; },
            [](rs::Config& x) { ++x.contexts[0].second; }, [](rs::Config& x) { ++x.default_class; },
            [](rs::Config& x) { ++x.max_context; }, [](rs::Config& x) { ++x.max_key; }, [](rs::Config& x) { ++x.tombstone_seconds; },
            [](rs::Config& x) { ++x.clock_tolerance; }, [](rs::Config& x) { ++x.max_lifetime; }};
        for (const auto& edit : of_store) edits.push_back([edit](ro::HostConfig& x) { edit(x.node.spec.stores[0].config); });
        std::set<std::string> made = {bytes};
        for (const auto& edit : edits) {
            ro::HostConfig x = b.config;
            edit(x);
            const std::string other = ro::encode(x);
            CHECK(made.insert(other).second && ro::decode(other, out) && same(out, x) && ro::encode(out) == other);
        }
        for (size_t i = 0; i < bytes.size(); ++i)
            for (const int bit : {0, 1, 7}) {
                std::string bad = bytes;
                bad[i] = static_cast<char>(bad[i] ^ (1 << bit));
                CHECK(!ro::decode(bad, out) || ro::encode(out) == bad);
            }
    }
    // explain and the engine agree: a text exactly when the store is Failed for its settings
    const std::vector<std::function<void(rl::StoreSpec&, rl::Timing&)>> changes = {
        [](rl::StoreSpec&, rl::Timing&) {},
        [](rl::StoreSpec& s, rl::Timing&) { s.config.binding.clear(); },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.binding.assign(256, 'b'); },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.classes.clear(); },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.classes[0].bytes = 0; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.classes[0].max_value = 80u << 20; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.tombstone_seconds = 120; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.tombstone_seconds = 121; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.sweep_grace = 1; s.config.tombstone_seconds = 46; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.sweep_grace = 1; s.config.tombstone_seconds = 47; },
        [](rl::StoreSpec& s, rl::Timing& t) { s.config.sweep_grace = 1; s.config.tombstone_seconds = 47; t.keepalive = 5200; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.clock_tolerance = 0; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.max_lifetime = 0; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.max_context = 0; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.max_key = 65536; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.contexts = {{"c", 0}, {"c", 0}}; },
        [](rl::StoreSpec& s, rl::Timing&) { s.config.default_class = 9; }};
    unsigned failed = 0;
    for (const auto& change : changes)
        for (const bool peers : {false, true}) {
            rl::NodeSpec n;
            n.node = 1;
            n.generation = 7;
            n.members = peers ? std::vector<uint16_t>{1, 2} : std::vector<uint16_t>{1};
            rl::StoreSpec s;
            s.name = "s";
            s.config.binding = "b";
            s.config.classes = {{"a", 16u << 20, 1024}};
            s.config.tombstone_seconds = 600;
            s.link_allowance = 1ull << 40;                                          // never the reason here
            change(s, n.timing);
            n.stores = {s};
            Quiet host;
            rl::Engine engine(n, host, rl::Now{1000000, 1});
            CHECK((engine.state(0) == rl::State::failed) == !ro::explain(s, n.timing, n.members.size()).empty());
            CHECK(engine.state(0) != rl::State::failed || engine.reason(0) == rl::Cause::config);
            failed += engine.state(0) == rl::State::failed;
        }
    CHECK(failed > 20);
    return 0;
}
