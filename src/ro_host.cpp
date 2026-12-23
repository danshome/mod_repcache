// SPDX-License-Identifier: Apache-2.0
#include "ro_host.h"

#include <cstddef>
#include <cstring>
#include <list>
#include <set>
#include <string>
#include <utility>
#include <vector>
#ifdef REPCACHE_STAND_IN
#include <cstdlib>
#include <fstream>
#endif

#include "ro_config.hpp"
#include "ro_page.hpp"

struct ro_builder {
    ro::Builder b;
    std::string bytes;
    std::list<std::string> texts;   // a list: what was handed out stays where it is
    bool incomplete = false;        // the accounts could not be stored, so nothing may run with these settings
    const char* keep(std::string text) {
        if (text.empty()) return nullptr;
        texts.push_back(std::move(text));
        return texts.back().c_str();
    }
};
static_assert(sizeof(ro_need) == sizeof(ro::Need) && alignof(ro_need) == alignof(ro::Need) &&
              sizeof(ro_need::name) == sizeof(ro::Need::name) && offsetof(ro_need, name) == offsetof(ro::Need, name) &&
              offsetof(ro_need, slot) == offsetof(ro::Need, slot) && offsetof(ro_need, client) == offsetof(ro::Need, client),
              "ro_need is ro::Need");
namespace {
#ifdef REPCACHE_STAND_IN
// Read by every binary that hosts a node, so the packager finds the text.
const char* volatile test_build = "REPCACHE_STAND_IN";
#endif
ro::Page* page(ro_page* p) { return reinterpret_cast<ro::Page*>(p); }
const ro::Page* page(const ro_page* p) { return reinterpret_cast<const ro::Page*>(p); }
std::vector<std::string> words(int argc, const char* const* argv) { return {argv, argv + argc}; }
template <class F> const char* guarded(ro_builder* b, F f) {
    try { return b->keep(f()); } catch (...) { return "out of memory"; }
}
// Whether every need is met, all at the time of the call.
int all_meet(const ro_page* p, const ro_need* needs, int count, bool (*meets)(const ro::Page*, const ro::Need&, uint64_t)) {
    if (!p) return 0;
    const uint64_t now = ro::mono_ms();
    for (int i = 0; i < count; ++i)
        if (!meets(page(p), reinterpret_cast<const ro::Need&>(needs[i]), now)) return 0;
    return 1;
}
}  // namespace

extern "C" {
ro_builder* ro_builder_new(void) {
#ifdef REPCACHE_STAND_IN
    if (!test_build) return nullptr;
#endif
    try { return new ro_builder; } catch (...) { return nullptr; }
}
void ro_builder_free(ro_builder* b) { delete b; }
const char* ro_node_setting(ro_builder* b, const char* d, int argc, const char* const* argv) {
    return guarded(b, [&] { return b->b.node(d, words(argc, argv)); });
}
const char* ro_store_begin(ro_builder* b, const char* name) { return guarded(b, [&] { return b->b.begin_store(name); }); }
const char* ro_store_setting(ro_builder* b, const char* d, int argc, const char* const* argv) {
    return guarded(b, [&] { return b->b.store(d, words(argc, argv)); });
}
const char* ro_store_end(ro_builder* b) { return guarded(b, [&] { return b->b.end_store(); }); }
const char* ro_finish(ro_builder* b) {
    return guarded(b, [&]() -> std::string {
        // The settings can hold more, and so can what is made of them.
        if (b->b.config.node.peers.size() > 1)
            return "this release supports exactly two servers, so RepCacheNodePeer can be given only once";
        return b->b.finish();
    });
}
int ro_any(const ro_builder* b) { return b && b->b.any(); }
int ro_has_store(const ro_builder* b, const char* name) { return b && b->b.has_store(name); }
const char* ro_endpoint(const ro_builder* b) { return b->b.config.endpoint.empty() ? nullptr : b->b.config.endpoint.c_str(); }
const char* ro_helper(const ro_builder* b) { return b->b.config.helper.empty() ? nullptr : b->b.config.helper.c_str(); }
void ro_accounts(ro_builder* b, const char* user, uint32_t uid, uint32_t gid, uint32_t operator_uid, int apart_workers,
                 int apart_operator, const char* endpoint) {
    auto& c = b->b.config;
    c.uid = uid;
    c.gid = gid;
    c.operator_uid = operator_uid;
    c.apart_workers = apart_workers != 0;
    c.apart_operator = apart_operator != 0;
    b->incomplete = true;
    try {
        c.user = user ? user : "";
        // A copy: the text may be the one ro_endpoint gave.
        std::string at = endpoint ? endpoint : "";
        c.endpoint = std::move(at);
        b->incomplete = false;
    } catch (...) {}
}
void ro_groups(ro_builder* b, const uint32_t* groups, size_t count) {
    // In one order, so that the same groups are the same bytes.
    try {
        std::set<uint32_t> all(groups, groups + count);
        b->b.config.groups.assign(all.begin(), all.end());
    } catch (...) { b->incomplete = true; }
}
unsigned ro_stores(const ro_builder* b) { return static_cast<unsigned>(b->b.config.node.spec.stores.size()); }
const char* ro_store_problem(ro_builder* b, unsigned i, const char** name) {
    const auto& n = b->b.config.node.spec;
    *name = n.stores[i].name.c_str();
    return guarded(b, [&] { return ro::explain(n.stores[i], n.timing, n.members.size()); });
}
uint32_t ro_leave_ms(const ro_builder* b) { return 2 * b->b.config.node.spec.timing.peer_wait; }
const char* ro_encoded(ro_builder* b, size_t* length) {
    *length = 0;
    if (b->incomplete) return nullptr;
    try { b->bytes = ro::encode(b->b.config); } catch (...) { return nullptr; }
    *length = b->bytes.size();
    return b->bytes.data();
}
int ro_accounts_differ(const ro_builder* b, const char* encoded, size_t length) {
    try {
        ro::HostConfig c;
        const auto& n = b->b.config;
        return ro::decode({encoded, length}, c) &&
               (c.uid != n.uid || c.gid != n.gid || c.user != n.user || c.operator_uid != n.operator_uid);
    } catch (...) { return 0; }
}

size_t ro_page_bytes(void) { return sizeof(ro::Page); }
int ro_page_lay_out(ro_page* p, const char* encoded, size_t length, uint32_t epoch) {
    try {
        ro::HostConfig c;
        if (!ro::decode({encoded, length}, c)) return 0;
        std::vector<std::string> names;
        for (const auto& s : c.node.spec.stores) names.push_back(s.name);
        ro::lay_out(*page(p), names, epoch);
        return 1;
    } catch (...) { return 0; }
}
void ro_page_no_owner(ro_page* p, uint32_t epoch) { ro::no_owner(*page(p), epoch); }
void ro_page_differs(ro_page* p, int v) { page(p)->differs.store(v != 0); }
uint64_t ro_page_beat(const ro_page* p) { return page(p)->beat_ms.load(); }
uint32_t ro_page_log_failures(const ro_page* p) { return page(p)->log_failures.load(); }
int ro_page_wants_endpoint(const ro_page* p) { return page(p)->wants_endpoint.load() != 0; }
void ro_need_set(ro_need* n, const ro_page* p, const char* name, int client) {
    const ro::Need made = ro::need(page(p), name, client != 0);
    std::memcpy(n, &made, sizeof *n);
}
int ro_admits(const ro_page* p, const ro_need* needs, int count) { return all_meet(p, needs, count, ro::admits); }
int ro_healthy(const ro_page* p, const ro_need* needs, int count) { return all_meet(p, needs, count, ro::healthy); }
const char* ro_health_path(const char* path) { return ro::health_path(path); }
uint64_t ro_mono_ms(void) { return ro::mono_ms(); }
#ifdef REPCACHE_STAND_IN
unsigned ro_test_layout(unsigned own) {
    try {
        const char* name = std::getenv("REPCACHE_STAND_IN_LAYOUT");
        if (!name) return own;
        std::ifstream file(name);
        unsigned given = 0;
        return file >> std::hex >> given ? given : own;
    } catch (...) { return own; }
}
#endif
}
