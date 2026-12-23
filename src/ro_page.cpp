// SPDX-License-Identifier: Apache-2.0
#include "ro_page.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

#include "rl_engine.hpp"

namespace ro {
namespace {
void clear(Page& p) {
    p.beat_ms.store(0);
    for (Slot& s : p.slot) {
        s.state.store(0);
        s.cause.store(0);
        s.attached.store(0);
        s.records.store(0);
        s.drain_since.store(0);
    }
    p.pid.store(0);
    p.log_failures.store(0);
    p.wants_endpoint.store(0);
    p.drain_ms.store(0);
}
int find(const Page& p, const char* name) {
    if (p.magic.load(std::memory_order_acquire) != page_magic) return -1;
    for (unsigned i = 0; i < p.stores && i < max_stores; ++i)
        if (!std::memcmp(p.slot[i].name, name, max_name)) return static_cast<int>(i);
    return -1;
}
}  // namespace

uint64_t mono_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count()) + 1;
}
void lay_out(Page& p, const std::vector<std::string>& names, uint32_t epoch) {
    clear(p);
    p.magic.store(0);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    p.stores = static_cast<uint32_t>(std::min<size_t>(names.size(), max_stores));
    for (unsigned i = 0; i < max_stores; ++i) {
        std::memset(p.slot[i].name, 0, max_name);
        // A name that is too long is left empty, which no need matches. Cut
        // short it could be taken for another store's.
        if (i < p.stores && names[i].size() <= max_name) std::memcpy(p.slot[i].name, names[i].data(), names[i].size());
    }
    p.version = page_version;
    p.bytes = sizeof(Page);
    p.differs.store(0);
    p.epoch.store(epoch);      // before magic: see admits
    p.magic.store(page_magic);
}
void no_owner(Page& p, uint32_t epoch) {
    clear(p);
    p.epoch.store(epoch);
}
Need need(const Page* p, std::string_view name, bool client) {
    Need n{};
    n.slot = -1;
    n.client = client;
    if (name.empty() || name.size() > max_name) return n;      // a need nothing meets
    std::memcpy(n.name, name.data(), name.size());
    if (p) n.slot = find(*p, n.name);
    return n;
}
// The start is written before the state, so a state of draining comes with its
// start. No start, no limit or a start too far ahead to be of this clock: as
// if the limit had passed.
uint64_t drain_left(const Page& p, const Slot& s, uint64_t now_ms) {
    const uint64_t since = s.drain_since.load(std::memory_order_acquire), limit = p.drain_ms.load(std::memory_order_acquire);
    if (!since || !limit || since > now_ms + stale_ms) return 0;
    const uint64_t end = since + limit;
    return end > now_ms ? end - now_ms : 0;
}
namespace {
bool judge(const Page* p, const Need& n, uint64_t now_ms, bool health) {
    if (!p || !n.name[0] || p->magic.load(std::memory_order_acquire) != page_magic || p->version != page_version ||
        p->bytes != sizeof(Page) || p->stores > max_stores)
        return false;
    // The epoch is read first and again last. A page that was laid out anew in
    // between has another one, so a name of the old layout never goes with a
    // state of the new one.
    const uint32_t epoch = p->epoch.load(std::memory_order_acquire);
    int slot = n.slot;
    if (slot < 0 || static_cast<unsigned>(slot) >= p->stores || std::memcmp(p->slot[slot].name, n.name, max_name))
        slot = find(*p, n.name);
    if (slot < 0) return false;
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t beat = p->beat_ms.load(std::memory_order_acquire);
    if (!beat || (now_ms > beat && now_ms - beat > stale_ms)) return false;
    const Slot& s = p->slot[slot];
    const auto state = static_cast<rl::State>(s.state.load(std::memory_order_acquire));
    if (state != rl::State::serving && (health || state != rl::State::draining || !drain_left(*p, s, now_ms))) return false;
    if (n.client && s.attached.load(std::memory_order_acquire) == 0) return false;
    std::atomic_thread_fence(std::memory_order_acquire);
    return p->epoch.load(std::memory_order_relaxed) == epoch;
}
}  // namespace

bool admits(const Page* p, const Need& n, uint64_t now_ms) { return judge(p, n, now_ms, false); }
bool healthy(const Page* p, const Need& n, uint64_t now_ms) { return judge(p, n, now_ms, true); }
}  // namespace ro
