// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The one piece of memory the owner, the Apache parent and the workers share.
// It holds what the gate needs and nothing that comes from a store's contents.
// The owner writes it while it runs. The parent writes it only while no owner
// runs, except for `differs`. Workers have a mapping they cannot write.
namespace ro {
// Version 2 added draining. A worker does not trust a page of another version:
// its gate stays closed.
constexpr uint32_t page_magic = 0x52435047, page_version = 2;
constexpr unsigned max_stores = 256, max_name = 64;
constexpr uint64_t stale_ms = 2000;
struct alignas(64) Slot {
    char name[max_name];                 // padded with zero bytes; 64 bytes fill it
    std::atomic<uint8_t> state, cause;   // rl::State, rl::Cause
    std::atomic<uint32_t> attached;      // clients attached now; stays 0 until the client channel exists
    std::atomic<uint64_t> records;
    // mono_ms() when the store last began to drain, written before the state
    // and read only while the state is draining; 0 when it never did
    std::atomic<uint64_t> drain_since;
};
struct Page {
    std::atomic<uint32_t> magic;         // 0 while the names are being written
    uint32_t version, bytes, stores;
    std::atomic<uint64_t> beat_ms;       // mono_ms() when the owner last showed life; 0 when there is none
    std::atomic<uint32_t> epoch, pid;    // epoch: one for each start of an owner
    std::atomic<uint32_t> log_failures;
    std::atomic<uint8_t> differs;        // the configuration now read is not the one the owner runs
    std::atomic<uint8_t> wants_endpoint; // the owner has none. On Unix its account cannot open one and the parent can; on
                                         // Windows it tries again by itself and the parent only says so
    std::atomic<uint32_t> drain_ms;      // how long a draining store admits, from the settings the owner runs; 0: not at all
    Slot slot[max_stores];
};
static_assert(std::atomic<uint8_t>::is_always_lock_free && std::atomic<uint32_t>::is_always_lock_free &&
              std::atomic<uint64_t>::is_always_lock_free, "the gate reads without a lock");
// The offsets, too: the fields of version 2 took what was padding, so the
// sizes are those of version 1.
static_assert(offsetof(Slot, drain_since) == 80 && sizeof(Slot) == 128 && offsetof(Page, drain_ms) == 40 &&
              offsetof(Page, slot) == 64 && sizeof(Page) == 64 + max_stores * 128,
              "the shared page changed: raise page_version, THIS_LAYOUT in ro_unix.c and RO_WIN_LAYOUT in ro_windows.h");
struct Need {                            // one store a host requires, as a worker keeps it
    char name[max_name];                 // padded like Slot::name; what decides
    int slot;                            // where it was when the worker started, or -1; only a hint
    int client;
};

uint64_t mono_ms();                      // the same clock in every process of the machine; never 0
// Both are for the parent, while no owner runs.
void lay_out(Page&, const std::vector<std::string>& names, uint32_t epoch);   // new settings: names and all
void no_owner(Page&, uint32_t epoch);    // no life, no states; names, magic and differs stay
Need need(const Page*, std::string_view name, bool client);
// Milliseconds until the gate of a store that drains closes; 0 when it is
// closed. The caller knows that the store drains.
uint64_t drain_left(const Page&, const Slot&, uint64_t now_ms);
// Both false for a null page and without a live owner. admits is the gate's:
// a store that serves, or one that drains and began less than drain_ms ago.
// healthy is the health path's: a store that serves, and nothing else.
bool admits(const Page*, const Need&, uint64_t now_ms);
bool healthy(const Page*, const Need&, uint64_t now_ms);
}  // namespace ro
