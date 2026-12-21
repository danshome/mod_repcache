// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The one piece of memory the owner, the Apache parent and the workers share.
// It holds what the gate needs and nothing that comes from a store's contents.
// The owner writes it while it runs. The parent writes it only while no owner
// runs, except for `differs`. Workers have a mapping they cannot write.
namespace ro {
constexpr uint32_t page_magic = 0x52435047, page_version = 1;
constexpr unsigned max_stores = 256, max_name = 64;
constexpr uint64_t stale_ms = 2000;
struct alignas(64) Slot {
    char name[max_name];                 // padded with zero bytes; 64 bytes fill it
    std::atomic<uint8_t> state, cause;   // rl::State, rl::Cause
    std::atomic<uint32_t> attached;      // clients attached now; stays 0 until the client channel exists
    std::atomic<uint64_t> records;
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
    Slot slot[max_stores];
};
static_assert(std::atomic<uint8_t>::is_always_lock_free && std::atomic<uint32_t>::is_always_lock_free &&
              std::atomic<uint64_t>::is_always_lock_free, "the gate reads without a lock");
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
bool admits(const Page*, const Need&, uint64_t now_ms);                       // false for a null page
}  // namespace ro
