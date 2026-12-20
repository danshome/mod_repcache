// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace rs {

enum class Status { ok, missing, exists, conflict, no_room, too_large, invalid, corrupt };

// Write stamp, ordered by (ms, counter, node).
struct Stamp {
    uint64_t ms = 0;
    uint32_t counter = 0;
    uint16_t node = 0;
    bool zero() const { return ms == 0 && counter == 0 && node == 0; }
};

inline bool operator<(const Stamp& a, const Stamp& b) {
    if (a.ms != b.ms) return a.ms < b.ms;
    if (a.counter != b.counter) return a.counter < b.counter;
    return a.node < b.node;
}
inline bool operator==(const Stamp& a, const Stamp& b) {
    return a.ms == b.ms && a.counter == b.counter && a.node == b.node;
}

// One unit of replication: a record, a tombstone, a context tombstone, a touch
// or a husk. A husk is what is left of a record that expired: its identity
// (incarnation, version and value stamp) without its value.
struct Item {
    enum Kind : uint8_t { record = 1, tombstone = 2, context_tombstone = 3, touch = 4, husk = 5 };
    Kind kind = record;
    std::string context, key, value;  // key empty for context_tombstone and touch; value only for record
    int32_t version = 0;              // record and husk only
    int64_t expires = 0;              // record: own expiry; touch: the expiry it sets
    Stamp incarnation;                // record and husk only: stamp of the record's create
    Stamp stamp;                      // record and husk: value stamp; tombstones and touch: their own stamp
    int64_t keep_until = 0;           // tombstones and husk only
};

// A budget class: a byte budget and the largest value a record may hold.
struct ClassConfig {
    std::string name;
    uint64_t bytes;
    uint32_t max_value;
};

struct Config {
    std::string binding;                                     // 1..255 bytes
    std::vector<ClassConfig> classes;                        // at least one
    std::vector<std::pair<std::string, unsigned>> contexts;  // exact context name -> class index
    unsigned default_class = 0;                              // every other context
    uint32_t max_context = 255, max_key = 1024;
    int64_t tombstone_seconds = 0;                           // required, >= 2
    int64_t clock_tolerance = 5;                             // whole seconds, >= 0
    uint32_t max_lifetime = 86400;                           // seconds, > 0: how far ahead an expiry may lie
    // Seconds a record stays held after it expired before sweep removes it.
    // Must be below half of tombstone_seconds.
    uint32_t sweep_grace = 60;
};

// One operation on the store. The stamp is assigned by the caller's Clock.
struct Op {
    enum Kind : uint8_t { create = 1, update, remove, remove_context, touch };
    Kind kind = create;
    std::string context, key, value;
    int64_t expires = 0;
    int32_t expected_version = 0;  // update only; 0 means unconditional
    Stamp stamp;
};

// Hybrid logical clock. Not thread-safe; the caller supplies wall time.
class Clock {
public:
    explicit Clock(uint16_t node) : node_(node) {}

    // Strictly greater than every stamp issued or observed so far.
    Stamp next(uint64_t wall_ms) {
        if (wall_ms > last_ms_) {
            last_ms_ = wall_ms;
            last_counter_ = 0;
        } else if (last_counter_ == UINT32_MAX) {
            ++last_ms_;
            last_counter_ = 0;
        } else {
            ++last_counter_;
        }
        return Stamp{last_ms_, last_counter_, node_};
    }

    // Folds a remote stamp into the clock. Returns false, leaving the clock
    // unchanged, when the stamp is more than tolerance_ms ahead of wall_ms.
    bool observe(const Stamp& remote, uint64_t wall_ms, uint64_t tolerance_ms) {
        if (remote.ms > wall_ms && remote.ms - wall_ms > tolerance_ms) return false;
        if (remote.ms > last_ms_ || (remote.ms == last_ms_ && remote.counter > last_counter_)) {
            last_ms_ = remote.ms;
            last_counter_ = remote.counter;
        }
        return true;
    }

private:
    uint16_t node_;
    uint64_t last_ms_ = 0;
    uint32_t last_counter_ = 0;
};

}  // namespace rs
