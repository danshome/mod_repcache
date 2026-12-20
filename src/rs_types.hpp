// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>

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
