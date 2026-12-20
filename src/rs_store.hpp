// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

#include "rs_types.hpp"

namespace rs {

constexpr uint64_t record_overhead = 128, tombstone_overhead = 64;

// Bytes a live record charges to its class: its own cost plus the reserve that
// lets its tombstone fit later.
uint64_t record_cost(size_t context, size_t key, size_t value);
// Bytes a context's touch entry charges to the context's class while the
// context holds no records: one tombstone's cost. It is never more than the
// cost of the record whose removal left the context empty, so it always fits.
uint64_t touch_cost(size_t context);

struct ReadResult {
    Status status = Status::missing;
    int32_t version = 0;
    int64_t expires = 0;
    std::string value;
};

struct ClassUsage {
    uint64_t used = 0, limit = 0, records = 0, tombstones = 0, refused = 0;
};

// In-process store. Time is always passed in; the store never reads a clock.
class Store {
public:
    // invalid when the configuration breaks any rule the store depends on.
    static Status validate(const Config&);
    explicit Store(Config);  // the caller validates first

    ReadResult read(std::string_view context, std::string_view key, int64_t now) const;
    // The verdict apply would give; changes nothing.
    Status check(const Op&, int64_t now) const;
    Status apply(const Op&, int64_t now, int32_t* version = nullptr);
    // Frees every record whose effective expiry is <= now, then drops a context's
    // touch entry only when the context has no records and the touch's own
    // expiry is <= now. Nothing else drops a touch entry: it outlives
    // remove_context and the removal of the context's last record, so a record
    // arriving later with an older stamp is still covered. While its context
    // holds records a touch entry is free, since those records are charged; once
    // the context is empty it is charged touch_cost to the context's class, so
    // kept touch entries stay inside the class budget.
    void sweep(int64_t now);
    ClassUsage usage(unsigned class_index) const;
    uint64_t corrupt_count() const;

private:
    struct Record {
        std::string value;
        int32_t version = 0;
        int64_t expires = 0;
        Stamp incarnation, stamp;
        uint64_t tag = 0;
    };
    using Table = std::map<std::string, Record, std::less<>>;
    // The latest touch of one context.
    struct Touch {
        Stamp stamp;
        int64_t expires = 0;
        bool charged = false;  // true exactly while the context holds no records
    };

    // The outcome of an operation, decided without changing anything.
    struct Decision {
        Status status = Status::invalid;
        bool store = false;       // apply writes a record (create or update)
        bool drop_old = false;    // apply first frees the record found (update, remove, stale create)
        unsigned cls = 0;
        uint64_t old_cost = 0;    // cost of the record found, when one exists
        uint64_t new_cost = 0;    // cost of the record to store
        int32_t version = 0;      // version after the operation
        const Record* found = nullptr;
    };

    unsigned class_of(std::string_view context) const;
    bool within_limits(const Op&) const;
    // The record's own expiry, or the context touch's when that touch is newer
    // than the record's value stamp. The caller holds the lock.
    int64_t effective_expires(std::string_view context, const Record&) const;
    void drop_context(const std::string& context);
    void apply_touch(const Op&, int64_t now);
    // Charges the context's touch entry when the context holds no records and
    // releases the charge when it holds some. Called after the context's
    // records change; the caller holds the lock.
    void settle_touch(std::string_view context);
    Decision decide(const Op&, int64_t now) const;  // caller holds the lock
    uint64_t tag_of(const std::string& context, const std::string& key, const Record&) const;

    Config config_;
    std::map<std::string, unsigned, std::less<>> class_by_context_;
    mutable std::shared_mutex mutex_;
    std::map<std::string, Table, std::less<>> records_;
    std::map<std::string, Touch, std::less<>> touches_;
    std::vector<ClassUsage> usage_;
    mutable std::atomic<uint64_t> corrupt_{0};
};

}  // namespace rs
