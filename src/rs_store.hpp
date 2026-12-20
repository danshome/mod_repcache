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
    // Frees every record whose effective expiry is <= now and every tombstone
    // whose keep_until is <= now, then drops a context's
    // touch entry only when the context has no records and the touch's own
    // expiry is <= now. Nothing else drops a touch entry: it outlives
    // remove_context and the removal of the context's last record, so a record
    // arriving later with an older stamp is still covered. While its context
    // holds records a touch entry is free, since those records are charged; once
    // the context is empty it is charged touch_cost to the context's class, so
    // kept touch entries stay inside the class budget.
    void sweep(int64_t now);
    ClassUsage usage(unsigned class_index) const;
    // Record tombstones plus context tombstones held now.
    uint64_t tombstone_count() const;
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

    // A deleted record. Its space is the reserve the record made at create; it
    // stays until keep_until, so an older create arriving later is refused.
    struct Tomb {
        Stamp stamp;
        int64_t keep_until = 0;
    };
    // A deleted context: covers every record of the context with an older stamp.
    // charge is the reserves of the records and tombstones it replaced, or one
    // tombstone's cost when there were none.
    struct ContextTomb {
        Stamp stamp;
        int64_t keep_until = 0;
        uint64_t charge = 0;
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
        int64_t covered_expiry = 0;  // remove: effective expiry of the record found
        const Record* found = nullptr;
    };

    unsigned class_of(std::string_view context) const;
    bool within_limits(const Op&) const;
    // The record's own expiry, or the context touch's when that touch is newer
    // than the record's value stamp. The caller holds the lock.
    int64_t effective_expires(std::string_view context, const Record&) const;
    // Replaces the context's records and record tombstones with one context
    // tombstone. Stores nothing when the context held neither and the floor does
    // not fit; the caller holds the lock.
    void drop_context(const Op&, int64_t now);
    // The stamp of the newest tombstone covering the record, or nullptr.
    const Stamp* covering_stamp(std::string_view context, std::string_view key) const;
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
    std::map<std::string, std::map<std::string, Tomb, std::less<>>, std::less<>> tombs_;
    std::map<std::string, ContextTomb, std::less<>> context_tombs_;
    std::vector<ClassUsage> usage_;
    mutable std::atomic<uint64_t> corrupt_{0};
};

}  // namespace rs
