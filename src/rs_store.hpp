// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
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
// Bytes a record tombstone charges: the reserve inside record_cost.
uint64_t tombstone_cost(size_t context, size_t key);
// One tombstone's cost for a context: what a context tombstone charges to the
// context's class, and what the context's touch entry charges while the
// context holds no records. It is never more than the cost of the record whose
// removal left the context empty, so it always fits then.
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
//
// A context holds at most one context tombstone (the floor), at most one touch
// with a stamp greater than the floor's, and per key at most one tombstone with
// a stamp greater than the floor's and at most one record whose incarnation is
// greater than the floor's stamp and the key's tombstone stamp. The record kept
// is the greatest by (incarnation, version, value stamp). Every comparison is
// strict, and what does not satisfy its condition is dropped whole. Operations
// and merged items both leave this shape, so stores that were given the same
// items hold the same state. The bytes charged to a class follow from the
// state alone: record_cost for each record, one tombstone's cost for each
// record tombstone and each context tombstone, and touch_cost for the touch of
// a context that holds no records.
//
// Every member may be called from any thread. Everything one context holds is
// guarded by one of 64 locks, chosen by a hash of the context, so operations on
// one context are serialised and operations on contexts under different locks
// run side by side. The class counters are shared by all of them: an operation
// reserves the bytes it adds before it stores anything and gives back what it
// does not use, and what it frees and adds reaches the counters as one change,
// so a class never reads over its limit.
class Store {
public:
    // invalid when the configuration breaks any rule the store depends on.
    static Status validate(const Config&);
    explicit Store(Config);  // the caller validates first

    ReadResult read(std::string_view context, std::string_view key, int64_t now) const;
    // The verdict apply would give; changes nothing.
    Status check(const Op&, int64_t now) const;
    // An operation's stamp must be strictly greater than every stamp held for
    // what it affects, or the result is invalid and nothing changes: for create,
    // update and remove the context tombstone's stamp, the key's tombstone stamp
    // and the held record's incarnation and value stamp; for touch and
    // remove_context every stamp held in the context. A caller that passes each
    // merged item's stamps to Clock::observe before its next operation never
    // sees this.
    Status apply(const Op&, int64_t now, int32_t* version = nullptr);
    // Frees every record whose effective expiry is <= now and every tombstone
    // whose keep_until is <= now, then drops a context's touch entry when the
    // context has no records and the touch's own expiry is <= now. Besides a
    // later context tombstone, nothing else drops a touch entry: it outlives the
    // removal of the context's last record, so a record arriving later with an
    // older stamp is still covered. While its context holds records a touch
    // entry is free, since those records are charged; once the context is empty
    // it is charged touch_cost to the context's class, so kept touch entries
    // stay inside the class budget. It takes one lock at a time, so operations
    // on other contexts go on while it runs.
    void sweep(int64_t now);
    // Folds one item from another store into this one. Returns ok when the item
    // was stored or correctly dropped, invalid for an item no legal history
    // produces (a malformed item, or a twin of a held record or touch that
    // differs in value or expiry), and no_room when it does not fit its class.
    //
    // As long as no merge returns no_room or invalid, no sweep runs between the
    // deliveries and now is held fixed, the resulting state depends only on the
    // set of distinct items delivered, not on their order or repetition. now
    // never decides between items: it only makes a tombstone whose keep_until
    // is <= now have no effect at all. A tombstone first removes what it covers
    // and is then charged, so the removal stands even when the result is
    // no_room.
    //
    // A deleted record stays deleted only while its tombstone is held. The
    // caller must not deliver an item that has been in flight longer than the
    // tombstone retention; a store that has lagged longer takes a full copy
    // instead of merging.
    Status merge(const Item&, int64_t now);
    // Calls the function for every context tombstone, touch, record tombstone
    // and record held, each as the item that merge would store unchanged. Stores
    // that hold the same state produce the same items. The order is not by
    // context, but within one context it is always context tombstone, touch,
    // record tombstones, records.
    //
    // It takes one lock at a time. What it reports for one context is that
    // context's state at one moment; different contexts may be reported as of
    // different moments while other threads write. This is the only place the
    // store calls outside code with a lock held: the function runs under the
    // shared lock of the context it is shown and must not call back into the
    // store.
    void for_each_item(const std::function<void(const Item&)>&) const;
    // The counters are read one by one, so while other threads write they may
    // not be of the same moment. used is never over limit.
    ClassUsage usage(unsigned class_index) const;
    // Record tombstones plus context tombstones held now.
    uint64_t tombstone_count() const;
    uint64_t corrupt_count() const;
    // Merges that returned no_room; each is also counted in its class's refused.
    uint64_t merge_refused() const;
    // The part of merge_refused that were tombstones or context tombstones.
    uint64_t merge_refused_tombstones() const;
    // Merges that returned invalid.
    uint64_t merge_invalid() const;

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

    // A deleted record. It stays until keep_until, beside any later record of
    // its key, so an older copy of the record arriving later is dropped.
    struct Tomb {
        Stamp stamp;
        int64_t keep_until = 0;
    };
    // A deleted context: covers everything in the context that is not newer.
    struct ContextTomb {
        Stamp stamp;
        int64_t keep_until = 0;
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
        uint64_t touch_credit = 0;  // charge of the context's touch that storing a record releases
        int64_t covered_expiry = 0;  // remove: effective expiry of the record found
        const Record* found = nullptr;
    };

    // Everything held for the contexts that hash to one lock.
    struct Stripe {
        mutable std::shared_mutex mutex;
        std::map<std::string, Table, std::less<>> records;
        std::map<std::string, Touch, std::less<>> touches;
        std::map<std::string, std::map<std::string, Tomb, std::less<>>, std::less<>> tombs;
        std::map<std::string, ContextTomb, std::less<>> context_tombs;
    };
    static constexpr size_t stripe_count = 64;

    // One class's counters, shared by every stripe.
    struct ClassCounters {
        uint64_t limit = 0;
        std::atomic<uint64_t> used{0}, records{0}, tombstones{0}, refused{0};
    };

    // What one operation changes in one class. The operation notes here what it
    // frees and adds while it holds its stripe's lock, and the net reaches the
    // shared counters as one change in commit, so no other thread can take
    // freed bytes that the same operation is about to use. Bytes that may not
    // fit are reserved in the shared counter first; commit gives back whatever
    // part of a reservation the operation did not use.
    class Ledger {
    public:
        explicit Ledger(ClassCounters& counters) : counters_(counters) {}
        Ledger(const Ledger&) = delete;
        Ledger& operator=(const Ledger&) = delete;
        ~Ledger() { commit(); }

        // Takes the bytes from the class now, or returns false when they do not fit.
        bool reserve(uint64_t bytes);
        // Notes the bytes as added, reserving whatever part of the net so far is
        // not yet reserved. Notes nothing and returns false when that does not fit.
        bool charge(uint64_t bytes);
        // For bytes that fit because the operation frees at least as many.
        void add(uint64_t bytes) { bytes_ += static_cast<int64_t>(bytes); }
        void release(uint64_t bytes) { bytes_ -= static_cast<int64_t>(bytes); }
        void commit();

        int64_t records = 0, tombstones = 0;

    private:
        ClassCounters& counters_;
        int64_t bytes_ = 0, reserved_ = 0;
    };

    unsigned class_of(std::string_view context) const;
    Stripe& stripe_of(std::string_view context) const;
    bool within_limits(const Op&) const;
    // The members below that take a stripe are called with its lock held.
    //
    // The record's own expiry, or the context touch's when that touch is newer
    // than the record's value stamp.
    int64_t effective_expires(const Stripe&, std::string_view context, const Record&) const;
    // Replaces everything the context holds with one context tombstone. Stores
    // nothing when the context held nothing and the tombstone does not fit.
    void drop_context(Stripe&, const Op&, int64_t now, Ledger&);
    // Whether the stamp is strictly greater than every stamp held for the key
    // (the last three: for the whole context).
    bool newer_than_key(const Stripe&, std::string_view context, std::string_view key, const Stamp&) const;
    bool newer_than_context(const Stripe&, std::string_view context, const Stamp&) const;
    // Removes the touch, the record tombstones and the records of the context
    // that a context tombstone with this stamp covers, and releases what they
    // were charged.
    void clear_covered(Stripe&, const std::string& context, const Stamp& floor, Ledger&);
    Status merge_item(Stripe&, const Item&, int64_t now, Ledger&);
    void apply_touch(Stripe&, const Op&, int64_t now);
    // Charges the context's touch entry when the context holds no records and
    // releases the charge when it holds some. Called after the context's
    // records change.
    void settle_touch(Stripe&, std::string_view context, Ledger&);
    Decision decide(const Stripe&, const Op&, int64_t now) const;
    uint64_t tag_of(const std::string& context, const std::string& key, const Record&) const;

    Config config_;
    std::map<std::string, unsigned, std::less<>> class_by_context_;
    mutable std::array<Stripe, stripe_count> stripes_;
    std::vector<ClassCounters> usage_;
    std::atomic<uint64_t> merge_refused_{0}, merge_refused_tombstones_{0}, merge_invalid_{0};
    mutable std::atomic<uint64_t> corrupt_{0};
};

}  // namespace rs
