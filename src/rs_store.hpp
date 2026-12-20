// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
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
// A tombstone or context tombstone whose keep_until is <= now covers nothing,
// whether sweep has removed it yet or not: operations and merged items are
// judged as if it were not held, and apply and merge may remove it when they
// come across it.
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
    // Applies one operation. The result is decided in this order:
    //
    // 1. invalid for malformed input: an unknown kind, an empty or oversized
    //    context or key, or for create, update and touch an expiry more than
    //    max_lifetime after now.
    // 2. invalid for a stale stamp. The stamp must be strictly greater than
    //    every stamp held for what the operation affects: for create, update
    //    and remove the context tombstone's stamp, the touch's stamp, the key's
    //    tombstone stamp and the held record's incarnation and value stamp; for
    //    touch and remove_context the greatest stamp the context has held since
    //    it last held nothing, which may be stricter than what it holds now. A
    //    caller that passes each merged item's stamps to Clock::observe before
    //    its next operation never sees this.
    // 3. exists, missing and conflict, from the state of the key.
    // 4. invalid for an update of a record whose version cannot grow, then
    //    too_large, then no_room.
    //
    // Nothing changes unless the result is ok. no_room is counted in the
    // class's refused. A remove_context always fits when the context holds
    // anything; on a context that holds nothing its tombstone is new, and when
    // that does not fit the result is no_room and nothing is stored.
    //
    // A create may replace a record that has expired and not yet been swept. It
    // then leaves the tombstone that sweep would have left for that record.
    //
    // A touch is stored only when the context holds a record that is live at
    // now. The records of the context that have expired and not yet been
    // swept are removed first, with everything sweep would do for the context
    // at now and nothing more, so what sweep says about the tombstones it
    // leaves holds here too. The touch therefore does not lift the expiry of
    // this store's copy of a record that read already reported missing. That
    // is all it guarantees. A record that expired by the expiry it was
    // created with leaves nothing, here as in sweep, because a tombstone at
    // its stamp would also delete a later version written on a store this one
    // has not heard from. Other stores merge the touch without regard to
    // expiry, so a store that still holds such a record unswept reads it
    // again with the touch's expiry, and once that store's copy is merged
    // back here it is readable again on this store as well. See the second
    // limit described on merge.
    Status apply(const Op&, int64_t now, int32_t* version = nullptr);
    // Frees every tombstone whose keep_until is <= now and every record whose
    // effective expiry is <= now.
    //
    // An expiry that was set on purpose stays in force after the record has
    // gone, so that a copy from before the change, arriving late, does not
    // bring the record back:
    // - A swept record that had been updated (its value stamp is after its
    //   incarnation) leaves a tombstone for its key at its value stamp.
    // - A swept record that expired by the context's touch, and an expired
    //   touch of a context without records, leave a context tombstone at the
    //   touch's stamp, and the touch is dropped. A record written after the
    //   touch but created before it lives by its own expiry and would be
    //   covered by that context tombstone. While such a record is held the
    //   touch stays instead, and each record the touch expired leaves a
    //   tombstone for its key at the touch's stamp.
    // - A record that expires by the expiry it was created with leaves
    //   nothing: every copy of it carries that expiry.
    // These tombstones are kept until now + tombstone_seconds, or as long as a
    // tombstone they replace if that is later. Stores that sweep at different
    // times so hold the same tombstone with different keep_until; merge joins
    // them by the later one. They cover what any tombstone covers, including
    // what this store had not yet seen when it swept: a later version of the
    // swept record, and under the context tombstone every record of the
    // context created before the touch, even one that was written again after
    // the touch somewhere else. The caller therefore merges what the other
    // stores hold before it sweeps.
    //
    // A touch is dropped only by a context tombstone at or above its stamp.
    // While its context holds records a touch is free, since those records are
    // charged; once the context is empty it is charged touch_cost to the
    // context's class, so kept touches stay inside the class budget. sweep
    // takes one lock at a time, so operations on other contexts go on while it
    // runs.
    void sweep(int64_t now);
    // Folds one item from another store into this one. Returns ok when the item
    // was stored or correctly dropped, invalid for an item no legal history
    // produces, and no_room when it does not fit its class.
    //
    // invalid, which is counted and changes nothing, is the result for:
    // - an unknown kind, an empty or oversized context or key, an oversized
    //   value, or a field the kind does not use that is not zero or empty;
    // - a record whose version is below 1, or whose version, incarnation and
    //   value stamp do not fit together: the value stamp equals the incarnation
    //   exactly at version 1 and is after it at every later version;
    // - a stamp or incarnation later than now + clock_tolerance. The second
    //   the stamp was issued in is what is compared, so a stamp from anywhere
    //   inside second now + clock_tolerance is taken, and with a
    //   clock_tolerance of 0 a store still takes what was written in the
    //   second it is in;
    // - a record or touch expiry after now + max_lifetime + clock_tolerance;
    // - a keep_until after now + tombstone_seconds + max_lifetime + twice the
    //   clock_tolerance;
    // - a twin: a record with the incarnation, version and value stamp of the
    //   held record, or a touch with the stamp of the held touch, that differs
    //   in value or expiry. A twin is detected only against the item held at
    //   that moment. Two twins that arrive while a greater item is held are
    //   both dropped unseen, and of two that arrive before any other the first
    //   is stored.
    //
    // no_room is the result for a record that does not fit, for a tombstone
    // or context tombstone that does not fit after it has removed what it
    // covers (the removal stands), and for a touch of a context without
    // records, which must be charged, that does not fit. Each is counted.
    //
    // As long as no merge returns no_room or invalid, no sweep runs between the
    // deliveries and now is held fixed, the resulting state depends only on the
    // set of distinct items delivered, not on their order or repetition. now
    // never decides between items: it bounds what is accepted, and it makes a
    // tombstone whose keep_until is <= now have no effect at all.
    //
    // Two limits follow from that.
    //
    // A record of a later incarnation takes the place of the held record
    // without leaving a tombstone, whether the held record is live or has
    // expired, and whatever its expiry. Nothing of the earlier incarnation
    // remains: not an expiry that an update had shortened, which sweep, or a
    // local create over the same record once it had expired, would have kept
    // as a tombstone. A tombstone left here would be there only when the
    // earlier record arrived first. So once the later record expires by the
    // expiry it was created with and is swept, the key holds nothing, and a
    // copy of the earlier incarnation from before the update, arriving late,
    // is readable again until the expiry it carries. Sweeping before and
    // after every merge does not avoid this, because the shortened record
    // may still be live when it is replaced. Only a store that swept the
    // shortened record after it expired and before the later incarnation
    // arrived holds the tombstone.
    //
    // A touch applies to every held record with an older value stamp, whether
    // or not that record has expired. When the store that issued the touch
    // held the record live, that is the touch arriving late. Otherwise a
    // record that had expired, and that every store read as missing, comes
    // back with the touch's expiry: first on each store that still holds it
    // unswept when the touch arrives, and then, as those stores' copies are
    // exchanged, on every store, including the one that issued the touch and
    // the ones that had already swept the record. apply removes this store's
    // expired records before it stores a touch; merge cannot, and nothing
    // marks a record that was swept. Only a tombstone stops it: the one that
    // sweep or apply left for a record whose expiry an update or an earlier
    // touch had set, on a store that held the record then. A record that
    // expired by the expiry it was created with leaves none anywhere, so for
    // it this happens whenever one store has not yet swept it when a later
    // touch of its context arrives, however many others have. Given the
    // touch, whether it happens depends only on the order of sweeps and
    // merges.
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
    // A deleted record: it stays until keep_until, beside any later record of
    // its key, so an older copy of the record arriving later is dropped. Or, as
    // a context's floor, a deleted context: it covers everything in the context
    // that is not newer.
    struct Tomb {
        Stamp stamp;
        int64_t keep_until = 0;
    };
    using Tombs = std::map<std::string, Tomb, std::less<>>;

    // Everything held for one context. An entry exists exactly while it holds
    // something.
    struct Context {
        std::optional<Tomb> floor;
        std::optional<Touch> touch;
        Tombs tombs;
        Table records;
        // The greatest stamp of anything stored here since the entry was made.
        // It is never lowered, so it may be above everything still held.
        Stamp newest;

        bool empty() const { return !floor && !touch && tombs.empty() && records.empty(); }
        void seen(const Stamp& stamp) {
            if (newest < stamp) newest = stamp;
        }
    };
    using Contexts = std::map<std::string, Context, std::less<>>;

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
        bool leave_tomb = false;  // create over an expired record: it leaves what sweep would
        Stamp tomb_stamp;         // the stamp of that tombstone
        uint64_t tomb_cost = 0;   // what that tombstone adds to the class
        const Record* found = nullptr;
    };

    // Everything held for the contexts that hash to one lock.
    struct Stripe {
        mutable std::shared_mutex mutex;
        Contexts contexts;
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
    Stripe& stripe_of(std::string_view context);
    const Stripe& stripe_of(std::string_view context) const;
    // The members below that take a stripe or a context are called with the
    // stripe's lock held.
    //
    // The context tombstone, or the key's tombstone, unless its keep_until has
    // passed: then it covers nothing and counts as not held.
    static const Tomb* floor_in_force(const Context&, int64_t now);
    static const Tomb* tomb_in_force(const Context&, std::string_view key, int64_t now);
    // Removes the context tombstone, and the key's tombstone when a key is
    // given, if their keep_until has passed.
    void drop_passed(Context&, std::string_view context, const std::string* key, int64_t now, Ledger&);
    // The record's own expiry, or the context touch's when that touch is newer
    // than the record's value stamp.
    static int64_t effective_expires(const Context&, const Record&);
    // For a record that has expired: the stamp of the tombstone it leaves
    // behind. That is the touch's stamp when the touch decided its expiry, and
    // otherwise its value stamp if it was ever updated. False when it leaves
    // nothing.
    static bool expiry_stamp(const Context&, const Record&, Stamp& out);
    // Puts a tombstone at this stamp on the key unless it holds one at least
    // as high. Only for a key whose record is freed in the same ledger, which
    // is what makes it fit.
    void leave_tomb(Context&, std::string_view context, const std::string& key, const Stamp&, int64_t now,
                    Ledger&);
    // Replaces everything the context holds with one context tombstone.
    // Returns false, having stored nothing, when the context held nothing and
    // the tombstone does not fit.
    bool drop_context(Stripe&, const Op&, int64_t now, Ledger&);
    // Removes the touch, the record tombstones and the records of the context
    // that a context tombstone with this stamp covers, and releases what they
    // were charged.
    void clear_covered(Context&, std::string_view context, const Stamp& floor, Ledger&);
    // invalid unless the item is well formed and within the bounds at now.
    Status validate_item(const Item&, int64_t now) const;
    Status merge_item(Context&, const Item&, Ledger&);
    void apply_touch(Stripe&, const Op&, int64_t now, Ledger&);
    // Charges the context's touch entry when the context holds no records and
    // releases the charge when it holds some. Called after the context's
    // records change.
    void settle_touch(Context&, std::string_view context, Ledger&);
    // What sweep does for one context.
    void sweep_context(Context&, const std::string& context, int64_t now, Ledger&);
    Decision decide(const Stripe&, const Op&, int64_t now) const;
    uint64_t tag_of(std::string_view context, std::string_view key, const Record&) const;

    Config config_;
    std::map<std::string, unsigned, std::less<>> class_by_context_;
    std::array<Stripe, stripe_count> stripes_;
    std::vector<ClassCounters> usage_;
    std::atomic<uint64_t> merge_refused_{0}, merge_refused_tombstones_{0}, merge_invalid_{0};
    mutable std::atomic<uint64_t> corrupt_{0};
};

}  // namespace rs
