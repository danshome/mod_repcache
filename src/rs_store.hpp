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

// Bytes a live record charges to the budget: its own cost plus the reserve
// that lets its tombstone fit later.
uint64_t record_cost(size_t context, size_t key, size_t value);
// Bytes a record tombstone charges, and a husk: the reserve inside record_cost.
uint64_t tombstone_cost(size_t context, size_t key);
// One tombstone's cost for a context: what a context tombstone charges to the
// budget, and what the context's touch entry charges while the context holds
// no records. It is never more than the cost of the record whose
// removal left the context empty, so it always fits then.
uint64_t touch_cost(size_t context);

struct ReadResult {
    Status status = Status::missing;
    int32_t version = 0;
    int64_t expires = 0;
    std::string value;
};

// The store's budget: limit is Config::budget, used what is charged now.
// tombstones counts record tombstones, context tombstones and husks. refused
// counts the results no_room. held is the part of used that is taken for
// writes not yet stored: see Hold.
struct Usage { uint64_t used = 0, limit = 0, records = 0, tombstones = 0, refused = 0, held = 0; };

// Bytes taken from the budget for a write that is not yet stored. Whoever has
// a hold gives it to commit or to release exactly once; until then no other
// writer can use those bytes. A hold of 0 bytes owes nothing.
struct Hold { uint64_t bytes = 0; };

// What prepare returns: the verdict, and when it is ok the item to store,
// the bytes held for it and, for a create or an update, the record's version
// after it. A create that has already expired is ok with no item.
struct Prepared {
    Status status = Status::invalid;
    std::vector<Item> items;
    Hold hold;
    int32_t version = 0;
};

// Where an export has got to. A default one starts a pass; the store moves it,
// and one cursor serves one pass of one kind.
struct Cursor {
    uint32_t stripe = 0;
    uint8_t rank = 0;
    std::string context, key;
    bool done = false;
};

// What a pass of export_some reports, and in which order within a context:
// covers the context tombstone, the record tombstones and the husks; records
// the touch and the records; touches, only for a context that holds a touch,
// its husks and its touch.
enum class Export : uint8_t { covers, records, touches };

// In-process store. Time is always passed in; the store never reads a clock.
//
// A context holds at most one context tombstone (the floor), at most one touch
// with a stamp greater than the floor's, and per key at most one tombstone with
// a stamp greater than the floor's and at most one record or husk whose
// incarnation is greater than the floor's stamp and the key's tombstone stamp.
//
// A husk is what a record leaves when it expires and is removed: its
// incarnation, version and value stamp without its value, and a keep_until. It
// is never readable. It takes the record's place for its key. What a key keeps
// is the greatest by (incarnation, version, value stamp), and of a record and
// a husk that agree in all three, the husk. So a copy of the expired record,
// of an earlier version or of an earlier incarnation loses to the husk
// whenever it arrives, while a later version or a later incarnation, written
// by a store that had not seen the record expire, takes the husk's place and
// is readable.
//
// Every comparison is strict, and what does not satisfy its condition is
// dropped whole. Operations and merged items both leave this shape, so stores
// that were given the same items hold the same state. The bytes charged to the
// budget follow from the state alone: record_cost for each record, one
// tombstone's cost for each record tombstone, each husk and each context
// tombstone, and touch_cost for the touch of a context that holds no records.
// A husk does not count as a record.
//
// A tombstone, context tombstone or husk whose keep_until is <= now covers
// nothing, whether sweep has removed it yet or not: operations and merged
// items are judged as if it were not held, and apply and merge may remove it
// when they come across it.
//
// What this gives. A store that holds a husk, a tombstone or a context
// tombstone reads no copy of that version, of an earlier version or of an
// earlier incarnation of the key until the keep_until of the one it holds,
// whatever arrives and in whatever order. When one of them takes the place of
// another, nothing of the replaced one is carried over, so the earlier
// keep_until of the two may be the one that applies; the shortfall is at most
// the time the two stores involved went without a full exchange. A later
// version or incarnation written on another store is never destroyed by this
// store's sweep. That covers versions and incarnations only: a touch that
// lengthened a record on another store and arrives after the record's husk
// was made is lost with the record. The sweep grace, and sweeping with
// peers_current false while a peer is out of reach, are what keep that rare.
//
// A touch that shortened a context reaches only what a store holds while it
// holds the touch. sweep drops the touch with the context's last record, and
// the husks it leaves each cover one version of one key. So a record of
// another key, or a later version of a key that was swept, written on another
// store with a value stamp before the touch and not yet received when the
// store that issued the touch swept, is not shortened there: it keeps the
// expiry it carries. If no other store received the touch before that sweep,
// no store holds it afterwards and the record keeps that expiry on every
// store. Had the stores exchanged before the sweep, the touch would have
// shortened the record on all of them. The result depends on which came
// first, the exchange or the sweep, and only an exchange with every peer
// before the sweep makes the shortening reach everything written before the
// touch.
//
// The cover starts when some store makes the husk, not at the expiry. Until
// then a touch with a later stamp, even one from a store that never held the
// record, makes an expired record that has not been removed readable again
// on every store.
//
// What the caller must do for this to hold, none of which the store enforces.
// Let H be half of tombstone_seconds. The caller delivers no item more than H
// after the store it came from last held it, and a store that has gone longer
// than H without a full exchange with a peer takes a full copy from that peer
// instead of merging. Then the cover of a husk or tombstone always outlasts
// any copy still on its way. The caller applies a whole exchange and then
// sweeps. Reads served before the whole exchange is applied, as an Available
// store's are through a relink's merge, or after it serves alone once a merge
// was cut short, may see what the rest of the exchange would change (merge).
//
// Every member may be called from any thread. Everything one context holds is
// guarded by one of 64 locks, chosen by a hash of the context, so operations on
// one context are serialised and operations on contexts under different locks
// run side by side. The budget's counters are shared by all of them: an
// operation reserves the bytes it adds before it stores anything and gives back
// what it does not use, and what it frees and adds reaches the counters as one
// change, so the budget never reads over its limit.
//
// A write can also be made in two steps, for a caller that has to ask other
// stores before it stores anything. prepare, on the store the operation was
// given to, and accept, on a store that is shown the resulting item, judge the
// write and take a hold: the bytes the write would add to the budget. They
// change nothing else. commit stores the item out of the hold and release
// gives the hold up. The budget's used includes the bytes held, so a held
// write is counted against the limit from the moment it is judged, no other
// writer gets its bytes, and its commit fits even when the budget has no other
// room left. The store does not remember holds: the caller keeps each one and
// hands it back once.
struct StoreTestAccess;

class Store {
public:
    // Lets tests damage stored bytes to exercise the integrity checks; the
    // library never defines it.
    friend struct StoreTestAccess;

    // invalid when the configuration breaks any rule the store depends on.
    static Status validate(const Config&);
    explicit Store(Config);  // the caller validates first

    // ok with the record as stored, or missing. The integrity tag is not
    // checked here: it is checked where damage can enter, in rs::decode on
    // what arrives from a peer, and in the export (see for_each_item).
    ReadResult read(std::string_view context, std::string_view key, int64_t now) const;
    // The verdict apply would give; changes nothing.
    Status check(const Op&, int64_t now) const;
    // Applies one operation. The result is decided in this order:
    //
    // 1. invalid for malformed input: an unknown kind, an empty or oversized
    //    context or key, for create, update and touch an expiry more than
    //    max_lifetime after now, keep_value or keep_expiry on any kind but
    //    update, both of them at once, keep_value with a value or keep_expiry
    //    with an expiry.
    // 2. invalid for a stale stamp. The stamp must be strictly greater than
    //    every stamp held for what the operation affects: for create, update
    //    and remove the context tombstone's stamp, the touch's stamp, the key's
    //    tombstone stamp and the incarnation and value stamp of the record or
    //    husk the key holds; for touch and remove_context the greatest stamp
    //    the context has held since it last held nothing, which may be
    //    stricter than what it holds now. A caller that passes each merged
    //    item's stamps to Clock::observe before its next operation never sees
    //    this.
    // 3. exists, missing and conflict, from the state of the key. A key that
    //    holds a husk, or a record that has expired, holds no record: update
    //    and remove return missing and create goes ahead.
    // 4. invalid for an update of a record whose version cannot grow, then
    //    too_large, then no_room.
    //
    // An update stores a record with the held incarnation and the operation's
    // stamp as its value stamp, always later than the one it replaces, so it
    // wins a merge on every store. Its version is one higher, or with
    // keep_value the same, with the value it had. With keep_expiry it keeps
    // the expiry it had in effect, a touch's included. An expiry that is not
    // after now is not refused: a create stores nothing and is ok, and an
    // update leaves a record that reads missing.
    //
    // no_room is counted in usage().refused. A remove_context always fits
    // when the context holds anything; on a context that holds nothing its
    // tombstone is new, and when that does not fit the result is no_room and
    // nothing is stored.
    //
    // Nothing changes unless the result is ok, with one exception: an update
    // that finds its key's record expired returns missing and turns that
    // record into its husk. Besides sweep, these are the operations that
    // leave husks, each with keep_until now + tombstone_seconds and without
    // waiting for the sweep grace, because read already reports the record
    // missing:
    // - update, as just said.
    // - create over an expired record. The new record is a later incarnation
    //   and takes the place of the husk at once, so nothing but the record is
    //   left; a create whose own expiry is not after now stores no record and
    //   the husk of the record it found stays. A create that is refused
    //   changes nothing.
    // - touch, when it is stored. A touch is stored only when the context
    //   holds a record that is live at now; every record of the context that
    //   has expired is first turned into its husk, so the touch does not lift
    //   the expiry of a record that read already reported missing, here or on
    //   a store that merges what this store then holds. A touch that is not
    //   stored changes nothing. A store that still holds one of those records
    //   unswept reads it again if it merges the touch without the husk, and
    //   that holds as well for a husk the context held before the touch, such
    //   as one a sweep left. Whoever sends a stored touch to other stores
    //   therefore sends every husk the context holds ahead of it, the new
    //   ones and the existing ones: export_touch gives them in that order.
    // remove on an expired record changes nothing.
    //
    // stored, when given, is set to true exactly when the operation was a
    // touch and its touch was stored, and to false otherwise.
    Status apply(const Op&, int64_t now, int32_t* version = nullptr, bool* stored = nullptr);
    // The first step of a create, update, remove or remove_context that is
    // stored only after others have been asked. It decides as apply would, in
    // the same order and with the same stale-stamp rule, and changes nothing a
    // reader can see: it stores nothing and leaves no husk. A touch is
    // invalid here.
    //
    // On ok it returns the item the operation stores, to be handed to commit
    // here and to accept and commit on the other stores, and a hold of the
    // bytes merging that item would take from the budget at this moment:
    // - create: a record of version 1 whose incarnation is the stamp. A create
    //   whose expiry is not after now is ok with no item and no hold.
    // - update: the record apply would store.
    // - remove: a tombstone, and remove_context: a context tombstone, each
    //   with the keep_until apply computes.
    // When the hold does not fit the result is no_room, counted in
    // usage().refused, and nothing is held.
    //
    // The hold is what a merge reserves, which for a record is its cost
    // beyond what it takes the place of. A tombstone or husk of its key, or
    // a context tombstone, whose keep_until has passed and that no sweep has
    // removed yet is not counted in the record's favour, although the commit
    // frees it. So until the next sweep a hold may be larger than what its
    // commit adds, by at most what those entries are charged, and a create
    // may be refused for want of one tombstone's cost that apply, which lets
    // a record take a passed husk's place directly, would have found. commit
    // gives back what it does not use.
    Prepared prepare(const Op&, int64_t now);
    // Judges an item that prepare made on another store, for the operation
    // kind it was made for. A hold that is handed in is released first. The
    // result is decided in this order:
    //
    // 1. invalid when merge would call the item invalid at now, or when it is
    //    not the kind of item the operation stores: a record for create and
    //    update, a tombstone for remove, a context tombstone for
    //    remove_context. A touch is never accepted.
    // 2. From the state of the key, where a key holds a live record when read
    //    would return it at now:
    //    - create: exists when the key holds a live record. Otherwise conflict
    //      when merge would not store the item: a context tombstone or the
    //      key's tombstone, in force, is not below the item's incarnation, or
    //      the record or husk the key holds is not below the item.
    //    - update: missing when the key holds no live record. Otherwise
    //      conflict unless that record has the item's incarnation and either
    //      the version before the item's or, for an update made with
    //      keep_value, the item's version and a value stamp before the item's.
    //    - remove: missing when the key holds no live record. Otherwise
    //      conflict when the tombstone's stamp is below that record's
    //      incarnation.
    //    - remove_context passes.
    // 3. no_room, counted in usage().refused, when the bytes merging the item
    //    would take from the budget do not fit.
    //
    // On ok the hold has those bytes. Nothing else changes, whatever the
    // result. The stamp of the context's touch plays no part: unlike a local
    // operation, an item written before a touch this store holds is accepted,
    // and merge lets the touch apply to it.
    Status accept(Op::Kind, const Item&, int64_t now, Hold& hold);
    // merge, paid for out of the hold first. Bytes are taken from the budget
    // only for what the hold does not cover, so a write that was held commits
    // even when the budget has no room left beyond its hold. What the hold
    // does not need is given back, and the hold is 0 afterwards whatever the
    // result. Every result of merge is possible, counted as merge counts it.
    // no_room is possible only when what the item takes the place of has
    // shrunk or gone since the hold was taken and the difference no longer
    // fits.
    Status commit(const Item&, Hold& hold, int64_t now);
    // Gives the hold's bytes back to the budget and sets it to 0. Releasing a
    // hold of 0 does nothing.
    void release(Hold& hold);
    // Removes every record whose effective expiry lies at least sweep_grace
    // seconds before now and leaves its husk, kept until now +
    // tombstone_seconds. Frees every tombstone, context tombstone and husk
    // whose keep_until is <= now. Drops a touch whose expiry is <= now once
    // its context holds no record, in the same pass that removed the last
    // one. It leaves no tombstone of its own.
    //
    // A touch that is dropped no longer applies to anything. Its shortened
    // expiry stays only in the husks of the records this store held: a record
    // of another key, or a later version of one of those keys, that another
    // store wrote before the touch and that arrives after this sweep is
    // stored and read with the expiry it carries, here and, when no other
    // store had received the touch, everywhere. The same record arriving
    // before the sweep would have expired by the touch. A caller that needs
    // a shortening touch to reach everything written before it exchanges
    // with every peer between the touch and the sweep that drops it.
    //
    // The grace is for a touch that lengthened a record on another store and
    // arrives a little after the record's last known expiry here: once the
    // husk is made, that touch can no longer save the record. read reports
    // missing from the moment of expiry regardless. Stores that sweep at
    // different times hold the same husk with different keep_until; merge
    // joins them by the later one.
    //
    // peers_current says that this store is exchanging with its peers. A
    // caller that has lost contact with a peer and serves alone passes false.
    // Records are then removed as before, but only a record that was updated
    // (its value stamp is after its incarnation) leaves a husk; a record that
    // expires as it was created leaves nothing, so that a store that was cut
    // off does not end records that were kept alive on the other side.
    //
    // The cost is every cover that record gave. While it was held it ranked
    // above every earlier incarnation of its key, and it had taken the place
    // of any husk the key held. Once it is gone without a husk the key holds
    // nothing in their way, so a copy that arrives afterwards, late or from
    // the other side when contact is restored, is stored and read with the
    // expiry it carries:
    // - the record itself with the expiry it was created with, when a touch
    //   had shortened it here;
    // - any earlier incarnation of the key that has not passed its own
    //   expiry. That includes one whose lifetime an update had shortened and
    //   whose husk the record had replaced, which then returns as it was
    //   before the update, and one the record had replaced while it was live.
    // A sweep with peers_current true leaves the husk and none of these
    // returns. Deletes are not affected: a tombstone stays beside the record
    // that follows it and still covers what it covered.
    //
    // While its context holds records a touch is free, since those records are
    // charged; once the context holds none it is charged touch_cost, so kept
    // touches stay inside the budget. sweep takes one lock at a time, so
    // operations on other contexts go on while it runs.
    void sweep(int64_t now, bool peers_current = true);
    // Folds one item from another store into this one. Returns ok when the item
    // was stored or correctly dropped, invalid for an item no legal history
    // produces, and no_room when it does not fit the budget.
    //
    // invalid, which is counted and changes nothing, is the result for:
    // - an unknown kind, an empty or oversized context or key, an oversized
    //   value, or a field the kind does not use that is not zero or empty;
    // - a record or husk whose version is below 1, or whose version,
    //   incarnation and value stamp do not fit together: the value stamp is
    //   never before the incarnation, and is after it at every version above
    //   1. At version 1 it is the incarnation after a create and later after
    //   an update made with keep_value;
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
    // One case that looks like a twin is not one. When the held record no
    // longer matches the tag it was stored with, it is the held record that
    // is damaged: the arriving copy of the same record takes its place, the
    // result is ok (or no_room when the copy does not fit) and corrupt_count
    // goes up by one. The tag is checked only then, when a record with the
    // held record's incarnation, version and value stamp arrives and differs
    // from it. A damaged record whose incarnation, version or value stamp was
    // altered is not found this way; it stays unexported until a greater
    // record or a tombstone replaces it or it expires.
    //
    // no_room is the result for a record that does not fit, for a tombstone
    // or context tombstone that does not fit after it has removed what it
    // covers (the removal stands), for a husk of a key that holds no record,
    // and for a touch of a context without records, which must be charged,
    // that does not fit. Each is counted, a husk with the tombstones. A husk
    // that takes the place of a held record always fits.
    //
    // As long as no merge returns no_room or invalid, no sweep runs between the
    // deliveries and now is held fixed, the resulting state depends only on the
    // set of distinct items delivered, not on their order or repetition. now
    // never decides between items: it bounds what is accepted, and it makes a
    // tombstone, context tombstone or husk whose keep_until is <= now have no
    // effect at all.
    //
    // merge makes no husk. It never turns a held or an arriving record into
    // one, whether or not that record has expired, and a touch applies to
    // every held record with an older value stamp. So a store that holds a
    // record that has expired and not yet been removed, and is given a later
    // touch, may read the record again, until the husk from the store that
    // removed it arrives in the same exchange; a caller that serves reads
    // before the whole exchange is applied, as an Available store does
    // through a relink's merge or alone after a merge cut short, can read it
    // until then. A store that swept before it applied
    // the exchange keeps the record missing even when the exchange carries a
    // touch that would have lengthened it, and its husk ends the record on
    // the other stores; hence the order, the exchange first and then the
    // sweep, and the sweep grace.
    //
    // A deleted or expired record stays gone only while its tombstone or
    // husk is held; see what the caller must do, described on the class.
    Status merge(const Item&, int64_t now);
    // Calls the function for every context tombstone, touch, record tombstone,
    // husk and record held, each as the item that merge would store unchanged.
    // Stores that hold the same state produce the same items. The order is not
    // by context, but within one context it is always context tombstone, touch,
    // record tombstones, husks, records.
    //
    // A record that no longer matches the tag it was stored with is left out
    // and counted in corrupt_count: handing it out would let it be tagged
    // afresh and stored as sound by every store given it.
    // Nothing is reported in its place.
    //
    // It takes one lock at a time. What it reports for one context is that
    // context's state at one moment; different contexts may be reported as of
    // different moments while other threads write. This is the only place the
    // store calls outside code with a lock held: the function runs under the
    // shared lock of the context it is shown and must not call back into the
    // store.
    void for_each_item(const std::function<void(const Item&)>&) const;
    // The context's touch as for_each_item reports it, or nothing when the
    // context holds none.
    std::optional<Item> touch_of(std::string_view context) const;
    // Appends the next items of a pass to out, each as 4 bytes of big-endian
    // length followed by its encoding, and moves the cursor past them. Returns
    // how many it appended.
    //
    // The order is fixed: by lock, then by the bytes of the context, then
    // within a context the order of the pass (see Export), keys ascending
    // within a kind. A pass of covers and a pass of records together report
    // exactly what for_each_item reports. A damaged record is left out and
    // counted each time a call comes across it. A receiver that merges a pass of covers before
    // a pass of records has taken every delete this store knows before the
    // first record, and one that is given a context's husks before its touch
    // never has the touch lift the expiry of a record this store has already
    // seen expire.
    //
    // Every 4 + length counts against max_bytes. The call stops before the
    // item that would take what this call appended past max_bytes, except
    // that the first item is appended whatever its size. done is set when
    // the pass has nothing left; a call that stopped for size leaves it
    // unset. A pass starts with a default cursor.
    //
    // It copies under one shared lock at a time and calls no outside code, so
    // other threads read and write meanwhile. What is stored behind the
    // cursor after it has passed is not reported; the caller gets that to the
    // receiver another way. What is held throughout a pass is reported once.
    size_t export_some(Cursor&, Export what, size_t max_bytes, std::string& out) const;
    // The same for one context, named in the cursor's context before the
    // first call: its husks with keys after the cursor's key, ascending, and
    // then its touch when it holds one. done is set after the touch, or after
    // the last husk when there is no touch.
    size_t export_touch(Cursor&, size_t max_bytes, std::string& out) const;
    // The counters are read one by one, so while other threads write they may
    // not be of the same moment. used is never over limit, and it includes
    // held.
    Usage usage() const;
    // Records held now.
    uint64_t records() const;
    // Record tombstones, context tombstones and husks held now.
    uint64_t tombstone_count() const;
    // Times a held record was found not to match the tag it was stored with:
    // by for_each_item or export_some when it left the record out, and by
    // merge when it replaced the record. One damaged record is counted each
    // time it is found.
    uint64_t corrupt_count() const;
    // Merges that returned no_room; each is also counted in usage().refused.
    uint64_t merge_refused() const;
    // The part of merge_refused that were tombstones, context tombstones or husks.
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
    // An expired record without its value. It stays until keep_until in the
    // place of its key's record, so a copy of that record or of an older one
    // arriving later is dropped.
    struct Husk {
        int32_t version = 0;
        Stamp incarnation, stamp;
        int64_t keep_until = 0;
    };
    using Husks = std::map<std::string, Husk, std::less<>>;

    // Everything held for one context. An entry exists exactly while it holds
    // something. A key is in at most one of husks and records.
    struct Context {
        std::optional<Tomb> floor;
        std::optional<Touch> touch;
        Tombs tombs;
        Husks husks;
        Table records;
        // The greatest stamp of anything stored here since the entry was made.
        // It is never lowered, so it may be above everything still held.
        Stamp newest;

        bool empty() const {
            return !floor && !touch && tombs.empty() && husks.empty() && records.empty();
        }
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
        bool leave_husk = false;  // apply turns the expired record found into its husk and stores nothing
        uint64_t old_cost = 0;    // cost of the record found, when one exists
        uint64_t new_cost = 0;    // cost of the record to store
        int32_t version = 0;      // version after the operation
        int64_t expires = 0;      // create and update: the expiry of the record to store
        uint64_t touch_credit = 0;  // charge of the context's touch that storing a record releases
        uint64_t husk_credit = 0;   // charge of the key's husk, which a stored record replaces
        int64_t covered_expiry = 0;  // remove: effective expiry of the record found
        const Record* found = nullptr;
    };

    // Everything held for the contexts that hash to one lock.
    struct Stripe {
        mutable std::shared_mutex mutex;
        Contexts contexts;
    };
    static constexpr size_t stripe_count = 64;

    // The budget's counters, shared by every stripe.
    struct Counters {
        uint64_t limit = 0;
        // held is the part of used that holds have taken.
        std::atomic<uint64_t> used{0}, records{0}, tombstones{0}, refused{0}, held{0};

        // Adds the bytes to used, or returns false when they do not fit.
        bool take(uint64_t bytes);
    };

    // What one operation changes in the budget. The operation notes here what it
    // frees and adds while it holds its stripe's lock, and the net reaches the
    // shared counters as one change in commit, so no other thread can take
    // freed bytes that the same operation is about to use. Bytes that may not
    // fit are reserved in the shared counter first; commit gives back whatever
    // part of a reservation the operation did not use.
    class Ledger {
    public:
        explicit Ledger(Counters& counters) : counters_(counters) {}
        Ledger(const Ledger&) = delete;
        Ledger& operator=(const Ledger&) = delete;
        ~Ledger() { commit(); }

        // Takes the bytes from the budget now, or returns false when they do not fit.
        bool reserve(uint64_t bytes);
        // Makes the reservation at least this large: takes from the budget
        // only the part of the bytes that is not reserved already, or returns
        // false when that part does not fit.
        bool cover(uint64_t bytes);
        // Adds bytes the budget was already charged, a hold's, to the reservation.
        void adopt(uint64_t bytes) { reserved_ += static_cast<int64_t>(bytes); }
        // Notes the bytes as added, reserving whatever part of the net so far is
        // not yet reserved. Notes nothing and returns false when that does not fit.
        bool charge(uint64_t bytes);
        // For bytes that fit because the operation frees at least as many.
        void add(uint64_t bytes) { bytes_ += static_cast<int64_t>(bytes); }
        void release(uint64_t bytes) { bytes_ -= static_cast<int64_t>(bytes); }
        void commit();

        int64_t records = 0, tombstones = 0;

    private:
        Counters& counters_;
        int64_t bytes_ = 0, reserved_ = 0;
    };

    Stripe& stripe_of(std::string_view context);
    const Stripe& stripe_of(std::string_view context) const;
    // The members below that take a stripe or a context are called with the
    // stripe's lock held.
    //
    // The context tombstone, the key's tombstone or the key's husk, unless its
    // keep_until has passed: then it covers nothing and counts as not held.
    static const Tomb* floor_in_force(const Context&, int64_t now);
    static const Tomb* tomb_in_force(const Context&, std::string_view key, int64_t now);
    static const Husk* husk_in_force(const Context&, std::string_view key, int64_t now);
    // Removes the context tombstone, and the key's tombstone and husk when a
    // key is given, if their keep_until has passed.
    void drop_passed(Context&, std::string_view context, const std::string* key, int64_t now, Ledger&);
    // The record's own expiry, or the context touch's when that touch is newer
    // than the record's value stamp.
    static int64_t effective_expires(const Context&, const Record&);
    // Turns the record into its husk, kept until now + tombstone_seconds, and
    // returns the position after it. The husk takes part of what the record
    // was charged, so it always fits. The caller settles the touch.
    Table::iterator leave_husk(Context&, std::string_view context, Table::iterator record, int64_t now,
                               Ledger&);
    // Removes the key's husk, if it holds one, and releases its charge.
    void drop_husk(Context&, std::string_view context, std::string_view key, Ledger&);
    // The keep_until of the tombstone a remove at now leaves for a record with
    // this effective expiry, before the tombstone it replaces is counted in.
    int64_t removal_until(int64_t covered_expiry, int64_t now) const;
    // The keep_until of the context tombstone a remove_context at now leaves:
    // past everything the context holds.
    int64_t cover_until(const Context&, int64_t now) const;
    // Replaces everything the context holds with one context tombstone.
    // Returns false, having stored nothing, when the context held nothing and
    // the tombstone does not fit.
    bool drop_context(Stripe&, const Op&, int64_t now, Ledger&);
    // Removes the touch, the record tombstones, the husks and the records of
    // the context that a context tombstone with this stamp covers, and
    // releases what they were charged.
    void clear_covered(Context&, std::string_view context, const Stamp& floor, Ledger&);
    // invalid unless the item is well formed and within the bounds at now.
    Status validate_item(const Item&, int64_t now) const;
    Status merge_item(Context&, const Item&, Ledger&);
    // merge with a ledger that starts with this many bytes already taken from
    // the budget and counted in its held.
    Status merge_held(const Item&, int64_t now, uint64_t held);
    // The bytes merging the item at now would take from the budget: for a
    // record what it costs beyond what it takes the place of, for every other
    // kind what it adds beyond everything the merge frees. context is what
    // the store holds for the item's context, or null when it holds nothing.
    uint64_t need(const Context* context, const Item&, int64_t now) const;
    // Takes need from the budget into the hold. Returns no_room, having
    // counted it, when the bytes do not fit.
    Status hold_for(const Context* context, const Item&, int64_t now, Hold&);
    // Returns whether the touch was stored.
    bool apply_touch(Stripe&, const Op&, int64_t now, Ledger&);
    // What is held, as the item for_each_item reports for it.
    static Item floor_item(std::string_view context, const Tomb&);
    static Item touch_item(std::string_view context, const Touch&);
    static Item tomb_item(std::string_view context, std::string_view key, const Tomb&);
    static Item husk_item(std::string_view context, std::string_view key, const Husk&);
    static Item record_item(std::string_view context, std::string_view key, const Record&);
    // Whether the record still matches the tag it was stored with. Counts it
    // in corrupt_count when it does not.
    bool sound(std::string_view context, std::string_view key, const Record&) const;
    // Appends the context's items of this pass that lie after the cursor, as
    // export_some does, and moves the cursor. Returns false when it stopped
    // for size, and true when the context has nothing more for the pass.
    // start is the size of out when the call began and count the items the
    // call has appended so far.
    bool export_context(const std::string& name, const Context&, Export what, size_t max_bytes,
                        size_t start, Cursor&, std::string& out, size_t& count) const;
    // Charges the context's touch entry when the context holds no records and
    // releases the charge when it holds some. Called after the context's
    // records change.
    void settle_touch(Context&, std::string_view context, Ledger&);
    // What sweep does for one context.
    void sweep_context(Context&, const std::string& context, int64_t now, bool peers_current, Ledger&);
    Decision decide(const Stripe&, const Op&, int64_t now) const;
    uint64_t tag_of(std::string_view context, std::string_view key, const Record&) const;

    Config config_;
    std::array<Stripe, stripe_count> stripes_;
    Counters usage_;
    std::atomic<uint64_t> merge_refused_{0}, merge_refused_tombstones_{0}, merge_invalid_{0};
    mutable std::atomic<uint64_t> corrupt_{0};
};

}  // namespace rs
