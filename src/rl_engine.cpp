// SPDX-License-Identifier: Apache-2.0
#include "rl_engine.hpp"

#include <algorithm>
#include <initializer_list>
#include <utility>

#include "bytes.hpp"
#include "rl_impl.hpp"
#include "rs_tag.hpp"

namespace rl {
namespace {

using rs::put_be;

// Two bytes of length, then the text. Only the low 16 bits of a longer
// length are written; no text a store accepts is that long.
void put_text(std::string& out, std::string_view text) {
    put_be(out, text.size() & 0xffff, 2);
    out.append(text);
}

uint64_t hashed(const std::string& bytes) {
    return rs::siphash24(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
}

// The reason a refuse carries on the wire, and back. A reason this version
// does not define comes from a later one, and is taken as a version refusal.
uint8_t wire_reason(Cause cause) {
    switch (cause) {
        case Cause::version: return 1;
        case Cause::node: return 2;
        case Cause::members: return 3;
        case Cause::setting: return 4;
        default: return 5;   // clock
    }
}
Cause refusal_of(uint8_t reason) {
    switch (reason) {
        case 2: return Cause::node;
        case 3: return Cause::members;
        case 4: return Cause::setting;
        case 5: return Cause::clock;
        default: return Cause::version;
    }
}

// The reason of a store_refuse is 1 for absent and 2 to 8 for the seven
// shape words; the causes are declared in that order.
Cause store_cause(unsigned wire) {
    return static_cast<Cause>(static_cast<unsigned>(Cause::absent) + wire - 1);
}
uint8_t store_reason(Cause cause) {
    return static_cast<uint8_t>(static_cast<unsigned>(cause) - static_cast<unsigned>(Cause::absent) + 1);
}

// The store core's freshness rule: nothing may reach a store more than half
// the tombstone retention after its sender last held it, and these bounds are
// the longest an item can wait before it is sent or before its link is
// dropped. In milliseconds: 500 * tombstone_seconds must exceed their sum.
bool fresh_enough(const rs::Config& c, const Timing& t) {
    const uint64_t longest =
        uint64_t{t.exchange_stall} + t.resume_wait + 2 * uint64_t{t.keepalive} + t.send_interval;
    return c.tombstone_seconds > 0 && static_cast<uint64_t>(c.tombstone_seconds) > longest / 500;
}

}  // namespace

// Each switch names every enumerator, so that the compiler reports one left out.
const char* name(Event e) {
    switch (e) {
    case Event::link_up: return "link_up";
    case Event::link_down: return "link_down";
    case Event::link_refused: return "link_refused";
    case Event::store_refused: return "store_refused";
    case Event::exchange_begin: return "exchange_begin";
    case Event::exchange_end: return "exchange_end";
    case Event::copy_discarded: return "copy_discarded";
    case Event::started_empty: return "started_empty";
    case Event::recovered: return "recovered";
    case Event::swept: return "swept";
    case Event::item_refused: return "item_refused";
    case Event::delete_unsaved: return "delete_unsaved";
    case Event::deletes_acked: return "deletes_acked";
    case Event::peer_lost: return "peer_lost";
    case Event::peer_left: return "peer_left";
    case Event::left: return "left";
    case Event::by_operator: return "by_operator";
    case Event::rehandshake_begin: return "rehandshake_begin";
    case Event::rehandshake_end: return "rehandshake_end";
    case Event::dropped_frame: return "dropped_frame";
    case Event::kept_refused: return "kept_refused";
    }
    return "unknown";
}

const char* name(Cause c) {
    switch (c) {
    case Cause::none: return "none";
    case Cause::start: return "start";
    case Cause::config: return "config";
    case Cause::too_many_members: return "too_many_members";
    case Cause::link_allowance: return "link_allowance";
    case Cause::deletion_file: return "deletion_file";
    case Cause::deletion_setting: return "deletion_setting";
    case Cause::merged: return "merged";
    case Cause::both_joining: return "both_joining";
    case Cause::alone: return "alone";
    case Cause::by_operator: return "by_operator";
    case Cause::peer_lost: return "peer_lost";
    case Cause::relinked: return "relinked";
    case Cause::stale_copy: return "stale_copy";
    case Cause::lost: return "lost";
    case Cause::closed: return "closed";
    case Cause::planned: return "planned";
    case Cause::version: return "version";
    case Cause::node: return "node";
    case Cause::members: return "members";
    case Cause::clock: return "clock";
    case Cause::setting: return "setting";
    case Cause::pin: return "pin";
    case Cause::hello_timeout: return "hello_timeout";
    case Cause::exchange_stalled: return "exchange_stalled";
    case Cause::keepalive: return "keepalive";
    case Cause::bad_frame: return "bad_frame";
    case Cause::bad_item: return "bad_item";
    case Cause::resume_failed: return "resume_failed";
    case Cause::rotation_conflict: return "rotation_conflict";
    case Cause::queue_full: return "queue_full";
    case Cause::absent: return "absent";
    case Cause::shape_binding: return "shape_binding";
    case Cause::shape_budget: return "shape_budget";
    case Cause::shape_value: return "shape_value";
    case Cause::shape_limits: return "shape_limits";
    case Cause::shape_retention: return "shape_retention";
    case Cause::shape_lifetime: return "shape_lifetime";
    case Cause::shape_tolerance: return "shape_tolerance";
    }
    return "unknown";
}

Read read_gated(State state, const rs::Store* store, std::string_view context, std::string_view key,
                int64_t now) {
    Read out;
    if (state != State::serving || !store) return out;
    rs::ReadResult found = store->read(context, key, now);
    out.result = result_of(found.status);
    out.version = found.version;
    out.expires = found.expires;
    out.value = std::move(found.value);
    return out;
}

uint32_t backoff_ms(unsigned attempt, const Timing& timing, uint64_t random) {
    const uint64_t base =
        std::min<uint64_t>(timing.backoff_max, uint64_t{timing.backoff_min} << std::min(attempt, 16u));
    const uint64_t half = base / 2;
    return static_cast<uint32_t>(half + random % (half + 1));
}

std::array<uint64_t, 7> shape_of(const rs::Config& c) {
    std::array<uint64_t, 7> shape{};
    std::string bytes;
    put_text(bytes, c.binding);
    shape[0] = hashed(bytes);

    bytes.clear();
    put_be(bytes, c.budget, 8);
    shape[1] = hashed(bytes);

    bytes.clear();
    put_be(bytes, c.max_value, 8);
    shape[2] = hashed(bytes);

    bytes.clear();
    put_be(bytes, c.max_context, 8);
    put_be(bytes, c.max_key, 8);
    shape[3] = hashed(bytes);

    bytes.clear();
    put_be(bytes, static_cast<uint64_t>(c.tombstone_seconds), 8);
    put_be(bytes, c.sweep_grace, 8);
    shape[4] = hashed(bytes);

    bytes.clear();
    put_be(bytes, c.max_lifetime, 8);
    shape[5] = hashed(bytes);

    bytes.clear();
    put_be(bytes, static_cast<uint64_t>(c.clock_tolerance), 8);
    shape[6] = hashed(bytes);
    return shape;
}

Cause Engine::validate(const NodeSpec& n) {
    if (n.node == 0 || n.generation == 0) return Cause::config;
    if (n.members.empty() || n.members.size() > max_members) return Cause::config;
    std::vector<uint16_t> members = n.members;
    std::sort(members.begin(), members.end());
    if (members.front() == 0) return Cause::config;
    if (std::adjacent_find(members.begin(), members.end()) != members.end()) return Cause::config;
    if (!std::binary_search(members.begin(), members.end(), n.node)) return Cause::config;
    // The first release is two servers; the wire
    // keeps the member list and its limit of 64.
    if (members.size() > 2) return Cause::too_many_members;
    if (n.strict && members.size() != 2) return Cause::config;

    if (n.stores.size() > max_stores) return Cause::config;
    std::vector<std::string_view> names;
    names.reserve(n.stores.size());
    for (const StoreSpec& s : n.stores) {
        if (s.name.empty() || s.name.size() > max_name) return Cause::config;
        names.push_back(s.name);
    }
    std::sort(names.begin(), names.end());
    if (std::adjacent_find(names.begin(), names.end()) != names.end()) return Cause::config;

    if (n.chunk_bytes < min_frame_limit) return Cause::config;
    const Timing& t = n.timing;
    for (uint32_t bound : {t.peer_wait, t.startup_wait, t.backoff_min, t.backoff_max, t.send_interval,
                           t.keepalive, t.refresh, t.refresh_stagger, t.resume_wait, t.exchange_stall, t.sweep,
                           t.leave, t.accept_rest, t.error_pause, t.poll_max, t.rotation_retry})
        if (bound == 0) return Cause::config;
    return Cause::none;
}

Impl::Impl(NodeSpec given, Host& h, Now now)
    : spec(std::move(given)), host(h), clock(spec.node), at(now), started(now.mono_ms) {
    invalid = Engine::validate(spec);
    valid = invalid == Cause::none;
    stores.resize(spec.stores.size());
    if (!valid) {
        // Every store stays Failed with that cause.
        for (Hosted& s : stores) s.cause = invalid;
        return;
    }

    members = spec.members;
    std::sort(members.begin(), members.end());
    for (uint16_t member : members) {
        if (member == spec.node) continue;
        Peer p;
        p.node = member;
        peers.push_back(std::move(p));
    }

    // The frame limit is the largest any store with a sound configuration
    // needs, whether or not its link allowance then holds.
    std::vector<bool> sound(stores.size(), false);
    for (size_t i = 0; i < stores.size(); ++i) {
        const rs::Config& c = spec.stores[i].config;
        if (rs::Store::validate(c) != rs::Status::ok || !fresh_enough(c, spec.timing)) continue;
        // With a tolerance of 0 a store takes no stamp from a clock that is
        // any part of a second ahead of its own, so it cannot share with a
        // peer. A node that is the only member has no peer to differ from.
        if (c.clock_tolerance == 0 && !peers.empty()) continue;
        sound[i] = true;
        stores[i].item_max = min_item + uint64_t{c.max_context} + c.max_key + c.max_value;
        frame_limit = std::max(frame_limit, std::max<uint64_t>(spec.chunk_bytes, stores[i].item_max) + 64);
    }

    const uint64_t fixed = peers.size() * (4 * frame_limit + fixed_per_peer);
    for (size_t i = 0; i < stores.size(); ++i) {
        if (!sound[i]) continue;
        Hosted& s = stores[i];
        const rs::Config& c = spec.stores[i].config;
        s.usage.allowance = spec.stores[i].link_allowance
                                ? spec.stores[i].link_allowance
                                : std::max<uint64_t>(uint64_t{1} << 20, c.budget / 8);
        s.usage.fixed = fixed;
        // Beside the fixed part there must be room for two items.
        if (fixed > s.usage.allowance || 2 * s.item_max > s.usage.allowance - fixed) {
            s.cause = Cause::link_allowance;
            continue;
        }
        // Merged, the peer would bring back what the unread deletes removed.
        if (spec.stores[i].deletes_damaged) {
            s.cause = Cause::deletion_file;
            continue;
        }
        s.store = std::make_shared<rs::Store>(c);
        // A kept delete that cannot be put back is as bad as one that cannot
        // be read: the store stays Failed and no entry is dropped. The cause
        // says why, so that the operator mends the clock or the setting
        // rather than remove a sound file.
        const Cause kept = load_deletes(i, now);
        if (kept != Cause::none) {
            unhost(i, kept);
            continue;
        }
        s.state = State::joining;
        s.cause = Cause::start;
        s.shape = shape_of(c);
        s.wire = static_cast<int>(by_wire.size());
        by_wire.push_back(static_cast<int>(i));
        s.links.resize(peers.size());
        s.synced_at.assign(peers.size(), now.mono_ms);
        s.swept_at = now.mono_ms;
        s.reset_at = now.mono_ms;
        s.wait_until = now.mono_ms + spec.timing.startup_wait;
        if (peers.empty()) {
            // The only member has no peer to wait for, or to merge with.
            s.state = State::serving;
            s.cause = Cause::alone;
            s.seeded = true;
            s.wait_until = never;
        }
    }
    tolerance_s = node_tolerance();
}

uint32_t Impl::node_tolerance() const {
    if (by_wire.empty()) return default_tolerance_s;
    uint32_t smallest = UINT32_MAX;
    for (int i : by_wire) {
        const int64_t t = spec.stores[static_cast<size_t>(i)].config.clock_tolerance;
        smallest = std::min(smallest, static_cast<uint32_t>(std::min<int64_t>(t, UINT32_MAX)));
    }
    return smallest;
}

void Impl::unhost(size_t store, Cause cause) {
    Hosted& s = stores[store];
    s.state = State::failed;
    s.cause = cause;
    s.store.reset();
    s.entries = 0;
    s.acked = 0;
    s.acked_above.clear();
    s.seeded = false;
    s.merged = false;
    s.sweep_now = false;
    s.wait_until = never;
    if (s.wire == no_store) return;
    // It sends no store hello from here on: the stores after it take the
    // positions one lower, which a new link learns from its hellos.
    by_wire.erase(by_wire.begin() + s.wire);
    for (size_t k = 0; k < by_wire.size(); ++k) stores[static_cast<size_t>(by_wire[k])].wire = static_cast<int>(k);
    s.wire = no_store;
    std::vector<StoreLink>().swap(s.links);
    std::vector<uint64_t>().swap(s.synced_at);
    tolerance_s = node_tolerance();
}

Peer* Impl::find(uint16_t node) {
    for (Peer& p : peers)
        if (p.node == node) return &p;
    return nullptr;
}
const Peer* Impl::find(uint16_t node) const {
    for (const Peer& p : peers)
        if (p.node == node) return &p;
    return nullptr;
}

bool Impl::charge(Hosted& s, uint64_t bytes) {
    if (bytes > s.usage.allowance - s.usage.fixed - s.usage.used) {
        ++s.usage.refused;
        return false;
    }
    s.usage.used += bytes;
    s.usage.peak = std::max(s.usage.peak, s.usage.used);
    return true;
}

void Impl::release(Hosted& s, uint64_t bytes) { s.usage.used -= std::min(bytes, s.usage.used); }

void Impl::send_link(Peer& p, const Msg& m, Now now) {
    // What is written before one of these goes out before it, so one still
    // queued is taken out and the new one goes after the batches sealed now;
    // any other link frame takes the place of the one still waiting.
    const bool ordered = m.type == Type::rehandshake || m.type == Type::rehandshake_ack;
    if (ordered) seal_all(p, now);
    std::string bytes;
    encode(m, bytes);
    p.sent_at = now.mono_ms;
    for (auto queued = p.queue.begin(); queued != p.queue.end(); ++queued) {
        if (queued->type != m.type) continue;
        if (ordered) {
            p.queue.erase(queued);
            break;
        }
        queued->bytes = std::move(bytes);
        host.ready(p.node);
        return;
    }
    Frame f;
    f.type = m.type;
    f.bytes = std::move(bytes);
    p.queue.push_back(std::move(f));
    host.ready(p.node);
}

void Impl::send(Peer& p, Frame f, Now now) {
    // A link in re-handshake is quiet: a store's frames wait, in order.
    if (p.upkeep != Upkeep::none) {
        p.held.push_back(std::move(f));
        return;
    }
    if (f.counted) ++p.answers;
    p.queue.push_back(std::move(f));
    p.sent_at = now.mono_ms;
    host.ready(p.node);
}

Msg Impl::hello(Now now) const {
    Msg m;
    m.type = Type::hello;
    m.proto = protocol;
    m.node = spec.node;
    m.generation = spec.generation;
    m.wall_ms = now.wall_ms;
    m.tolerance_s = tolerance_s;
    m.chunk_bytes = spec.chunk_bytes;
    m.flags = spec.strict ? hello_strict : 0x00;
    m.members = members;
    m.stores = static_cast<uint16_t>(by_wire.size());
    return m;
}

void Impl::lose(Peer& p, bool farewell, bool answered) {
    const bool gap = p.upkeep == Upkeep::gap;
    // Available: a plain loss of a link whose hello was accepted, before a
    // store that has never served finished its merge. That store's startup
    // wait starts again from now; with no answer by its end it serves alone
    // with what it has taken, every cover first, so nothing deleted comes
    // back (docs/store-link.md, "States and causes", alone). A refusal the
    // peer sent is an answer, not a loss: it keeps the store Joining. This
    // node's own drop for a clock that reads ahead, or for a stall while the
    // peer's pings or pongs still came (drop_answered), shows the peer was
    // there but not that it stays: the wait is answered_wait(), so
    // that a live peer redials first, and the store then serves alone as
    // after a plain loss; a refused redial is an answer (answered()) and
    // keeps it Joining. Strict stays Joining.
    p.pinged_at = never;
    if (!gap && !spec.strict && (p.refusal == Cause::none || answered) &&
        (p.phase == Phase::stores || p.phase == Phase::up)) {
        const uint64_t wait = answered ? answered_wait() : spec.timing.startup_wait;
        for (int i : by_wire) {
            Hosted& s = stores[static_cast<size_t>(i)];
            // A store the peer refused on this link (binding, budgets) had its answer too.
            if (s.state != State::joining || s.served_once || s.links[slot(p)].refused != Cause::none) continue;
            s.alone_at = s.wait_until = at.mono_ms + wait;
        }
    }
    if (!gap) {
        for (int i : by_wire) {
            Hosted& s = stores[static_cast<size_t>(i)];
            // From here on the two stores are no longer in step. What was to
            // be sent goes with the link, and the next round carries it; the
            // deletion entries stay until a later link acknowledges them.
            if (s.links[slot(p)].synced) s.synced_at[slot(p)] = at.mono_ms;
            give_up(static_cast<size_t>(i), p);
            s.links[slot(p)] = StoreLink{};
        }
        p.owed = 0;
        p.announced = 0;
        p.tolerance_s = 0;
        std::vector<int>().swap(p.theirs);
        // A re-handshake under way ends with the link. So does a requested
        // start, made or not: the next connection is made after the request,
        // as after a gap, and the next hello sets the next refresh.
        p.upkeep = Upkeep::none;
        p.requested = false;
        for (Frame& f : p.held)
            if (f.charged) release(stores[static_cast<size_t>(f.store)], f.charged);
        p.held.clear();
    }
    p.asked = false;   // an answer comes on the connection that was asked
    std::deque<Frame> kept, held;
    for (Frame& f : p.queue) {
        // Through a planned gap a store's frames wait for the resume.
        if (gap && f.type >= Type::store_hello) {
            held.push_back(std::move(f));
            continue;
        }
        if (f.charged) release(stores[static_cast<size_t>(f.store)], f.charged);
        if (farewell && (f.type == Type::hello || f.type == Type::refuse)) {
            f.charged = 0;
            f.counted = false;
            kept.push_back(std::move(f));
        }
    }
    if (gap) {
        for (Frame& f : p.held) held.push_back(std::move(f));
        p.held.swap(held);
    }
    p.queue.swap(kept);
    p.answers = 0;
    p.bye_got = false;
    p.bye_owed = false;
    p.bye_sent = false;
    p.bye_acked = false;
}

void Impl::drop(Peer& p, Cause cause, Now now, bool reconnect_now, bool answered) {
    const bool loss = unexplained(p);
    host.event(Event::link_down, 0, p.node, static_cast<uint64_t>(cause), loss);
    lose(p, true, answered);
    p.phase = Phase::dropped;
    if (loss) peer_lost(p, now);
    host.drop(p.node, cause, reconnect_now);
}

void Impl::bad_frame(Peer& p, const unsigned char* frame, size_t length, Now now) {
    host.event(Event::dropped_frame, 0, p.node, length ? frame[0] : 0, length);
    drop(p, Cause::bad_frame, now);
}

void Impl::answered() {
    linked_once = true;
    for (Hosted& s : stores) s.alone_at = never;
}

void Impl::note_refusal(Peer& p, Cause cause) {
    p.refusal = cause;
    answered();   // a peer that answers but is refused is not "no peer"
    host.event(Event::link_refused, 0, p.node, static_cast<uint64_t>(cause), 0);
}

void Impl::refuse_link(Peer& p, Cause cause, Now now) {
    Msg m;
    m.type = Type::refuse;
    m.code = wire_reason(cause);
    send_link(p, m, now);
    note_refusal(p, cause);
    drop(p, cause, now);
}

void Impl::drop_answered(Peer& p, Cause cause, Now now) {
    p.refusal = cause;
    drop(p, cause, now, false, true);
}

uint64_t Impl::answered_wait() const {
    return std::max<uint64_t>(spec.timing.startup_wait, spec.timing.backoff_max);
}

void Impl::refuse_store(size_t store, Peer& p, Cause cause, bool tell, Now) {
    forget(store, p);
    StoreLink& link = stores[store].links[slot(p)];
    link.refused = cause;
    if (tell) {
        // The store_refuse is built when the carrier asks for it, after every
        // store hello, so nothing waits in the queue for it.
        link.owed = true;
        ++p.owed;
        host.ready(p.node);
    }
    host.event(Event::store_refused, static_cast<unsigned>(store), p.node, static_cast<uint64_t>(cause), 0);
}

bool Impl::clock_ok(const Peer& p, uint64_t peer_wall_ms, Now now, bool behind_too) const {
    const uint64_t limit = 1000 * uint64_t{std::min(tolerance_s, p.tolerance_s)};
    if (peer_wall_ms > now.wall_ms) return peer_wall_ms - now.wall_ms <= limit;
    return !behind_too || now.wall_ms - peer_wall_ms <= limit;
}

void Impl::on_hello(Peer& p, const Msg& m, Now now) {
    if (m.proto != protocol) return refuse_link(p, Cause::version, now);
    if (m.node != p.node) return refuse_link(p, Cause::node, now);
    // Equal, or one number apart while a member is being added or removed.
    size_t apart = 0, mine = 0, theirs = 0;
    while (mine < members.size() || theirs < m.members.size()) {
        if (theirs == m.members.size() || (mine < members.size() && members[mine] < m.members[theirs])) {
            ++apart;
            ++mine;
        } else if (mine == members.size() || m.members[theirs] < members[mine]) {
            ++apart;
            ++theirs;
        } else {
            ++mine;
            ++theirs;
        }
    }
    if (apart > 1) return refuse_link(p, Cause::members, now);
    if (((m.flags & hello_strict) != 0) != spec.strict || m.chunk_bytes != spec.chunk_bytes)
        return refuse_link(p, Cause::setting, now);
    p.tolerance_s = m.tolerance_s;
    if (!clock_ok(p, m.wall_ms, now, true)) return refuse_link(p, Cause::clock, now);
    // First contact is this hello accepted, not the connection that carried it.
    answered();

    // After a planned gap: the link resumes, or this hello begins a new one.
    if (p.upkeep == Upkeep::gap && resume(p, m, now)) return;
    p.generation = m.generation;
    // The lower node refreshes the link; the higher starts one only when asked.
    due_after_hello(p, now);
    p.refusal = Cause::none;
    p.announced = m.stores;
    p.phase = Phase::stores;
    p.deadline = now.mono_ms + spec.timing.peer_wait;
    host.event(Event::link_up, 0, p.node, m.stores, 0);
    // A Frozen store rejoins as Joining, so no store hello says Frozen.
    thaw(now);
    // Round 1 of every store follows the hello.
    for (int i : by_wire)
        if (!start_round(static_cast<size_t>(i), p, now)) return;
    if (p.announced == 0) stores_complete(p, now);
}

void Impl::on_refuse(Peer& p, const Msg& m, Now now) {
    const Cause cause = refusal_of(m.code);
    note_refusal(p, cause);
    drop(p, cause, now);
}

bool Impl::on_store_hello(Peer& p, const Msg& m, Now now) {
    // Once every store hello has come, one more opens or answers a later
    // round.
    if (p.phase == Phase::up) return on_round_hello(p, m, now);
    // Round 1 follows the hello, one store after the other. No store that
    // says hello is Failed.
    if (p.phase != Phase::stores || m.store != p.theirs.size() || m.round != 1) return false;
    if (m.code == static_cast<uint8_t>(State::failed)) return false;
    int mine = no_store;
    for (int i : by_wire) {
        if (spec.stores[static_cast<size_t>(i)].name == m.name) {
            mine = i;
            break;
        }
    }
    if (mine != no_store) {
        StoreLink& link = stores[static_cast<size_t>(mine)].links[slot(p)];
        if (link.announced) return false;   // the same name twice
        link.announced = true;
    }
    if (p.theirs.empty()) p.theirs.reserve(p.announced);
    p.theirs.push_back(mine);
    if (mine != no_store) {
        const std::array<uint64_t, 7>& shape = stores[static_cast<size_t>(mine)].shape;
        bool same = true;
        for (unsigned word = 0; word < shape.size(); ++word) {
            if (shape[word] == m.shape[word]) continue;
            refuse_store(static_cast<size_t>(mine), p, store_cause(2 + word), true, now);
            same = false;
            break;
        }
        if (same) got_hello(static_cast<size_t>(mine), p, m, now);
        if (!live(p.phase)) return true;   // the round could not begin and the link was dropped
    }
    if (p.theirs.size() == p.announced) stores_complete(p, now);
    return true;
}

bool Impl::on_store_refuse(Peer& p, const Msg& m, Now now) {
    // It names one of the peer's own stores, by its place among its hellos.
    if (p.phase != Phase::up || m.store >= p.theirs.size()) return false;
    const int mine = p.theirs[m.store];
    if (mine == no_store) return true;   // a store this node does not host
    if (stores[static_cast<size_t>(mine)].links[slot(p)].refused != Cause::none) return true;
    refuse_store(static_cast<size_t>(mine), p, store_cause(m.code), false, now);
    return true;
}

void Impl::stores_complete(Peer& p, Now now) {
    p.phase = Phase::up;
    for (int i : by_wire) {
        const StoreLink& link = stores[static_cast<size_t>(i)].links[slot(p)];
        if (!link.announced && link.refused == Cause::none)
            refuse_store(static_cast<size_t>(i), p, Cause::absent, true, now);
    }
}

Engine::Engine(NodeSpec spec, Host& host, Now now)
    : impl_(std::make_unique<Impl>(std::move(spec), host, now)) {
    Impl& e = *impl_;
    for (size_t i = 0; i < e.stores.size(); ++i) {
        e.host.store(static_cast<unsigned>(i), e.stores[i].store);
        e.host.state(static_cast<unsigned>(i), e.stores[i].state, e.stores[i].cause, 0);
        if (e.stores[i].state == State::serving) e.host.event(Event::started_empty, static_cast<unsigned>(i), 0, 0, 0);
    }
}

Engine::~Engine() = default;

void Engine::link_up(uint16_t peer, Now now) {
    Impl& e = *impl_;
    e.at = now;
    Peer* p = e.find(peer);
    if (!p) {
        // Not a member this node links with, or no usable configuration.
        const Cause cause = e.valid ? Cause::node : e.invalid;
        e.host.event(Event::link_refused, 0, peer, static_cast<uint64_t>(cause), 0);
        e.host.event(Event::link_down, 0, peer, static_cast<uint64_t>(cause), 0);
        e.host.drop(peer, cause, false);
        return;
    }
    // The carrier brings a link up only when the one before is closed.
    if (live(p->phase) && !e.planned_gap(*p, Cause::lost, now)) link_down(peer, Cause::lost, now);
    if (e.leaving) {
        // A link made now would end without a bye; nor is one resumed.
        if (p->upkeep == Upkeep::gap) p->upkeep = Upkeep::none;
        e.lose(*p, false);
        p->phase = Phase::dropped;
        e.host.event(Event::link_down, 0, peer, static_cast<uint64_t>(Cause::planned), 0);
        e.host.drop(peer, Cause::planned, false);
        return;
    }
    e.lose(*p, false);
    p->phase = Phase::hello;
    p->deadline = now.mono_ms + e.spec.timing.peer_wait;
    p->taken_at = now.mono_ms;
    p->pulled_at = now.mono_ms;
    p->stream_at = now.mono_ms;
    Msg hello = e.hello(now);
    if (p->upkeep == Upkeep::gap) hello.flags |= hello_resume;
    e.send_link(*p, hello, now);
}

void Engine::link_down(uint16_t peer, Cause cause, Now now) {
    Impl& e = *impl_;
    e.at = now;
    Peer* p = e.find(peer);
    if (!p) return;
    if (cause == Cause::pin) e.note_refusal(*p, cause);
    // The close that follows this node's go: no loss, and reconnect at once.
    if (e.planned_gap(*p, cause, now)) {
        e.host.drop(peer, Cause::planned, true);
        return e.review(now);
    }
    const bool loss = cause != Cause::planned && e.unexplained(*p);
    if (live(p->phase)) e.host.event(Event::link_down, 0, peer, static_cast<uint64_t>(cause), loss);
    e.lose(*p, false);
    p->phase = Phase::down;
    if (loss) e.peer_lost(*p, now);
    e.review(now);
}

bool Engine::can_receive(uint16_t peer) const {
    const Peer* p = impl_->find(peer);
    return p && p->answers <= max_answers;
}

void Engine::received(uint16_t peer, const unsigned char* frame, size_t length, Now now) {
    Impl& e = *impl_;
    Peer* p = e.find(peer);
    if (!p || !live(p->phase)) return;
    e.at = now;
    // A carrier that keeps the contract never gets here; one that does not
    // must not be able to make the queue grow.
    if (p->answers > max_answers) {
        e.drop(*p, Cause::queue_full, now);
        return e.review(now);
    }
    p->taken_at = now.mono_ms;
    Msg m;
    if (!decode(frame, length, static_cast<size_t>(e.frame_limit), m)) {
        e.bad_frame(*p, frame, length, now);
        return e.review(now);
    }

    bool allowed = false;
    if (p->phase == Phase::hello) {
        if (m.type == Type::hello) {
            allowed = true;
            e.on_hello(*p, m, now);
        }
    } else {
        switch (m.type) {
            // A ping or pong reads behind by however long it was on its way,
            // so only one that reads ahead is judged; a link that is too slow
            // is ended by the keepalive bound instead.
            case Type::ping:
                allowed = true;
                if (!e.clock_ok(*p, m.wall_ms, now, false)) {
                    e.drop_answered(*p, Cause::clock, now);
                } else {
                    p->pinged_at = now.mono_ms;   // the peer is heard, for a stall (join_tick)
                    Msg pong;
                    pong.type = Type::pong;
                    pong.wall_ms = now.wall_ms;
                    e.send_link(*p, pong, now);
                }
                break;
            case Type::pong:
                allowed = true;
                if (!e.clock_ok(*p, m.wall_ms, now, false)) e.drop_answered(*p, Cause::clock, now);
                else p->pinged_at = now.mono_ms;
                break;
            case Type::refuse:
                allowed = true;
                e.on_refuse(*p, m, now);
                break;
            case Type::store_hello:
                allowed = e.on_store_hello(*p, m, now);
                break;
            case Type::store_refuse:
                allowed = e.on_store_refuse(*p, m, now);
                break;
            case Type::store_state:
                allowed = e.on_store_state(*p, m, now);
                break;
            case Type::xbegin:
                allowed = e.on_xbegin(*p, m, now);
                break;
            case Type::xchunk:
                allowed = e.on_xchunk(*p, m, now);
                break;
            case Type::xend:
                allowed = e.on_xend(*p, m, now);
                break;
            case Type::xdone:
                allowed = e.on_xdone(*p, m, now);
                break;
            case Type::write:
            case Type::touches:
                allowed = e.on_write(*p, m, now);
                break;
            case Type::ack:
                allowed = e.on_ack(*p, m, now);
                break;
            case Type::bye:
                allowed = e.on_bye(*p, m, now);
                break;
            case Type::bye_ack:
                allowed = e.on_bye_ack(*p, now);
                break;
            case Type::rehandshake:
                allowed = e.on_rehandshake(*p, m, now);
                break;
            case Type::rehandshake_ack:
                allowed = e.on_rehandshake_ack(*p, m, now);
                break;
            default:   // view among them: kept in the codec for later, never sent
                break;
        }
    }
    // A handler that dropped the link itself has said why.
    if (!allowed && live(p->phase)) e.bad_frame(*p, frame, length, now);
    e.review(now);
}

bool Engine::next_frame(uint16_t peer, std::string& out, Now now) {
    Impl& e = *impl_;
    Peer* p = e.find(peer);
    if (!p) return false;
    e.at = now;
    if (!p->queue.empty()) {
        Frame f = std::move(p->queue.front());
        p->queue.pop_front();
        if (f.charged) e.release(e.stores[static_cast<size_t>(f.store)], f.charged);
        if (f.counted) --p->answers;
        out = std::move(f.bytes);
        p->sent_at = now.mono_ms;
        p->pulled_at = now.mono_ms;
        // A round that waited for room in the link allowance may now open.
        if (f.charged) e.review(now);
        return true;
    }
    // What is owed to the peer, and the streams, are built only now that
    // nothing queued is ahead of them: the store refusals first, then for
    // each store its state and the next frame of its round. A link in
    // re-handshake builds none of them.
    if (!live(p->phase) || p->upkeep != Upkeep::none) return false;
    if (p->owed != 0) {
        for (int i : e.by_wire) {
            Hosted& s = e.stores[static_cast<size_t>(i)];
            StoreLink& link = s.links[e.slot(*p)];
            if (!link.owed) continue;
            link.owed = false;
            --p->owed;
            Msg m;
            m.type = Type::store_refuse;
            m.store = static_cast<uint16_t>(s.wire);
            m.code = store_reason(link.refused);
            out.clear();
            encode(m, out);
            p->sent_at = now.mono_ms;
            p->pulled_at = now.mono_ms;
            return true;
        }
    }
    for (int i : e.by_wire) {
        if (!e.store_frame(static_cast<size_t>(i), *p, out, now)) continue;
        p->sent_at = now.mono_ms;
        p->pulled_at = now.mono_ms;
        // The frame may have been the last of a round.
        e.review(now);
        return true;
    }
    // A leave's bye follows everything else.
    if (e.bye_frame(*p, out)) {
        p->sent_at = now.mono_ms;
        p->pulled_at = now.mono_ms;
        return true;
    }
    return false;
}

void Engine::tick(Now now) {
    Impl& e = *impl_;
    e.at = now;
    const Timing& t = e.spec.timing;
    for (Peer& p : e.peers) {
        if (p.phase == Phase::hello || p.phase == Phase::stores) {
            if (now.mono_ms >= p.deadline) e.drop(p, Cause::hello_timeout, now);
        } else if (p.phase == Phase::up && p.upkeep != Upkeep::answered) {
            // From a go to the resume the keepalive stands still.
            if (since(now, p.taken_at) >= 2 * uint64_t{t.keepalive}) {
                e.drop(p, Cause::keepalive, now);
            } else if (since(now, p.sent_at) >= t.keepalive) {
                Msg ping;
                ping.type = Type::ping;
                ping.wall_ms = now.wall_ms;
                e.send_link(p, ping, now);
            }
        }
    }
    e.join_tick(now);
    e.write_tick(now);
    e.upkeep_tick(now);
    e.review(now);
}

uint64_t Engine::next_deadline() const {
    const Impl& e = *impl_;
    const Timing& t = e.spec.timing;
    uint64_t earliest = UINT64_MAX;
    for (const Peer& p : e.peers) {
        if (p.phase == Phase::hello || p.phase == Phase::stores) {
            earliest = std::min(earliest, p.deadline);
        } else if (p.phase == Phase::up && p.upkeep != Upkeep::answered) {
            earliest = std::min(earliest, p.taken_at + 2 * uint64_t{t.keepalive});
            earliest = std::min(earliest, p.sent_at + t.keepalive);
        }
    }
    return std::min({earliest, e.join_deadline(), e.write_deadline(), e.leave_deadline(), e.upkeep_deadline()});
}

Written Engine::submit(unsigned store, rs::Op op, Now now) {
    Impl& e = *impl_;
    e.at = now;
    if (e.leaving || store >= e.stores.size() || e.stores[store].state != State::serving) return Written{};
    const Written written = e.submit(store, std::move(op), now);
    e.review(now);
    return written;
}

Result Engine::touch(unsigned store, std::string_view context, int64_t expires, Now now) {
    Impl& e = *impl_;
    e.at = now;
    if (e.leaving || store >= e.stores.size() || e.stores[store].state != State::serving) return Result::unavailable;
    const Result result = e.touch(store, context, expires, now);
    e.review(now);
    return result;
}

void Engine::serve_alone(Now now) {
    Impl& e = *impl_;
    e.at = now;
    e.serve_alone(now);
    e.review(now);
}

void Engine::fail(unsigned store, Cause cause, Now now) {
    Impl& e = *impl_;
    e.at = now;
    if (store >= e.stores.size() || e.stores[store].state == State::failed) return;
    e.fail(store, cause, now);
    e.review(now);
}

void Engine::leave(Now now) {
    Impl& e = *impl_;
    e.at = now;
    e.leave(now);
    e.review(now);
}

bool Engine::left() const { return impl_->left; }

State Engine::state(unsigned store) const {
    return store < impl_->stores.size() ? impl_->stores[store].state : State::failed;
}

Cause Engine::reason(unsigned store) const {
    const Impl& e = *impl_;
    if (store >= e.stores.size()) return Cause::config;
    const Hosted& s = e.stores[store];
    if (s.state != State::joining) return s.cause;
    for (const Peer& p : e.peers)
        if (p.refusal != Cause::none) return p.refusal;
    for (size_t k = 0; k < e.peers.size(); ++k) {
        const Phase phase = e.peers[k].phase;
        if ((phase == Phase::stores || phase == Phase::up) && s.links[k].refused != Cause::none)
            return s.links[k].refused;
    }
    return s.cause;
}

LinkUsage Engine::link_usage(unsigned store) const {
    return store < impl_->stores.size() ? impl_->stores[store].usage : LinkUsage{};
}

size_t Engine::frame_limit() const { return static_cast<size_t>(impl_->frame_limit); }

bool Engine::idle() const {
    for (const Peer& p : impl_->peers) {
        // A re-handshake under way; a start that is only due does not count.
        if (p.upkeep != Upkeep::none) return false;
        if (p.phase == Phase::hello || p.phase == Phase::stores) return false;
        // What still waits for a peer whose link is down or dropped can go
        // nowhere without a new link, so only a link that is up counts.
        if (p.phase == Phase::up && (!p.queue.empty() || p.owed != 0 || (p.bye_owed && !p.bye_sent))) return false;
    }
    return !impl_->sending() && impl_->rounds_closed();
}

}  // namespace rl
