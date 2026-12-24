// SPDX-License-Identifier: Apache-2.0
// The link simulation: two nodes, each context written only on its owner, with
// faults drawn at random, in three configurations. Every run is repeated
// exactly by its configuration and seed.
//
//   check_rl_sim [N]                         seeds 1 to N of every configuration (200)
//   check_rl_sim N config seed [steps [trace]]
//                                            one run, config 0 to 2, cut short after
//                                            `steps` steps; trace prints each step
//
// RL_SIM_STATS in the environment prints what the runs did.
#include <algorithm>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "rl_engine.hpp"
#include "rl_msg.hpp"
#include "rl_sim.hpp"
#include "rs_check.hpp"
#include "rs_wire.hpp"

namespace {

using rl::Event;
using rl::Result;
using rl::State;

constexpr unsigned stores_n = 2, contexts_n = 4, keys_n = 3;
constexpr unsigned default_steps = 400;
constexpr uint64_t settle_limit_ms = 120000;
// How often each fault is drawn, in the order of Run::fault: cut or heal,
// stall or release, kill or start, leave, skew, delay, fail_deletes,
// re-handshake. Kills and leaves are rarer: they are what make writes fragile.
constexpr uint64_t fault_weights[8] = {8, 8, 1, 1, 8, 8, 8, 8};
const char* const fault_names[8] = {"cut/heal", "stall/release", "kill/start", "leave", "skew", "delay",
                                    "fail_deletes", "rehandshake"};
constexpr uint64_t fault_total = fault_weights[0] + fault_weights[1] + fault_weights[2] + fault_weights[3] +
                                 fault_weights[4] + fault_weights[5] + fault_weights[6] + fault_weights[7];
// (d) must check at least this share of the final reads, in percent, against
// a value of a write that is not fragile.
constexpr uint64_t checked_floor = 10;

struct Setup {
    const char* name;
    bool strict;
    bool short_life;   // tombstones of 40 s, lifetimes of 15 s: splits pass the freshness horizon
};
const Setup setups[3] = {{"available", false, false}, {"strict", true, false}, {"short", false, true}};

// What a failure prints first: the configuration, the seed and the step. A
// CHECK inside the harness aborts too, and prints it through on_abort.
char where[160] = "";
bool tracing = false;

// What the runs did, printed with RL_SIM_STATS, so that a pass can be seen to
// have exercised each assertion.
struct Stats {
    uint64_t runs = 0, writes_ok = 0, writes_refused = 0, acked = 0, fragile = 0, deletes_ok = 0,
             by_ack = 0, by_bye = 0, by_round = 0, never_carried = 0, reads = 0, dead_reads_allowed = 0,
             kills = 0, leaves = 0, copy_discarded = 0, rounds = 0, rehandshakes = 0, peer_lost = 0,
             delete_unsaved = 0, deletes_acked = 0, link_downs = 0, final_values = 0, final_missing = 0, bye_acks = 0,
             final_reads = 0, final_checked = 0;
    uint64_t faults[8] = {};   // faults made, by kind
} stats;

extern "C" void on_abort(int) {
    std::fputs(where, stderr);
    std::fputc('\n', stderr);
}

[[noreturn]] void fail(int line, const std::string& what) {
    std::fprintf(stderr, "rl_sim line %d: %s\n", line, what.c_str());
    std::abort();
}
#define EXPECT(cond, what) do { if (!(cond)) fail(__LINE__, (what)); } while (false)

const char* kind_name(rs::Op::Kind k) {
    switch (k) {
        case rs::Op::create: return "create";
        case rs::Op::update: return "update";
        case rs::Op::remove: return "remove";
        case rs::Op::remove_context: return "remove_context";
        default: return "touch";
    }
}

const char* result_name(Result r) {
    static const char* const names[] = {"ok", "missing", "exists", "conflict", "no_room", "too_large",
                                        "invalid", "unavailable"};
    return names[static_cast<unsigned>(r)];
}

std::string store_name(unsigned s) { return "s" + std::to_string(s); }
std::string ctx_name(unsigned c) { return "c" + std::to_string(c); }
std::string key_name(unsigned k) { return "k" + std::to_string(k); }

class Run {
public:
    Run(const Setup& setup, uint64_t seed, unsigned steps)
        : setup_(setup), steps_(steps), seed_(seed), g_(seed * 7919 + 17), sim_(seed, options(setup)) {
        sim_.on_frame = [this](unsigned from, unsigned to, const std::string& frame, bool delivered) {
            tap(from, to, frame, delivered);
        };
        sim_.on_seen = [this](unsigned node, const Sim::Seen& seen) { watch(node, seen); };
        ttl_ = setup.short_life ? 15 : 900;
    }

    void go() {
        for (unsigned n = 1; n <= 2; ++n) start(n);
        for (step_ = 1; step_ <= steps_; ++step_) {
            set_where();
            one_step();
            sim_.run(1);
            const unsigned s = static_cast<unsigned>(g_.below(stores_n));
            const unsigned c = static_cast<unsigned>(g_.below(contexts_n));
            const unsigned k = static_cast<unsigned>(g_.below(keys_n));
            for (unsigned n = 1; n <= 2; ++n)
                if (live_[n]) check_read(n, s, c, k, sim_.read(n, ctx_name(c), key_name(k), s), false);
            check_memory();
        }
        step_ = steps_ + 1;
        set_where();
        finish();
    }

private:
    // One write, as the history keeps it.
    struct Op {
        unsigned node;
        rs::Op::Kind kind;
        unsigned store, ctx, key;
        uint64_t at;                 // mono ms it was submitted
        Result result = Result::unavailable;
        std::string value;           // create and update
        int64_t expires = 0;         // create and update, in the node's seconds
        bool acked = false;          // an ack covering its write frame, or a bye_ack, reached its node
        // create and update: it may be lost (docs/store-link.md, "What the
        // Available setting costs")
        bool fragile = false;
        bool carried = false;        // remove: an ack, a bye_ack or a finished round took it to the peer
        uint8_t carried_by = 0;      // see carry
        rs::Stamp stamp;             // remove: the stamp of its tombstone
        unsigned holders = 0;        // create and update: bit n, node n holds the value
    };

    static SimOptions options(const Setup& setup) {
        SimOptions o;
        o.nodes = 2;
        o.strict = setup.strict;
        o.stores.clear();
        for (unsigned s = 0; s < stores_n; ++s) {
            rl::StoreSpec spec = plain(store_name(s));
            spec.config.budget = 64 * 1024;
            spec.config.max_value = 512;
            spec.link_allowance = 1024 * 1024;
            if (setup.short_life) {
                spec.config.tombstone_seconds = 40;
                spec.config.sweep_grace = 6;
                spec.config.max_lifetime = 15;
            }
            o.stores.push_back(spec);
        }
        if (setup.short_life) {
            o.timing.exchange_stall = 4000;
            o.timing.keepalive = 4000;
            o.timing.resume_wait = 2000;
        }
        return o;
    }

    void set_where() {
        std::snprintf(where, sizeof where, "rl_sim: config %s seed %llu step %u (t=%llu ms)", setup_.name,
                      static_cast<unsigned long long>(seed_), step_,
                      static_cast<unsigned long long>(sim_.now()));
    }

    void trace(const std::string& line) {
        if (tracing)
            std::fprintf(stderr, "[%u t=%llu] %s\n", step_, static_cast<unsigned long long>(sim_.now()),
                         line.c_str());
    }

    // The frame tap. Write frames reaching the peer, and the ack, bye_ack and
    // rounds that answer them, say which writes the peer holds.
    void tap(unsigned from, unsigned to, const std::string& frame, bool delivered) {
        rl::Msg m;
        EXPECT(rl::decode(reinterpret_cast<const unsigned char*>(frame.data()), frame.size(), frame.size(), m),
               "a frame between the nodes does not decode");
        if (!delivered) {
            // The covers pass of the round begins when its xbegin is given.
            if (m.type == rl::Type::xbegin) xbegin_mark_[from][m.store] = Mark{true, m.round, ops_.size()};
            if (m.type == rl::Type::bye) trace("bye from " + std::to_string(from));
            return;
        }
        if (m.type == rl::Type::write) {
            EXPECT(m.store < stores_n, "a write names no store");
            auto& sent = frames_[from][m.store];
            if (m.seq == 1) sent.clear();   // the first write of a new link
            std::vector<size_t>& carried = sent[m.seq];
            const std::string binding = store_name(m.store);
            for (const std::string& bytes : m.items) {
                rs::Item item;
                size_t used = 0;
                EXPECT(rs::decode(binding, reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), item,
                                  used) == rs::Status::ok,
                       "an item of a write does not decode");
                const size_t found = op_of_item(from, m.store, item);
                if (found != none) carried.push_back(found);
                hold(to, item);
            }
        } else if (m.type == rl::Type::xchunk) {
            const std::string binding = store_name(m.store);
            for (const std::string& bytes : m.items) {
                rs::Item item;
                size_t used = 0;
                EXPECT(rs::decode(binding, reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), item,
                                  used) == rs::Status::ok,
                       "an item of a chunk does not decode");
                hold(to, item);
            }
        } else if (m.type == rl::Type::xdone) {
            // The peer has the covers of the round that reaches it: every
            // delete made before this node's covers pass began.
            EXPECT(m.store < stores_n, "an xdone names no store");
            const Mark& mark = xbegin_mark_[to][m.store];
            if (!mark.set || mark.round != m.round) return;
            for (size_t i = 0; i < mark.ops && i < ops_.size(); ++i) {
                Op& op = ops_[i];
                if (op.node == to && op.store == m.store && op.result == Result::ok) carry(op, 3);
            }
        } else if (m.type == rl::Type::ack) {
            // The writer is the node the ack reaches.
            EXPECT(m.store < stores_n, "an ack names no store");
            auto& sent = frames_[to][m.store];
            while (!sent.empty() && sent.begin()->first <= m.seq) {
                for (size_t i : sent.begin()->second) {
                    ops_[i].acked = true;
                    ops_[i].holders |= 1u << from;
                    carry(ops_[i], 1);
                }
                sent.erase(sent.begin());
            }
        } else if (m.type == rl::Type::bye_ack) {
            trace("bye_ack to " + std::to_string(to));
            ++stats.bye_acks;
            for (Op& op : ops_)
                if (op.node == to) {
                    op.acked = true;
                    if (op.result == Result::ok) op.holders |= 1u << from;
                    carry(op, 2);
                }
        }
    }

    // Which nodes hold a write's value: the writer, a node that a write or
    // chunk carrying it reached, and a peer whose ack or bye_ack covered it.
    // A write whose every holder has ended since is fragile too: nothing can
    // bring it back.
    void hold(unsigned to, const rs::Item& item) {
        if (item.kind != rs::Item::record) return;
        const size_t i = value_index(item.value);
        if (i != none) ops_[i].holders |= 1u << to;
    }
    void lose(unsigned n, int store) {
        for (Op& op : ops_) {
            if (!writes(op.kind) || op.result != Result::ok || (store >= 0 && op.store != unsigned(store))) continue;
            op.holders &= ~(1u << n);
            if (op.holders == 0) op.fragile = true;
        }
    }

    // The write a record or tombstone of a write frame carries.
    size_t op_of_item(unsigned from, unsigned store, const rs::Item& item) const {
        if (item.kind == rs::Item::record) {
            const size_t i = value_index(item.value);
            return i != none && ops_[i].node == from ? i : none;
        }
        if (item.kind != rs::Item::tombstone && item.kind != rs::Item::context_tombstone) return none;
        for (size_t i = ops_.size(); i-- > 0;) {
            const Op& op = ops_[i];
            if (op.node != from || op.store != store || op.result != Result::ok || !deletes(op.kind)) continue;
            const bool kind_ok = item.kind == rs::Item::tombstone ? op.kind == rs::Op::remove
                                                                  : op.kind == rs::Op::remove_context;
            if (kind_ok && item.context == ctx_name(op.ctx) &&
                (op.kind == rs::Op::remove_context || item.key == key_name(op.key)) && item.stamp == op.stamp)
                return i;
        }
        return none;
    }

    void watch(unsigned node, const Sim::Seen& seen) {
        if (seen.is_state) {
            EXPECT(seen.state != State::failed, "a store is Failed");
            return;
        }
        if (seen.event == Event::copy_discarded) {
            ++stats.copy_discarded;
            trace("copy_discarded on " + std::to_string(node) + " store " + std::to_string(seen.store));
            for (Op& op : ops_)
                if (op.node == node && op.store == seen.store && writes(op.kind) && op.result == Result::ok)
                    op.fragile = true;
            lose(node, static_cast<int>(seen.store));
        } else if (seen.event == Event::exchange_end) {
            ++stats.rounds;
        } else if (seen.event == Event::rehandshake_end) {
            ++stats.rehandshakes;
        } else if (seen.event == Event::peer_lost) {
            ++stats.peer_lost;
        } else if (seen.event == Event::delete_unsaved) {
            ++stats.delete_unsaved;
        } else if (seen.event == Event::deletes_acked) {
            ++stats.deletes_acked;
        } else if (seen.event == Event::link_down || seen.event == Event::link_refused) {
            ++stats.link_downs;
            trace("link_down/refused on " + std::to_string(node) + " cause " + std::to_string(seen.a));
        }
    }

    // A delete is with the peer: 1 by an ack, 2 by a bye_ack, 3 by the xdone of a round.
    static void carry(Op& op, uint8_t how) {
        if (!deletes(op.kind) || op.carried) return;
        op.carried = true;
        op.carried_by = how;
    }

    static bool writes(rs::Op::Kind k) { return k == rs::Op::create || k == rs::Op::update; }
    static bool deletes(rs::Op::Kind k) { return k == rs::Op::remove || k == rs::Op::remove_context; }

    // The history index of the write whose value this is, or none.
    size_t value_index(const std::string& value) const {
        const size_t last = value.rfind('\x1f');
        if (last == std::string::npos) return none;
        const std::string number = value.substr(last + 1);
        if (number.empty() || number.size() > 9 || number.find_first_not_of("0123456789") != std::string::npos)
            return none;
        const size_t i = static_cast<size_t>(std::stoul(number));
        return i < ops_.size() && ops_[i].value == value ? i : none;
    }

    std::string value_of(size_t seq, unsigned s, unsigned c, unsigned k) const {
        return store_name(s) + '\x1f' + ctx_name(c) + '\x1f' + key_name(k) + '\x1f' + std::to_string(seq);
    }

    // Assertions (b), (c) and (e) on one read. At the end no exception of (c)
    // stands.
    void check_read(unsigned node, unsigned s, unsigned c, unsigned k, const rl::Read& r, bool final) {
        ++stats.reads;
        if (r.result != Result::ok) return;
        const std::string head = store_name(s) + '\x1f' + ctx_name(c) + '\x1f' + key_name(k) + '\x1f';
        EXPECT(r.value.compare(0, head.size(), head) == 0, "(b) a read returned another key's value");
        const size_t i = value_index(r.value);
        EXPECT(i != none, "(b) a read returned a value never written");
        const Op& w = ops_[i];
        EXPECT(w.store == s && w.ctx == c && w.key == k, "(b) a read returned another key's value");
        EXPECT(w.result == Result::ok,
               std::string("(e) a read returned the value of a write answered ") + result_name(w.result));
        const auto dead = dead_.find(i);
        if (dead == dead_.end()) return;
        for (size_t d : dead->second) {
            const Op& rm = ops_[d];
            EXPECT(!final && rm.node != node && !rm.carried,
                   "(c) node " + std::to_string(node) + " read write " + std::to_string(i) +
                       " that remove " + std::to_string(d) + " on node " + std::to_string(rm.node) +
                       " ended" + (rm.carried ? " (carried)" : "") + (final ? " (final)" : ""));
        }
        ++stats.dead_reads_allowed;
    }

    void check_memory() {
        for (unsigned n = 1; n <= 2; ++n) {
            if (!live_[n]) continue;
            for (unsigned s = 0; s < stores_n; ++s) {
                const rl::LinkUsage u = sim_.engine(n).link_usage(s);
                EXPECT(u.fixed + u.used <= u.allowance, "(f) fixed + used is over the allowance");
            }
        }
    }

    void check_peak(unsigned n) {
        for (unsigned s = 0; s < stores_n; ++s) {
            const rl::LinkUsage u = sim_.engine(n).link_usage(s);
            EXPECT(u.fixed + u.peak <= u.allowance, "(f) fixed + peak is over the allowance");
        }
    }

    void start(unsigned n) {
        trace("start " + std::to_string(n));
        sim_.start(n);
        live_[n] = true;
    }

    // What follows the end of a node: its writes not yet acknowledged may be
    // lost, and all may be when the other node is down too.
    void ended(unsigned n) {
        live_[n] = false;
        lose(n, -1);
        for (unsigned s = 0; s < stores_n; ++s) frames_[n][s].clear();
        for (Op& op : ops_)
            if (op.node == n && writes(op.kind) && op.result == Result::ok && !op.acked) op.fragile = true;
        if (!live_[3 - n])
            for (Op& op : ops_)
                if (writes(op.kind) && op.result == Result::ok) op.fragile = true;
    }

    void kill(unsigned n) {
        trace("kill " + std::to_string(n));
        ++stats.kills;
        check_peak(n);
        sim_.kill(n);
        ended(n);
    }

    void leave(unsigned n) {
        trace("leave " + std::to_string(n));
        ++stats.leaves;
        // Sim::leave kills the node once it has left.
        sim_.leave(n);
        ended(n);
    }

    void one_step() {
        const uint64_t pick = g_.below(100);
        if (pick < 60)
            write();
        else if (pick < 75)
            touch();
        else if (pick < 90)
            sim_.run(g_.below(setup_.short_life ? 5001 : 201));
        else
            fault();
    }

    void write() {
        const unsigned s = static_cast<unsigned>(g_.below(stores_n));
        const unsigned c = static_cast<unsigned>(g_.below(contexts_n));
        const unsigned k = static_cast<unsigned>(g_.below(keys_n));
        const uint64_t pick = g_.below(100);
        const bool conditional = g_.below(2) == 1;
        const unsigned owner = 1 + c % 2;
        if (!live_[owner]) return;   // session affinity: nothing is written on another node
        Op op;
        op.node = owner;
        op.kind = pick < 40 ? rs::Op::create : pick < 65 ? rs::Op::update : pick < 85 ? rs::Op::remove
                                                                                     : rs::Op::remove_context;
        op.store = s;
        op.ctx = c;
        op.key = k;
        op.at = sim_.now();
        const size_t seq = ops_.size();
        const std::string ctx = ctx_name(c), key = key_name(k);
        rl::Written w;
        if (writes(op.kind)) {
            op.value = value_of(seq, s, c, k);
            op.expires = static_cast<int64_t>(sim_.wall(owner) / 1000) + ttl_;
        }
        if (op.kind == rs::Op::create) {
            w = sim_.create(owner, ctx, key, op.value, ttl_, s);
        } else if (op.kind == rs::Op::update) {
            int32_t expected = 0;
            if (conditional) {
                const rl::Read r = sim_.read(owner, ctx, key, s);
                check_read(owner, s, c, k, r, false);
                expected = r.result == Result::ok ? r.version : 1;
            }
            w = sim_.update(owner, ctx, key, op.value, expected, ttl_, s);
        } else if (op.kind == rs::Op::remove) {
            w = sim_.remove(owner, ctx, key, s);
        } else {
            w = sim_.remove_context(owner, ctx, s);
        }
        op.result = w.result;
        if (w.result == Result::ok) op.holders = 1u << owner;
        ops_.push_back(op);
        trace(std::string(kind_name(op.kind)) + " #" + std::to_string(seq) + " on " + std::to_string(owner) +
              " " + store_name(s) + "/" + ctx + (op.kind == rs::Op::remove_context ? "" : "/" + key) + " -> " +
              result_name(w.result));
        if (!deletes(op.kind) || w.result != Result::ok) return;
        // The tombstone the store now holds for it, which a write frame or a
        // round carries.
        bool found = false;
        sim_.store(owner, s).for_each_item([&](const rs::Item& item) {
            if (item.context != ctx) return;
            if ((op.kind == rs::Op::remove && item.kind == rs::Item::tombstone && item.key == key) ||
                (op.kind == rs::Op::remove_context && item.kind == rs::Item::context_tombstone)) {
                ops_[seq].stamp = item.stamp;
                found = true;
            }
        });
        EXPECT(found, "a remove answered ok left no tombstone");
        // Every write of the key, or the context, answered ok before it is dead.
        for (size_t i = 0; i < seq; ++i) {
            const Op& before = ops_[i];
            if (!writes(before.kind) || before.result != Result::ok || before.store != s || before.ctx != c) continue;
            if (op.kind == rs::Op::remove && before.key != k) continue;
            dead_[i].push_back(seq);
        }
    }

    void touch() {
        const unsigned s = static_cast<unsigned>(g_.below(stores_n));
        const unsigned c = static_cast<unsigned>(g_.below(contexts_n));
        const unsigned owner = 1 + c % 2;
        if (!live_[owner]) return;
        const int64_t expires = static_cast<int64_t>(sim_.wall(owner) / 1000) + ttl_;
        const Result r = sim_.touch(owner, ctx_name(c), ttl_, s);
        if (r == Result::ok) touches_.push_back(Touch{ops_.size(), s, c, expires});
        trace("touch on " + std::to_string(owner) + " " + store_name(s) + "/" + ctx_name(c) + " -> " +
              result_name(r));
    }

    void fault() {
        uint64_t kind = 0;
        for (uint64_t pick = g_.below(fault_total); pick >= fault_weights[kind]; ++kind) pick -= fault_weights[kind];
        const unsigned n = 1 + static_cast<unsigned>(g_.below(2));
        const unsigned other = 3 - n;
        switch (kind) {
            case 0:
                ++stats.faults[0];
                if (cut_) {
                    trace("heal");
                    sim_.heal(1, 2);
                } else {
                    trace("cut");
                    sim_.cut(1, 2);
                }
                cut_ = !cut_;
                break;
            case 1:
                ++stats.faults[1];
                stalled_[n] = !stalled_[n];
                trace(std::string(stalled_[n] ? "stall " : "release ") + std::to_string(n) + "->" +
                      std::to_string(other));
                sim_.stall(n, other, stalled_[n]);
                break;
            case 2:
                ++stats.faults[2];
                if (live_[n])
                    kill(n);
                else
                    start(n);
                break;
            case 3:
                if (!live_[n]) break;
                ++stats.faults[3];
                leave(n);
                break;
            case 4: {
                ++stats.faults[4];
                const int64_t offset = static_cast<int64_t>(g_.below(4001)) - 2000;
                trace("skew " + std::to_string(n) + " " + std::to_string(offset));
                sim_.skew(n, offset);
                break;
            }
            case 5: {
                ++stats.faults[5];
                const uint32_t low = 1 + static_cast<uint32_t>(g_.below(60));
                const uint32_t high = low + static_cast<uint32_t>(g_.below(61 - low));
                trace("delay " + std::to_string(low) + ".." + std::to_string(high));
                sim_.delay(1, 2, low, high);
                break;
            }
            case 6:
                ++stats.faults[6];
                failing_[n] = !failing_[n];
                trace(std::string("fail_deletes ") + std::to_string(n) + (failing_[n] ? " on" : " off"));
                sim_.fail_deletes(n, failing_[n]);
                break;
            default: {
                const uint8_t reason = static_cast<uint8_t>(1 + g_.below(2));
                if (!live_[n]) break;
                ++stats.faults[7];
                trace("rehandshake " + std::to_string(n) + " reason " + std::to_string(reason));
                sim_.engine(n).request_rehandshake(static_cast<uint16_t>(other), reason, sim_.now_of(n));
                break;
            }
        }
    }

    void finish() {
        trace("end");
        for (unsigned n = 1; n <= 2; ++n) {
            sim_.skew(n, 0);
            if (stalled_[n]) sim_.stall(n, 3 - n, false);
            stalled_[n] = false;
            sim_.fail_deletes(n, false);
            failing_[n] = false;
        }
        if (cut_) sim_.heal(1, 2);
        cut_ = false;
        for (unsigned n = 1; n <= 2; ++n)
            if (!live_[n]) start(n);
        sim_.run(sim_.spec(1).timing.startup_wait + 1);
        if (setup_.strict) {
            for (unsigned n = 1; n <= 2; ++n) {
                bool joining = false;
                for (unsigned s = 0; s < stores_n; ++s)
                    if (sim_.state(n, s) == State::joining) joining = true;
                if (joining) {
                    trace("serve_alone " + std::to_string(n));
                    sim_.engine(n).serve_alone(sim_.now_of(n));
                }
            }
        }
        EXPECT(sim_.settle(settle_limit_ms), "liveness: the final settle did not end within 120 s");
        const int64_t now_s = static_cast<int64_t>(sim_.wall(1) / 1000);

        // (a) agreement.
        for (unsigned s = 0; s < stores_n; ++s) {
            for (unsigned n = 1; n <= 2; ++n) {
                EXPECT(sim_.state(n, s) == State::serving, "(a) a store is not Serving at the end");
                EXPECT(sim_.store(n, s).usage().held == 0, "(a) a hold is left at the end");
            }
            if (!setup_.short_life) {
                if (!same(sim_, 1, 2, s)) show_items(s, now_s);
                EXPECT(same(sim_, 1, 2, s), "(a) the two nodes hold different items");
                continue;
            }
            for (unsigned c = 0; c < contexts_n; ++c) {
                for (unsigned k = 0; k < keys_n; ++k) {
                    const rl::Read a = sim_.read(1, ctx_name(c), key_name(k), s);
                    const rl::Read b = sim_.read(2, ctx_name(c), key_name(k), s);
                    if (a.result != b.result || a.value != b.value || a.version != b.version ||
                        a.expires != b.expires)
                        show_items(s, now_s);
                    EXPECT(a.result == b.result && a.value == b.value && a.version == b.version &&
                               a.expires == b.expires,
                           "(a) the two nodes read " + store_name(s) + "/" + ctx_name(c) + "/" + key_name(k) +
                               " differently: " + result_name(a.result) + " #" + std::to_string(value_index(a.value)) +
                               " v" + std::to_string(a.version) + " e" + std::to_string(a.expires) + " and " +
                               result_name(b.result) + " #" + std::to_string(value_index(b.value)) + " v" +
                               std::to_string(b.version) + " e" + std::to_string(b.expires));
                }
            }
            if (live_items(1, s, now_s) != live_items(2, s, now_s)) show_items(s, now_s);
            EXPECT(live_items(1, s, now_s) == live_items(2, s, now_s), "(a) the two nodes hold different items");
        }

        // (b) to (e) on the final reads.
        for (unsigned s = 0; s < stores_n; ++s)
            for (unsigned c = 0; c < contexts_n; ++c)
                for (unsigned k = 0; k < keys_n; ++k) final_key(s, c, k, now_s);

        // (e) no refused value is held.
        for (unsigned n = 1; n <= 2; ++n) {
            for (unsigned s = 0; s < stores_n; ++s) {
                sim_.store(n, s).for_each_item([&](const rs::Item& item) {
                    if (item.kind != rs::Item::record) return;
                    const size_t i = value_index(item.value);
                    EXPECT(i != none, "(e) a store holds a value never written");
                    EXPECT(ops_[i].result == Result::ok, "(e) a store holds the value of a refused write");
                });
            }
        }

        ++stats.runs;
        for (const Op& op : ops_) {
            if (writes(op.kind)) {
                ++(op.result == Result::ok ? stats.writes_ok : stats.writes_refused);
                if (op.result == Result::ok && op.acked) ++stats.acked;
                if (op.result == Result::ok && op.fragile) ++stats.fragile;
            } else if (op.result == Result::ok) {
                ++stats.deletes_ok;
                ++(op.carried_by == 1 ? stats.by_ack : op.carried_by == 2 ? stats.by_bye
                                                   : op.carried_by == 3 ? stats.by_round : stats.never_carried);
            }
        }

        // (f) and (g).
        for (unsigned n = 1; n <= 2; ++n) {
            check_peak(n);
            for (unsigned s = 0; s < stores_n; ++s)
                EXPECT(sim_.kept(n, s) == 0, "(g) a deletion entry is still kept at the end");
        }
    }

    // Every item of the store on both nodes, for a failure of (a).
    void show_items(unsigned s, int64_t now_s) {
        static const char* const kinds[] = {"?", "record", "tombstone", "context_tombstone", "touch", "husk"};
        std::fprintf(stderr, "store %s at %lld s:\n", store_name(s).c_str(), static_cast<long long>(now_s));
        for (unsigned n = 1; n <= 2; ++n) {
            sim_.store(n, s).for_each_item([&](const rs::Item& i) {
                std::fprintf(stderr, "  node %u %s %s/%s v%d expires %lld keep_until %lld stamp %llu.%u.%u inc %llu.%u.%u%s\n",
                             n, kinds[i.kind], i.context.c_str(), i.key.c_str(), i.version,
                             static_cast<long long>(i.expires), static_cast<long long>(i.keep_until),
                             static_cast<unsigned long long>(i.stamp.ms), i.stamp.counter, i.stamp.node,
                             static_cast<unsigned long long>(i.incarnation.ms), i.incarnation.counter,
                             i.incarnation.node, i.kind == rs::Item::record ? (" #" + std::to_string(value_index(i.value))).c_str() : "");
            });
        }
    }

    // The items of the third configuration that are compared: no husks, no
    // touch whose expiry has passed, and no record that read reports missing.
    std::vector<std::string> live_items(unsigned n, unsigned s, int64_t now_s) {
        std::vector<std::string> out;
        sim_.store(n, s).for_each_item([&](const rs::Item& item) {
            if (item.kind == rs::Item::husk) return;
            if (item.kind == rs::Item::touch && item.expires <= now_s) return;
            // A tombstone or floor whose keep_until has passed covers
            // nothing and waits for its sweep.
            if ((item.kind == rs::Item::tombstone || item.kind == rs::Item::context_tombstone) &&
                item.keep_until <= now_s)
                return;
            if (item.kind == rs::Item::record &&
                sim_.store(n, s).read(item.context, item.key, now_s).status != rs::Status::ok)
                return;
            out.emplace_back();
            rs::encode(store_name(s), item, out.back());
        });
        std::sort(out.begin(), out.end());
        return out;
    }

    // (d) for one key, and (b), (c) and (e) on its reads.
    void final_key(unsigned s, unsigned c, unsigned k, int64_t now_s) {
        auto touches_key = [&](const Op& op) {
            if (op.store != s || op.ctx != c || op.result != Result::ok) return false;
            return op.kind == rs::Op::remove_context || op.key == k;
        };
        size_t latest = none;   // the latest write answered ok that is not fragile
        for (size_t i = 0; i < ops_.size(); ++i)
            if (touches_key(ops_[i]) && !ops_[i].fragile) latest = i;
        std::set<std::string> allowed;
        bool missing_ok = latest == none || deletes(ops_[latest].kind);
        if (!missing_ok) allowed.insert(ops_[latest].value);
        for (size_t i = latest == none ? 0 : latest + 1; i < ops_.size(); ++i) {
            const Op& op = ops_[i];
            if (!touches_key(op) || !writes(op.kind) || !op.fragile) continue;
            allowed.insert(op.value);
            if (op.kind == rs::Op::create) missing_ok = true;
        }
        if (!missing_ok) {
            // The kept value may have expired: it lives to its own expiry, or
            // to that of a later touch of its context that the store holds.
            int64_t soonest = ops_[latest].expires;
            for (const Touch& t : touches_)
                if (t.at > latest && t.store == s && t.ctx == c) soonest = std::min(soonest, t.expires);
            if (now_s >= soonest) missing_ok = true;
        }
        // Every value that could be in force has expired: the kept one, each
        // fragile one after it, and each later touch of the context. The key
        // must then read missing everywhere, and in the third configuration
        // that is what (d) checks.
        bool expired = false;
        if (latest != none && writes(ops_[latest].kind)) {
            int64_t last = ops_[latest].expires;
            for (size_t i = latest + 1; i < ops_.size(); ++i)
                if (touches_key(ops_[i]) && writes(ops_[i].kind)) last = std::max(last, ops_[i].expires);
            for (const Touch& t : touches_)
                if (t.at > latest && t.store == s && t.ctx == c) last = std::max(last, t.expires);
            expired = now_s >= last;
        }
        for (unsigned n = 1; n <= 2; ++n) {
            const rl::Read r = sim_.read(n, ctx_name(c), key_name(k), s);
            EXPECT(r.result == Result::ok || r.result == Result::missing, "(d) a final read is not ok or missing");
            check_read(n, s, c, k, r, true);
            ++(r.result == Result::missing ? stats.final_missing : stats.final_values);
            ++stats.final_reads;
            // It must read a kept value, or in the third configuration
            // missing once the kept value has expired.
            if (setup_.short_life ? expired : !missing_ok) ++stats.final_checked;
            EXPECT(!expired || r.result == Result::missing,
                   "(d) node " + std::to_string(n) + " reads write #" + std::to_string(value_index(r.value)) +
                       " after every value of the key expired");
            if (r.result == Result::missing) {
                EXPECT(missing_ok, "(d) node " + std::to_string(n) + " " + store_name(s) + "/" + ctx_name(c) + "/" +
                                       key_name(k) + " reads missing; latest kept write is #" +
                                       std::to_string(latest));
            } else {
                EXPECT(allowed.count(r.value) != 0, "(d) node " + std::to_string(n) + " reads write #" +
                                                       std::to_string(value_index(r.value)) +
                                                       "; latest kept write is #" + std::to_string(latest));
            }
        }
    }

    static constexpr size_t none = SIZE_MAX;

    const Setup& setup_;
    unsigned steps_;
    uint64_t seed_ = 0;
    Generator g_;
    Sim sim_;
    int64_t ttl_ = 900;
    unsigned step_ = 0;
    std::vector<Op> ops_;
    std::map<size_t, std::vector<size_t>> dead_;   // a write answered ok: the removes that ended it
    // By sending node and store: the writes each delivered write frame of the
    // present link carried, by seq, until an ack covers them.
    std::map<uint64_t, std::vector<size_t>> frames_[3][stores_n];
    // By node and store: the round of the node's last xbegin, and the history
    // size when it was given.
    struct Mark { bool set = false; uint32_t round = 0; size_t ops = 0; };
    Mark xbegin_mark_[3][stores_n];
    // Each touch answered ok: the history size when it was made, and the expiry
    // it set.
    struct Touch { size_t at; unsigned store, ctx; int64_t expires; };
    std::vector<Touch> touches_;
    bool live_[3] = {false, false, false};
    bool stalled_[3] = {false, false, false};
    bool failing_[3] = {false, false, false};
    bool cut_ = false;
};

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGABRT, on_abort);
    const unsigned count = argc > 1 ? static_cast<unsigned>(std::strtoul(argv[1], nullptr, 10)) : 200;
    if (argc > 3) {
        const unsigned which = static_cast<unsigned>(std::strtoul(argv[2], nullptr, 10));
        const uint64_t seed = std::strtoull(argv[3], nullptr, 10);
        const unsigned steps = argc > 4 ? static_cast<unsigned>(std::strtoul(argv[4], nullptr, 10)) : default_steps;
        tracing = argc > 5;
        CHECK(which < 3);
        Run run(setups[which], seed, steps);
        run.go();
        std::printf("%s seed %llu: passed\n", setups[which].name, static_cast<unsigned long long>(seed));
        return 0;
    }
    for (const Setup& setup : setups) {
        for (uint64_t seed = 1; seed <= count; ++seed) {
            Run run(setup, seed, default_steps);
            run.go();
        }
        const uint64_t checked = stats.final_checked, reads = stats.final_reads;
        std::printf("%s: %u seeds passed, %llu of %llu final reads checked %s\n", setup.name, count,
                    static_cast<unsigned long long>(checked), static_cast<unsigned long long>(reads),
                    setup.short_life ? "after the kept value expired" : "against a kept value");
        std::printf("  faults:");
        bool every_kind = true;
        for (unsigned i = 0; i < 8; ++i) {
            std::printf(" %s %llu", fault_names[i], static_cast<unsigned long long>(stats.faults[i]));
            if (stats.faults[i] == 0) every_kind = false;
        }
        std::printf("\n");
        std::fflush(stdout);
        if (!every_kind) {
            std::fprintf(stderr, "rl_sim: a kind of fault was never made in config %s\n", setup.name);
            return 1;
        }
        if (checked * 100 < reads * checked_floor) {
            std::fprintf(stderr, "rl_sim: (d) checks under %llu%% of the final reads in config %s\n",
                         static_cast<unsigned long long>(checked_floor), setup.name);
            return 1;
        }
        if (std::getenv("RL_SIM_STATS") != nullptr) {
            const Stats& t = stats;
            std::printf("  runs %llu, creates and updates ok %llu (acked %llu, fragile %llu), refused %llu\n"
                        "  deletes ok %llu: carried by ack %llu, bye_ack %llu, round %llu, never %llu\n"
                        "  reads %llu, dead values read on the peer before carried %llu\n"
                        "  kills %llu, leaves %llu (bye_ack %llu), copy_discarded %llu, rounds %llu, rehandshakes %llu, peer_lost %llu\n"
                        "  delete_unsaved %llu, deletes_acked %llu, link down or refused %llu\n"
                        "  final reads: values %llu, missing %llu\n",
                        (unsigned long long)t.runs, (unsigned long long)t.writes_ok, (unsigned long long)t.acked,
                        (unsigned long long)t.fragile, (unsigned long long)t.writes_refused,
                        (unsigned long long)t.deletes_ok, (unsigned long long)t.by_ack, (unsigned long long)t.by_bye,
                        (unsigned long long)t.by_round, (unsigned long long)t.never_carried,
                        (unsigned long long)t.reads, (unsigned long long)t.dead_reads_allowed,
                        (unsigned long long)t.kills, (unsigned long long)t.leaves, (unsigned long long)t.bye_acks, (unsigned long long)t.copy_discarded,
                        (unsigned long long)t.rounds, (unsigned long long)t.rehandshakes, (unsigned long long)t.peer_lost,
                        (unsigned long long)t.delete_unsaved, (unsigned long long)t.deletes_acked,
                        (unsigned long long)t.link_downs, (unsigned long long)t.final_values,
                        (unsigned long long)t.final_missing);
        }
        stats = Stats{};
    }
    return 0;
}
