// SPDX-License-Identifier: Apache-2.0
#include "ro_page.hpp"

#include <memory>

#include "rl_engine.hpp"
#include "ro_host.h"
#include "rs_check.hpp"

int main() {
    auto held = std::make_unique<ro::Page>();
    ro::Page& p = *held;
    const std::string full(64, 'n');
    const ro::Need early = ro::need(&p, "a", false);                        // taken before the page had names
    CHECK(early.slot == -1 && !ro::admits(nullptr, early, 1) && !ro::admits(&p, early, 1));
    ro::lay_out(p, {"a", full}, 3);
    const ro::Need a = ro::need(&p, "a", false), n = ro::need(&p, full, false), client = ro::need(&p, "a", true);
    CHECK(a.slot == 0 && n.slot == 1);
    for (const std::string& none : {std::string(), std::string("b"), std::string(65, 'n'), std::string("a\0x", 3)})
        CHECK(ro::need(&p, none, false).slot == -1);
    p.slot[0].state.store(static_cast<uint8_t>(rl::State::serving));
    CHECK(!ro::admits(&p, a, 5000));                                        // no owner has shown life
    p.beat_ms.store(5000);
    CHECK(ro::admits(&p, a, 5000) && ro::admits(&p, a, 5000 + ro::stale_ms));
    CHECK(ro::admits(&p, early, 5000));                                     // found again, not refused for good
    CHECK(!ro::admits(&p, a, 5001 + ro::stale_ms));                         // the owner stopped showing life
    CHECK(ro::admits(&p, a, 4999));                                         // read just before the owner wrote
    CHECK(!ro::admits(&p, n, 5000) && !ro::admits(&p, ro::need(&p, "", false), 5000) &&
          !ro::admits(&p, ro::need(&p, "b", false), 5000));
    for (int s = 0; s < 256; ++s) {                                         // one value opens it
        p.slot[0].state.store(static_cast<uint8_t>(s));
        CHECK(ro::admits(&p, a, 5000) == (s == static_cast<int>(rl::State::serving)));
    }
    p.slot[0].state.store(2);
    CHECK(!ro::admits(&p, client, 5000) && !ro::healthy(&p, client, 5000));
    p.slot[0].attached.store(1);
    CHECK(ro::admits(&p, client, 5000) && ro::healthy(&p, client, 5000));

    ro::no_owner(p, 4);                                                     // a respawn: names stay, nothing is open
    CHECK(!ro::admits(&p, a, 5000) && p.beat_ms.load() == 0 && p.epoch.load() == 4 && p.slot[0].state.load() == 0 &&
          p.slot[0].attached.load() == 0 && ro::need(&p, full, false).slot == 1);

    for (uint64_t now : {uint64_t{1}, ro::stale_ms - 1, ro::stale_ms, ro::stale_ms + 1}) {
        p.slot[0].state.store(2);                                           // no life is no life, however young the clock is
        CHECK(!ro::admits(&p, a, now));
        p.beat_ms.store(1);
        CHECK(ro::admits(&p, a, now));
        p.beat_ms.store(0);
    }

    for (unsigned i = 0; i < ro::max_stores; ++i) {                         // all of it is the last owner's
        p.slot[i].state.store(2);
        p.slot[i].cause.store(3);
        p.slot[i].attached.store(4);
        p.slot[i].records.store(5);
        p.slot[i].drain_since.store(8);
    }
    p.beat_ms.store(5000);
    p.pid.store(6);
    p.log_failures.store(7);
    p.differs.store(1);
    p.wants_endpoint.store(1);
    p.drain_ms.store(9);
    ro::lay_out(p, {full, "a"}, 5);                                         // other settings, the stores in another order
    CHECK(p.wants_endpoint.load() == 0 && p.drain_ms.load() == 0);
    CHECK(p.beat_ms.load() == 0 && p.pid.load() == 0 && p.log_failures.load() == 0 && p.differs.load() == 0 && p.epoch.load() == 5);
    for (unsigned i = 0; i < ro::max_stores; ++i)
        CHECK(p.slot[i].state.load() == 0 && p.slot[i].cause.load() == 0 && p.slot[i].attached.load() == 0 && p.slot[i].records.load() == 0 &&
              p.slot[i].drain_since.load() == 0);
    p.beat_ms.store(5000);
    CHECK(!ro::admits(&p, a, 5000) && !ro::admits(&p, n, 5000));
    p.slot[0].state.store(2);                                               // only the store with the long name serves
    CHECK(!ro::admits(&p, a, 5000) && ro::admits(&p, n, 5000));             // a.slot still says 0
    ro::lay_out(p, {full}, 6);
    p.beat_ms.store(5000);
    p.slot[0].state.store(2);
    CHECK(!ro::admits(&p, a, 5000));                                        // a store that is gone
    CHECK(ro::admits(&p, n, 5000) && ro::healthy(&p, n, 5000));
    for (uint32_t other : {uint32_t{1}, ro::page_version + 1}) {            // the first layout had no draining
        p.version = other;
        CHECK(!ro::admits(&p, n, 5000) && !ro::healthy(&p, n, 5000) && ro::mono_ms() > 0);
    }
    CHECK(ro::page_version == 2);

    {   // draining: gated requests until the limit has passed since it began, the health path not at all
        auto kept = std::make_unique<ro::Page>();
        ro::Page& d = *kept;
        const auto serving = static_cast<uint8_t>(rl::State::serving), draining = static_cast<uint8_t>(rl::State::draining);
        CHECK(draining == 4);
        ro::lay_out(d, {"a", "b"}, 1);
        const ro::Need da = ro::need(&d, "a", false), db = ro::need(&d, "b", false), dc = ro::need(&d, "a", true);
        auto gate = [&](const ro::Need& w, uint64_t now) { d.beat_ms.store(now); return ro::admits(&d, w, now); };
        auto health = [&](const ro::Need& w, uint64_t now) { d.beat_ms.store(now); return ro::healthy(&d, w, now); };
        d.drain_ms.store(3000);
        d.slot[0].state.store(serving);
        CHECK(gate(da, 10000) && health(da, 10000));
        d.slot[0].drain_since.store(10000);
        d.slot[0].state.store(draining);
        CHECK(!health(da, 10000) && !health(da, 10001) && !health(da, 9000));
        CHECK(gate(da, 10000) && gate(da, 11000) && gate(da, 12999) && !gate(da, 13000) && !gate(da, 13001) && !gate(da, 99999));
        CHECK(gate(da, 9990));                                              // read just before the owner wrote the start
        CHECK(!gate(db, 10000) && !health(db, 10000));                      // the other store has not served
        d.slot[1].state.store(serving);
        CHECK(gate(db, 10000) && health(db, 10000) && !health(da, 10000));
        CHECK(!gate(dc, 10000));                                            // a required client is still required
        d.slot[0].attached.store(1);
        CHECK(gate(dc, 10000) && !gate(dc, 13000) && !health(dc, 10000));
        d.beat_ms.store(10000);
        CHECK(!ro::admits(&d, da, 10000 + ro::stale_ms + 1));               // no live owner, no drain
        d.slot[0].drain_since.store(0);                                     // no start: as if it had passed
        CHECK(!gate(da, 10000));
        d.slot[0].drain_since.store(10000 + ro::stale_ms + 1);              // a start that lies ahead is of no clock here
        CHECK(!gate(da, 10000));
        d.slot[0].drain_since.store(10000 + ro::stale_ms);
        CHECK(gate(da, 10000));
        d.slot[0].drain_since.store(10000);
        d.drain_ms.store(0);                                                // no limit written: closed
        CHECK(!gate(da, 10000) && !gate(da, 9990));
        d.drain_ms.store(3000);
        CHECK(gate(da, 10000));

        // The time left, which the gate, the report and the owner's log share.
        auto left = [&](uint64_t since, uint32_t limit, uint64_t now) {
            d.slot[0].drain_since.store(since);
            d.drain_ms.store(limit);
            const uint64_t ms = ro::drain_left(d, d.slot[0], now);
            CHECK(gate(da, now) == (ms > 0));
            return ms;
        };
        CHECK(left(10000, 3000, 10000) == 3000 && left(10000, 3000, 11000) == 2000);
        CHECK(left(10000, 3000, 12999) == 1 && left(10000, 3000, 13000) == 0 && left(10000, 3000, 13001) == 0);
        CHECK(left(0, 3000, 10000) == 0 && left(0, 3000, 1) == 0);          // no start, also while the clock is young
        CHECK(left(10000, 0, 10000) == 0 && left(10000, 0, 9990) == 0);     // no limit
        CHECK(left(10000 + ro::stale_ms + 1, 3000, 10000) == 0);            // a start too far ahead
        CHECK(left(10000 + ro::stale_ms, 3000, 10000) == ro::stale_ms + 3000);
        CHECK(left(10000, 3000, 9990) == 3010);                             // one just ahead
        CHECK(left(10000, UINT32_MAX, 10001) == uint64_t{UINT32_MAX} - 1);
        CHECK(left(10000, 3000, 10000) == 3000);
        for (int s = 0; s < 256; ++s) {                                     // a start opens nothing but draining
            d.slot[0].state.store(static_cast<uint8_t>(s));
            CHECK(gate(da, 11000) == (s == serving || s == draining));
            CHECK(health(da, 11000) == (s == serving));
            CHECK(!gate(da, 13000) || s == serving);
        }
        CHECK(!ro::healthy(nullptr, da, 10000) && !ro::healthy(&d, ro::need(&d, "", false), 10000) &&
              !ro::healthy(&d, ro::need(&d, "c", false), 10000));

        // The C side: every need of the host, all at the time of the call.
        const auto* view = reinterpret_cast<const ro_page*>(&d);
        d.slot[0].state.store(serving);
        d.slot[1].state.store(serving);
        d.beat_ms.store(ro::mono_ms());
        ro_need both[2];
        ro_need_set(&both[0], view, "a", 0);
        ro_need_set(&both[1], view, "b", 0);
        CHECK(ro_admits(view, both, 2) && ro_healthy(view, both, 2) && !ro_healthy(nullptr, both, 2));
        d.slot[1].drain_since.store(ro::mono_ms());
        d.slot[1].state.store(draining);
        CHECK(ro_admits(view, both, 2) && !ro_healthy(view, both, 2) && ro_healthy(view, both, 1));
        d.drain_ms.store(1);
        d.slot[1].drain_since.store(ro::mono_ms() - 1);
        CHECK(!ro_admits(view, both, 2) && ro_admits(view, both, 1));
    }
    return 0;
}
