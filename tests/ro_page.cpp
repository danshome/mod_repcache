// SPDX-License-Identifier: Apache-2.0
#include "ro_page.hpp"

#include <memory>

#include "rl_engine.hpp"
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
    CHECK(!ro::admits(&p, client, 5000));
    p.slot[0].attached.store(1);
    CHECK(ro::admits(&p, client, 5000));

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
    }
    p.beat_ms.store(5000);
    p.pid.store(6);
    p.log_failures.store(7);
    p.differs.store(1);
    p.wants_endpoint.store(1);
    ro::lay_out(p, {full, "a"}, 5);                                         // other settings, the stores in another order
    CHECK(p.wants_endpoint.load() == 0);
    CHECK(p.beat_ms.load() == 0 && p.pid.load() == 0 && p.log_failures.load() == 0 && p.differs.load() == 0 && p.epoch.load() == 5);
    for (unsigned i = 0; i < ro::max_stores; ++i)
        CHECK(p.slot[i].state.load() == 0 && p.slot[i].cause.load() == 0 && p.slot[i].attached.load() == 0 && p.slot[i].records.load() == 0);
    p.beat_ms.store(5000);
    CHECK(!ro::admits(&p, a, 5000) && !ro::admits(&p, n, 5000));
    p.slot[0].state.store(2);                                               // only the store with the long name serves
    CHECK(!ro::admits(&p, a, 5000) && ro::admits(&p, n, 5000));             // a.slot still says 0
    ro::lay_out(p, {full}, 6);
    p.beat_ms.store(5000);
    p.slot[0].state.store(2);
    CHECK(!ro::admits(&p, a, 5000));                                        // a store that is gone
    p.version = 2;
    CHECK(!ro::admits(&p, n, 5000) && ro::mono_ms() > 0);
    return 0;
}
