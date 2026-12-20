// SPDX-License-Identifier: Apache-2.0
#include "rs_check.hpp"
#include "rs_types.hpp"

int main() {
    rs::Clock c(7);
    auto a = c.next(1000), b = c.next(1000), d = c.next(999);   // wall clock went backwards
    CHECK(a < b && b < d && d.node == 7 && d.ms == 1000);
    CHECK(c.observe({5000, 3, 9}, 1000, 5000));                  // within tolerance
    CHECK((rs::Stamp{5000, 3, 9}) < c.next(1000));
    CHECK(!c.observe({7001, 0, 9}, 1000, 5000));                 // too far ahead: refused, clock unchanged
    CHECK(c.next(1000).ms == 5000);
    CHECK((rs::Stamp{1, 0, 1}) < (rs::Stamp{1, 0, 2}) && (rs::Stamp{1, 9, 9}) < (rs::Stamp{2, 0, 0}));
    CHECK(rs::Stamp{}.zero() && !(rs::Stamp{0, 0, 1}).zero());
    CHECK((rs::Stamp{3, 4, 5}) == (rs::Stamp{3, 4, 5}));
    {  // tolerance boundary: exactly at the limit is accepted, one millisecond past is refused
        rs::Clock at_limit(1), past_limit(1);
        CHECK(at_limit.observe({6000, 0, 9}, 1000, 5000));
        CHECK(!past_limit.observe({6001, 0, 9}, 1000, 5000));
    }
    {  // a saturated counter still yields a strictly greater stamp at the same millisecond
        rs::Clock c2(1);
        CHECK(c2.observe({1000, UINT32_MAX, 9}, 1000, 5000));
        CHECK((rs::Stamp{1000, UINT32_MAX, 9}) < c2.next(1000));
    }
    {  // observing an older stamp never lowers what next() returns
        rs::Clock c3(1);
        auto high = c3.next(2000);
        CHECK(c3.observe({1500, 0, 9}, 2000, 5000));
        CHECK(high < c3.next(2000));
        CHECK(c3.next(1000).ms >= 2000);
    }
    return 0;
}
