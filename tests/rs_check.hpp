// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) {std::fprintf(stderr,"failed line %d\n",__LINE__); std::abort();} } while(false)

// Seeded xorshift64* generator: the same seed gives the same sequence everywhere.
class Generator {
public:
    // The seed is spread over the state so that small seeds differ at once.
    explicit Generator(uint64_t seed) : state_(((seed + 1) * 0x9E3779B97F4A7C15ull) | 1) {}

    uint64_t next() {
        state_ ^= state_ >> 12;
        state_ ^= state_ << 25;
        state_ ^= state_ >> 27;
        return state_ * 0x2545F4914F6CDD1Dull;
    }

    // In [0, n); n must not be 0. Taken from the high bits, the better ones.
    uint64_t below(uint64_t n) { return (next() >> 32) % n; }

private:
    uint64_t state_;
};
