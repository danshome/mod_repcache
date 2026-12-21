// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#ifdef _MSC_VER
#include <crtdbg.h>
#include <initializer_list>
#endif

#define CHECK(expr) do { if (!(expr)) {std::fprintf(stderr,"failed line %d\n",__LINE__); std::abort();} } while(false)

// Some platforms end a test silently when an exception escapes; name it first.
inline const std::terminate_handler name_uncaught = std::set_terminate([] {
    try {
        if (auto error = std::current_exception()) std::rethrow_exception(error);
    }
    catch (const std::exception& error) { std::fprintf(stderr, "uncaught: %s\n", error.what()); }
    catch (...) { std::fprintf(stderr, "uncaught exception\n"); }
    std::abort();
});

#ifdef _MSC_VER
// A debug runtime reports a failure in a dialog, which nobody closes in a test run.
inline const bool no_dialogs = [] {
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    for (int kind : {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT}) {
        _CrtSetReportMode(kind, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(kind, _CRTDBG_FILE_STDERR);
    }
    return true;
}();
#endif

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
