// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

#include "rl_engine.hpp"

namespace ro {
const char* state_name(rl::State);
const char* cause_name(rl::Cause);

// The owner's own log, <prefix>_YYYYMMDD.log by UTC day. The file is opened
// for each batch and closed again, so it can be rotated, moved or deleted at
// any time and no reload is needed. Callers never wait for the disk: lines go
// through a bounded queue to one thread, and what does not fit is counted and
// reported by the next line that does. Lines that a caller can cause at any
// rate are minor: they get at most half of the queue, so they never take the
// room of a line about the stores or the owner itself.
class Log {
public:
    Log(std::string prefix, std::atomic<uint32_t>& failures);
    ~Log();                                   // writes what is queued, for at most a second
    // "event=... name=value ..."; the time and pid are added.
    void line(const std::string& text, bool minor = false);

private:
    // lost: how many lines were given up before this one. It goes with the
    // line, so that it is counted again if this line is given up too.
    struct Line { std::string text; uint64_t lost; bool minor; };
    void run();
    bool append(const std::deque<Line>&);
    std::string prefix_;
    std::atomic<uint32_t>& failures_;
    std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<Line> queue_;
    uint64_t lost_ = 0;
    size_t minor_ = 0;                        // minor lines not written yet, also while a batch is written
    bool done_ = false;
    std::thread thread_;
};
}  // namespace ro
