// SPDX-License-Identifier: Apache-2.0
#include "ro_log.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#ifdef _WIN32
#include <process.h>

#include "ro_launch.hpp"
#define getpid _getpid
#else
#include <unistd.h>
#endif

namespace ro {
namespace {
constexpr size_t queue_lines = 1024, minor_lines = queue_lines / 2;
constexpr const char* causes[] = {
    "none", "start", "config", "link_allowance", "merged", "quorum", "alone", "by_operator", "peer_lost", "no_majority",
    "partial_link", "relinked", "stale_copy", "unsynced", "leave",
    "lost", "closed", "planned", "version", "node", "members", "clock", "setting", "pin", "hello_timeout", "peer_wait",
    "proposal_timeout", "outcome_timeout", "exchange_stalled", "keepalive", "bad_frame", "bad_item", "corrupt_item",
    "resume_failed", "rotation_conflict", "queue_full",
    "absent", "shape_binding", "shape_classes", "shape_contexts", "shape_limits", "shape_retention",
    "shape_lifetime", "shape_tolerance"};
static_assert(sizeof causes / sizeof *causes == static_cast<size_t>(rl::Cause::shape_tolerance) + 1,
              "one name for each rl::Cause, in its order");

std::string utc_now(const char* format) {
    char out[48];
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    return std::string(out, std::strftime(out, sizeof out, format, &utc));
}
}  // namespace

const char* state_name(rl::State s) {
    switch (s) {
        case rl::State::failed: return "failed";
        case rl::State::joining: return "joining";
        case rl::State::serving: return "serving";
        case rl::State::frozen: return "frozen";
        case rl::State::draining: return "draining";
    }
    return "unknown";
}
const char* cause_name(rl::Cause c) {
    const auto i = static_cast<size_t>(c);
    return i < sizeof causes / sizeof *causes ? causes[i] : "unknown";
}

Log::Log(std::string prefix, std::atomic<uint32_t>& failures)
    : prefix_(std::move(prefix)), failures_(failures), thread_([this] { run(); }) {}
Log::~Log() {
    {
        std::lock_guard<std::mutex> guard(mutex_);
        done_ = true;
    }
    wake_.notify_all();
    thread_.join();
}
void Log::line(const std::string& text, bool minor) {
    std::string full = utc_now("%Y-%m-%dT%H:%M:%SZ") + " pid=" + std::to_string(getpid()) + " " + text;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (queue_.size() >= queue_lines || (minor && minor_ >= minor_lines)) { ++lost_; return; }
        queue_.push_back({std::move(full), lost_, minor});
        minor_ += minor;
        lost_ = 0;
    }
    wake_.notify_all();
}
bool Log::append(const std::deque<Line>& lines) {
    const std::string name = prefix_ + "_" + utc_now("%Y%m%d") + ".log";
#ifdef _WIN32
    std::FILE* file = _wfopen(wide(name).c_str(), L"ab");
#else
    std::FILE* file = std::fopen(name.c_str(), "ab");
#endif
    if (!file) return false;
    bool ok = true;
    for (const auto& l : lines) {
        const std::string end = l.lost ? " lost=" + std::to_string(l.lost) + "\n" : "\n";
        ok = std::fputs(l.text.c_str(), file) >= 0 && std::fputs(end.c_str(), file) >= 0 && ok;
    }
    return std::fclose(file) == 0 && ok;
}
void Log::run() {
    std::unique_lock<std::mutex> guard(mutex_);
    int tries = 0;             // failed ones since the end was asked for
    for (;;) {
        wake_.wait(guard, [&] { return done_ || !queue_.empty(); });
        if (queue_.empty()) return;
        std::deque<Line> batch;
        batch.swap(queue_);
        guard.unlock();
        const bool ok = append(batch);
        guard.lock();
        if (ok) {
            for (const auto& l : batch) minor_ -= l.minor;
            continue;
        }
        ++failures_;
        // The oldest lines stay: they say how it began.
        for (auto& newer : queue_) batch.push_back(std::move(newer));
        for (; batch.size() > queue_lines; batch.pop_back()) {
            lost_ += 1 + batch.back().lost;
            minor_ -= batch.back().minor;
        }
        queue_.swap(batch);
        if (done_ && ++tries >= 5) return;
        // At the end five tries within a second; before it one each second,
        // cut short when the end is asked for.
        wake_.wait_for(guard, std::chrono::milliseconds(done_ ? 200 : 1000), [&] { return done_ && tries == 0; });
    }
}
}  // namespace ro
