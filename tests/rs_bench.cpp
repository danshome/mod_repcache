// SPDX-License-Identifier: Apache-2.0
// In-engine figure for reads and touches: threads cycle over pre-created
// contexts, each cycle one read and one touch of the same context, and one CSV
// line reports throughput and cycle latency. Built by CTest's configuration but
// not registered as a test.
//
//   rs_bench <threads> <seconds> <contexts> <value_bytes>
//   threads,contexts,value_bytes,cycles_per_s,p50_us,p99_us,p999_us,errors
//
// Each thread touches only its own share of the contexts (context i belongs to
// thread i % threads), because a touch must carry a stamp newer than anything
// the context holds. Exits non-zero when errors > 0 or the arguments are bad.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "rs_check.hpp"
#include "rs_store.hpp"

namespace {

constexpr int64_t now_seconds = 1000;
constexpr int64_t lifetime = 3600;  // inside the store's default max_lifetime
// The most cycle times kept, shared out evenly between the threads. A thread
// that runs more cycles than its share keeps an even sample of them, so
// neither a long run nor many threads need more memory than this.
constexpr size_t most_samples = size_t{1} << 24;
constexpr uint64_t create_ms = 1000000, touch_ms = 2000000;
const std::string key = "k";

std::string context_name(unsigned index) {
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "ctx-%08u", index);
    return buffer;
}

bool parse(const char* text, unsigned long maximum, unsigned long& out) {
    char* end = nullptr;
    const unsigned long value = std::strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value == 0 || value > maximum) return false;
    out = value;
    return true;
}

// One thread's results, on cache lines of its own so that the threads'
// counters do not share one.
struct alignas(64) Result {
    std::vector<uint32_t> nanos;  // cycle times: all of them up to the thread's share, then a sample
    uint64_t cycles = 0, errors = 0;
};

void work(rs::Store& store, unsigned thread, unsigned threads, unsigned contexts, size_t value_bytes,
          const std::atomic<bool>& go, std::chrono::nanoseconds duration, Result& result) {
    rs::Clock clock(static_cast<uint16_t>(thread + 1));
    Generator random(thread);
    const unsigned share = (contexts - thread + threads - 1) / threads;  // contexts i with i % threads == thread
    Generator sampler(1000 + thread);
    const size_t samples = most_samples / threads;  // at least 16384: there are at most 1024 threads
    result.nanos.reserve(samples);  // all of it now, so the loop never allocates
    while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
    using steady = std::chrono::steady_clock;
    const auto end = steady::now() + duration;
    for (auto begin = steady::now(); begin < end; begin = steady::now()) {
        const std::string context = context_name(thread + threads * static_cast<unsigned>(random.below(share)));
        const rs::ReadResult read = store.read(context, key, now_seconds);
        rs::Op op;
        op.kind = rs::Op::touch;
        op.context = context;
        op.expires = now_seconds + lifetime;
        op.stamp = clock.next(touch_ms);
        const rs::Status status = store.apply(op, now_seconds);
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(steady::now() - begin).count();
        if (read.status != rs::Status::ok || read.value.size() != value_bytes || status != rs::Status::ok)
            ++result.errors;
        const uint32_t nanos = static_cast<uint32_t>(std::min<int64_t>(elapsed, UINT32_MAX));
        ++result.cycles;
        if (result.nanos.size() < samples) {
            result.nanos.push_back(nanos);
        } else {
            // Every cycle so far has the same chance of being among those kept.
            const uint64_t slot = sampler.next() % result.cycles;
            if (slot < samples) result.nanos[slot] = nanos;
        }
    }
}

double percentile_us(const std::vector<uint32_t>& sorted, double fraction) {
    if (sorted.empty()) return 0;
    const size_t index = std::min(sorted.size() - 1, static_cast<size_t>(fraction * static_cast<double>(sorted.size())));
    return sorted[index] / 1000.0;
}

}  // namespace

int main(int argc, char** argv) {
    unsigned long threads = 0, seconds = 0, contexts = 0, value_bytes = 0;
    if (argc != 5 || !parse(argv[1], 1024, threads) || !parse(argv[2], 3600, seconds) ||
        !parse(argv[3], 10000000, contexts) || !parse(argv[4], 1u << 20, value_bytes) || contexts < threads) {
        std::fprintf(stderr, "usage: rs_bench <threads> <seconds> <contexts >= threads> <value_bytes>\n");
        return 2;
    }

    rs::Config config;
    config.binding = "bench";
    config.classes = {{"bench", rs::record_cost(context_name(0).size(), key.size(), value_bytes) * contexts + 4096,
                       static_cast<uint32_t>(value_bytes)}};
    config.tombstone_seconds = 600;  // more than twice the default sweep grace
    if (rs::Store::validate(config) != rs::Status::ok) {
        std::fprintf(stderr, "rs_bench: invalid store configuration\n");
        return 2;
    }
    rs::Store store(config);

    rs::Clock creator(0);
    for (unsigned i = 0; i < contexts; ++i) {
        rs::Op op;
        op.kind = rs::Op::create;
        op.context = context_name(i);
        op.key = key;
        op.value.assign(value_bytes, 'v');
        op.expires = now_seconds + lifetime;
        op.stamp = creator.next(create_ms);
        if (store.apply(op, now_seconds) != rs::Status::ok) {
            std::fprintf(stderr, "rs_bench: could not create context %u\n", i);
            return 2;
        }
    }

    std::vector<Result> results(threads);
    std::vector<std::thread> pool;
    std::atomic<bool> go{false};
    for (unsigned t = 0; t < threads; ++t)
        pool.emplace_back(work, std::ref(store), t, static_cast<unsigned>(threads), static_cast<unsigned>(contexts),
                          static_cast<size_t>(value_bytes), std::cref(go), std::chrono::seconds(seconds),
                          std::ref(results[t]));
    const auto started = std::chrono::steady_clock::now();
    go.store(true, std::memory_order_release);
    for (auto& thread : pool) thread.join();
    const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();

    std::vector<uint32_t> all;
    uint64_t cycles = 0, errors = 0;
    for (auto& result : results) {
        cycles += result.cycles;
        errors += result.errors;
        all.insert(all.end(), result.nanos.begin(), result.nanos.end());
    }
    std::sort(all.begin(), all.end());
    std::printf("%lu,%lu,%lu,%.0f,%.2f,%.2f,%.2f,%llu\n", threads, contexts, value_bytes,
                static_cast<double>(cycles) / elapsed, percentile_us(all, 0.50), percentile_us(all, 0.99),
                percentile_us(all, 0.999), static_cast<unsigned long long>(errors));
    return errors > 0 ? 1 : 0;
}
