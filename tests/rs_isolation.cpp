// SPDX-License-Identifier: Apache-2.0
// Many threads over one store: no read or export ever shows a value under a
// context or key other than its own, and the class accounting stays exact.
// Some threads apply operations to contexts of their own, others merge items
// into those same contexts, one sweeps and one exports.
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "rs_check.hpp"
#include "rs_store.hpp"

namespace {

constexpr unsigned workers = 16, mergers = 2, contexts_per_worker = 64, keys_per_context = 8;
// Late enough that no stamp a worker issues in the run is ahead of the store's time.
constexpr int64_t start = 1000000;
const auto duration = std::chrono::seconds(3);

// The millisecond of the latest stamp each worker has issued. A merged item
// carries a stamp below it, so the worker's own stamps stay newer than
// everything its contexts hold, as a clock that observes what it merges would
// keep them.
using Issued = std::array<std::atomic<uint64_t>, workers>;

std::string context_name(unsigned worker, unsigned index) {
    return "t" + std::to_string(worker) + "-c" + std::to_string(index);
}

std::string key_name(unsigned index) { return "k" + std::to_string(index); }

std::string prefix_of(const std::string& context, const std::string& key) {
    return context + '\x1f' + key + '\x1f';
}

bool starts_with(const std::string& value, const std::string& prefix) {
    return value.compare(0, prefix.size(), prefix) == 0;
}

// Every fourth context of each worker is in the small class, so both classes
// are written from every thread and both run out of room.
rs::Config config() {
    rs::Config c;
    c.binding = "b1";
    c.classes = {{"large", 256 * 1024, 256}, {"small", 48 * 1024, 256}};
    for (unsigned w = 0; w < workers; ++w)
        for (unsigned i = 0; i < contexts_per_worker; i += 4) c.contexts.emplace_back(context_name(w, i), 1);
    c.tombstone_seconds = 2;
    c.sweep_grace = 0;  // the only grace so short a retention allows
    return c;
}

// One worker applies operations only to its own contexts, so its stamps are
// always newer than what those contexts hold, and reads any worker's.
uint64_t work(rs::Store& store, unsigned worker, const std::atomic<int64_t>& clock,
              const std::atomic<bool>& stop, std::atomic<uint64_t>& values_read, Issued& issued) {
    Generator random(worker);
    rs::Clock stamps(static_cast<uint16_t>(worker + 1));
    uint64_t ops = 0, counter = 0, ms = 0, found = 0;
    while (!stop.load(std::memory_order_relaxed)) {
        const int64_t now = clock.load(std::memory_order_relaxed);
        rs::Op op;
        op.context = context_name(worker, static_cast<unsigned>(random.below(contexts_per_worker)));
        op.key = key_name(static_cast<unsigned>(random.below(keys_per_context)));
        op.expires = now + 1 + static_cast<int64_t>(random.below(3));
        issued[worker].store(++ms, std::memory_order_relaxed);  // before the stamp is used
        op.stamp = stamps.next(ms);
        const uint64_t choice = random.below(16);
        if (choice < 4) {
            op.kind = rs::Op::create;
            op.value = prefix_of(op.context, op.key) + std::to_string(++counter);
            const rs::Status s = store.apply(op, now);
            CHECK(s == rs::Status::ok || s == rs::Status::exists || s == rs::Status::no_room);
        } else if (choice < 7) {
            op.kind = rs::Op::update;
            op.value = prefix_of(op.context, op.key) + std::to_string(++counter);
            const rs::Status s = store.apply(op, now);
            CHECK(s == rs::Status::ok || s == rs::Status::missing || s == rs::Status::no_room);
        } else if (choice < 12) {
            // Half of the reads go to a context that another thread writes.
            if (choice < 9)
                op.context = context_name(static_cast<unsigned>(random.below(workers)),
                                          static_cast<unsigned>(random.below(contexts_per_worker)));
            const rs::ReadResult r = store.read(op.context, op.key, now);
            CHECK(r.status == rs::Status::ok || r.status == rs::Status::missing);
            if (r.status == rs::Status::ok) {
                CHECK(starts_with(r.value, prefix_of(op.context, op.key)));
                ++found;
            }
        } else if (choice < 13) {
            op.kind = rs::Op::touch;
            CHECK(store.apply(op, now) == rs::Status::ok);
        } else if (choice < 15) {
            op.kind = rs::Op::remove;
            const rs::Status s = store.apply(op, now);
            CHECK(s == rs::Status::ok || s == rs::Status::missing);
        } else {
            // Refused only for a context that holds nothing, when its tombstone does not fit.
            op.kind = rs::Op::remove_context;
            const rs::Status s = store.apply(op, now);
            CHECK(s == rs::Status::ok || s == rs::Status::no_room);
        }
        ++ops;
    }
    values_read.fetch_add(found);
    return ops;
}

// One merger delivers items of every kind for the contexts the workers are
// operating on. Each stamp is its own (the node and the counter make it so)
// and lies below the stamps the context's worker issues from then on. Returns
// how many items the store took.
uint64_t deliver(rs::Store& store, unsigned merger, const std::atomic<int64_t>& clock,
                 const std::atomic<bool>& stop, const Issued& issued) {
    Generator random(1000 + merger);
    const uint16_t node = static_cast<uint16_t>(100 + merger);
    uint32_t counter = 0;
    uint64_t taken = 0;
    while (!stop.load(std::memory_order_relaxed)) {
        const int64_t now = clock.load(std::memory_order_relaxed);
        const unsigned worker = static_cast<unsigned>(random.below(workers));
        const uint64_t latest = issued[worker].load(std::memory_order_relaxed);
        if (latest < 2) continue;  // the worker has not started
        rs::Item item;
        item.context = context_name(worker, static_cast<unsigned>(random.below(contexts_per_worker)));
        item.stamp = rs::Stamp{1 + random.below(latest - 1), ++counter, node};
        const int64_t until = now + 1 + static_cast<int64_t>(random.below(3));
        const uint64_t choice = random.below(10);
        if (choice < 4 || choice >= 8) {
            // A record, or the husk of one that expired on another store.
            item.kind = choice < 4 ? rs::Item::record : rs::Item::husk;
            item.key = key_name(static_cast<unsigned>(random.below(keys_per_context)));
            if (item.kind == rs::Item::record) {
                item.value = prefix_of(item.context, item.key) + "m" + std::to_string(counter);
                item.expires = until;
            } else {
                item.keep_until = until;
            }
            if (choice % 4 < 2) {  // as created
                item.version = 1;
                item.incarnation = item.stamp;
            } else {  // as updated since
                item.version = 2 + static_cast<int32_t>(random.below(3));
                item.incarnation = rs::Stamp{item.stamp.ms, 0, node};
            }
        } else if (choice < 6) {
            item.kind = rs::Item::tombstone;
            item.key = key_name(static_cast<unsigned>(random.below(keys_per_context)));
            item.keep_until = until;
        } else if (choice < 7) {
            item.kind = rs::Item::touch;
            item.expires = until;
        } else {
            item.kind = rs::Item::context_tombstone;
            item.keep_until = until;
        }
        const rs::Status s = store.merge(item, now);
        CHECK(s == rs::Status::ok || s == rs::Status::no_room);
        if (s == rs::Status::ok) ++taken;
    }
    return taken;
}

// What the classes must be charged for the items held: see Store. Returns how
// many husks were among them.
uint64_t check_accounting(const rs::Store& store, const rs::Config& c) {
    std::map<std::string, unsigned> class_of(c.contexts.begin(), c.contexts.end());
    std::vector<rs::ClassUsage> expected(c.classes.size());
    std::set<std::string> with_records, touched;
    uint64_t husks = 0;
    store.for_each_item([&](const rs::Item& i) {
        const auto named = class_of.find(i.context);
        rs::ClassUsage& u = expected[named == class_of.end() ? c.default_class : named->second];
        if (i.kind == rs::Item::record) {
            u.used += rs::record_cost(i.context.size(), i.key.size(), i.value.size());
            ++u.records;
            with_records.insert(i.context);
        } else if (i.kind == rs::Item::tombstone || i.kind == rs::Item::husk) {
            u.used += rs::tombstone_cost(i.context.size(), i.key.size());
            ++u.tombstones;
            if (i.kind == rs::Item::husk) ++husks;
        } else if (i.kind == rs::Item::context_tombstone) {
            u.used += rs::touch_cost(i.context.size());
            ++u.tombstones;
        } else {
            touched.insert(i.context);
        }
    });
    for (const std::string& context : touched) {
        if (with_records.count(context) != 0) continue;
        const auto named = class_of.find(context);
        expected[named == class_of.end() ? c.default_class : named->second].used += rs::touch_cost(context.size());
    }
    for (unsigned i = 0; i < expected.size(); ++i) {
        const rs::ClassUsage u = store.usage(i);
        CHECK(u.used <= u.limit);
        CHECK(u.used == expected[i].used);
        CHECK(u.records == expected[i].records);
        CHECK(u.tombstones == expected[i].tombstones);
    }
    return husks;
}

}  // namespace

int main() {
    const rs::Config c = config();
    CHECK(rs::Store::validate(c) == rs::Status::ok);
    rs::Store store(c);
    std::atomic<int64_t> clock{start};
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> ops{0}, values_read{0}, records_seen{0}, merged{0}, merged_seen{0}, husks_seen{0};
    Issued issued{};

    std::vector<std::thread> threads;
    for (unsigned w = 0; w < workers; ++w)
        threads.emplace_back([&, w] { ops.fetch_add(work(store, w, clock, stop, values_read, issued)); });
    for (unsigned m = 0; m < mergers; ++m)
        threads.emplace_back([&, m] { merged.fetch_add(deliver(store, m, clock, stop, issued)); });
    threads.emplace_back([&] {
        while (!stop.load(std::memory_order_relaxed)) store.sweep(clock.load(std::memory_order_relaxed));
    });
    threads.emplace_back([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            store.for_each_item([&](const rs::Item& i) {
                if (i.kind == rs::Item::husk) {
                    CHECK(i.value.empty() && i.expires == 0 && !i.key.empty());
                    husks_seen.fetch_add(1, std::memory_order_relaxed);
                }
                if (i.kind != rs::Item::record) return;
                const std::string prefix = prefix_of(i.context, i.key);
                CHECK(starts_with(i.value, prefix));
                records_seen.fetch_add(1, std::memory_order_relaxed);
                // A merged value is marked after its prefix.
                if (i.value.size() > prefix.size() && i.value[prefix.size()] == 'm')
                    merged_seen.fetch_add(1, std::memory_order_relaxed);
            });
            for (unsigned i = 0; i < c.classes.size(); ++i) {
                const rs::ClassUsage u = store.usage(i);
                CHECK(u.used <= u.limit);
            }
        }
    });

    // The store's time moves a second every 20 ms, so records expire and
    // tombstones age out while the threads run.
    const auto begin = std::chrono::steady_clock::now();
    for (;;) {
        const auto elapsed = std::chrono::steady_clock::now() - begin;
        if (elapsed >= duration) break;
        clock.store(start + std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count() / 20,
                    std::memory_order_relaxed);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    stop.store(true);
    for (std::thread& t : threads) t.join();

    CHECK(store.corrupt_count() == 0);
    check_accounting(store, c);
    // Records expired and left husks while the threads ran. The workers delete
    // their contexts so often that few husks are left at the end, so the
    // records still held are now swept past the last expiry any of them can
    // have: each leaves its husk, and the accounting is exact with them.
    CHECK(husks_seen.load() > 0);
    store.sweep(clock.load() + 3);
    const uint64_t husks_held = check_accounting(store, c);
    CHECK(husks_held > 0 && store.usage(0).records + store.usage(1).records == 0);
    // The prefix rule was put to the test on both paths.
    CHECK(values_read.load() > 0);
    CHECK(records_seen.load() > 0);
    // Items were merged while the workers ran, their records were held, and
    // none was malformed, a twin or ahead of the store's time.
    CHECK(merged.load() > 0 && merged_seen.load() > 0);
    CHECK(store.merge_invalid() == 0);
    std::printf("values_read=%llu records_seen=%llu refused=%llu\n",
                static_cast<unsigned long long>(values_read.load()),
                static_cast<unsigned long long>(records_seen.load()),
                static_cast<unsigned long long>(store.usage(0).refused + store.usage(1).refused));
    std::printf("merged=%llu merged_seen=%llu merge_refused=%llu\n",
                static_cast<unsigned long long>(merged.load()),
                static_cast<unsigned long long>(merged_seen.load()),
                static_cast<unsigned long long>(store.merge_refused()));
    std::printf("husks_seen=%llu husks_held=%llu\n", static_cast<unsigned long long>(husks_seen.load()),
                static_cast<unsigned long long>(husks_held));
    std::printf("ops=%llu\n", static_cast<unsigned long long>(ops.load()));
    return 0;
}
