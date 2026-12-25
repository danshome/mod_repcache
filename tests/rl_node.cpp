// SPDX-License-Identifier: Apache-2.0
// rl::Node itself, as a host runs it: its configuration checks, its lifetime
// and the lock of its deletion directory. Most cases use a node that is its
// own only member, so no enrollment is needed; one runs a pair in this
// process, and tests/stores.py runs pairs in two.
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "peer.hpp"
#include "peer_enroll.hpp"
#include "rl_dfile.hpp"
#include "rl_node.hpp"
#include "rl_test_access.hpp"
#include "rs_check.hpp"

namespace {

namespace fs = std::filesystem;

struct Dir {
    fs::path path;
    Dir() {
        std::random_device random;
        path = fs::temp_directory_path() / ("rl-node-" + std::to_string(random()) + std::to_string(random()));
        fs::create_directories(path);
    }
    ~Dir() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

// Keeps every line, and how many of each label.
struct Lines : rl::Sink {
    std::mutex mutex;
    std::vector<std::string> labels;
    std::vector<uint64_t> net_errors;   // the reason of each net_error line, 0 when it has none
    void line(const char* label, uint16_t, unsigned, const rl::Counter* fields, size_t count) noexcept override {
        std::lock_guard<std::mutex> lock(mutex);
        labels.emplace_back(label);
        if (labels.back() == "net_error")
            net_errors.push_back(count >= 2 && std::string(fields[0].name) == "reason" ? fields[0].value : 0);
    }
    // Every net_error line so far says it was a failed wake.
    bool wakes_only() {
        std::lock_guard<std::mutex> lock(mutex);
        for (uint64_t r : net_errors)
            if (r != rl::Net::error_wake) return false;
        return !net_errors.empty();
    }
    unsigned count(const std::string& label) {
        std::lock_guard<std::mutex> lock(mutex);
        unsigned n = 0;
        for (const std::string& l : labels) n += l == label;
        return n;
    }
};

rl::StoreSpec plain(const std::string& name) {
    rl::StoreSpec spec;
    spec.name = name;
    spec.config.binding = name;
    spec.config.budget = uint64_t{1} << 20;
    spec.config.max_value = 4096;
    spec.config.tombstone_seconds = 3600;
    return spec;
}

// A node that is its own only member, with one store "s".
rl::NodeConfig alone(const std::string& deletion_dir = std::string()) {
    rl::NodeConfig c;
    c.spec.node = 1;
    c.spec.members = {1};
    c.spec.stores = {plain("s")};
    c.spec.generation = 1;
    c.deletion_dir = deletion_dir;
    return c;
}

std::string contents(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// A tombstone of the store's binding whose keep_until is long past, so that
// it merges as nothing.
rs::Item spent(int n) {
    rs::Item t;
    t.kind = rs::Item::tombstone;
    t.context = "c";
    t.key = "k" + std::to_string(n);
    const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    t.stamp = {static_cast<uint64_t>(wall) - 60000, static_cast<uint32_t>(n), 1};
    t.keep_until = 1;
    return t;
}

template<class F> bool throws(F f) {
    try {
        f();
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

void dir_lock() {
    {   // a second node on the deletion directory of a running one throws
        // before it reads or cuts any file there; once the first is gone the
        // directory is free again
        Dir d;
        const fs::path file = d.path / (peer::hex("s") + ".del");
        {
            std::unique_ptr<rl::DeletionFile> f;
            std::vector<std::pair<uint64_t, rs::Item>> read;
            CHECK(rl::DeletionFile::open(file.string(), 1 << 20, "s", f, read) == rl::DeletionFile::Opened::ok);
            CHECK(f->append(1, spent(1)) && f->append(2, spent(2)));
        }
        Lines lines;
        auto first = std::make_unique<rl::Node>(alone(d.path.string()), lines);
        CHECK(first->state(0) == rl::State::serving);
        // The first node's append, cut short by nothing yet: a torn tail.
        {
            std::ofstream out(file, std::ios::binary | std::ios::app);
            out.write("\0\0\0\0\0", 5);
        }
        const std::string before = contents(file);
        Lines second_lines;
        CHECK(throws([&] { rl::Node second(alone(d.path.string()), second_lines); }));
        CHECK(contents(file) == before);
        first.reset();
        Lines third_lines;
        rl::Node third(alone(d.path.string()), third_lines);
        CHECK(third.state(0) == rl::State::serving && contents(file).size() == before.size() - 5);
        CHECK(third.report().stores[0].torn == 1 && third_lines.count("deletion_torn") == 1);
    }
    {   // a deletion directory that does not exist leaves the store Failed,
        // with the reason in a line
        Dir d;
        Lines lines;
        rl::Node node(alone((d.path / "absent").string()), lines);
        CHECK(node.state(0) == rl::State::failed && node.report().stores[0].reason == rl::Cause::deletion_file);
        CHECK(lines.count("deletion_file") == 1);
    }
}

void lifetime() {
    {   // start after stop does nothing, whether or not it started before
        Lines lines;
        rl::Node node(alone(), lines);
        node.stop();
        node.start();
        CHECK(!rl::TestAccess::running(node));
        rl::Node started(alone(), lines);
        started.start();
        CHECK(rl::TestAccess::running(started));
        started.stop();
        CHECK(!rl::TestAccess::running(started));
        started.start();
        CHECK(!rl::TestAccess::running(started));
    }
}

void wake() {
    {   // a wake that fails after a write is written, not thrown: the write
        // is answered as it was made; nor does the destructor's stop throw
        Lines lines;
        auto node = std::make_unique<rl::Node>(alone(), lines);
        node->start();
        rs::Op op;
        op.kind = rs::Op::create;
        op.context = "c";
        op.key = "k";
        op.value = "v";
        op.expires = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 600;
        rl::TestAccess::fail_wakes(1);
        rl::Written w;
        CHECK(!throws([&] { w = node->write(0, op); }));
        CHECK(w.result == rl::Result::ok && node->read(0, "c", "k").value == "v");
        CHECK(lines.count("net_error") == 1);
        rl::TestAccess::fail_wakes(5);
        node.reset();   // stop, from the destructor: the failed wake is written
        CHECK(lines.count("net_error") == 2 && lines.wakes_only());   // each says what failed
        rl::TestAccess::fail_wakes(0);
    }
}

// Polls the condition every 10 ms for up to `seconds`.
template<class F> bool wait_for(F holds, int seconds) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (!holds()) {
        if (std::chrono::steady_clock::now() >= until) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

void pair_wake() {
    // Two nodes in this process, linked. On a pair every write signals the
    // transport from inside the engine (Host::ready): a signal that fails
    // there is written, not thrown, and the transport takes the work within
    // poll_max anyway.
    TempDir root;
    const std::string e1 = root.file("e1"), e2 = root.file("e2"), d1 = root.file("d1"), d2 = root.file("d2");
    const uint16_t p1 = free_port();
    uint16_t p2 = free_port();
    while (p2 == p1) p2 = free_port();
    make_pair(e1, "127.0.0.1:" + std::to_string(p1), e2, "127.0.0.1:" + std::to_string(p2));
    peer::prepare_directory(d1, true);
    peer::prepare_directory(d2, true);
    const auto config = [](uint16_t node, const std::string& enrollment, const std::string& deletions) {
        rl::NodeConfig c = alone(deletions);
        c.spec.node = node;
        c.spec.members = {1, 2};
        c.peers = {{static_cast<uint16_t>(3 - node), enrollment}};
        return c;
    };
    Lines lines1, lines2;
    rl::Node one(config(1, e1, d1), lines1), two(config(2, e2, d2), lines2);
    one.start();
    two.start();
    CHECK(wait_for([&] { return one.state(0) == rl::State::serving && two.state(0) == rl::State::serving; }, 20));
    rs::Op op;
    op.kind = rs::Op::create;
    op.context = "c";
    op.key = "k";
    op.value = "v";
    op.expires = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() + 600;
    CHECK(one.write(0, op).result == rl::Result::ok);
    CHECK(wait_for([&] { return two.read(0, "c", "k").value == "v"; }, 5));
    // Every signal fails from now on, inside the engine call and after it.
    rl::TestAccess::fail_wakes(1000000);
    rs::Op remove;
    remove.kind = rs::Op::remove;
    remove.context = "c";
    remove.key = "k";
    rl::Written w;
    CHECK(!throws([&] { w = one.write(0, remove); }));
    CHECK(w.result == rl::Result::ok && one.report().stores[0].deletes_kept == 1);
    CHECK(lines1.count("net_error") >= 1 && lines1.wakes_only());
    CHECK(wait_for([&] { return two.read(0, "c", "k").result == rl::Result::missing; }, 5));
    CHECK(!throws([&] { one.stop(); }));   // its leave signals the transport too
    rl::TestAccess::fail_wakes(0);
}

void generation() {
    {   // the node draws its generation: one the caller left 0 is no
        // problem, one the caller set is not used, and two nodes differ
        rl::NodeConfig c = alone();
        c.spec.generation = 0;
        CHECK(rl::Node::validate(c) == rl::Cause::none);
        Lines lines;
        uint64_t drawn = 0;
        {
            rl::Node node(c, lines);
            CHECK(node.state(0) == rl::State::serving);
            drawn = rl::TestAccess::generation(node);
            CHECK(drawn != 0);
        }
        c.spec.generation = 77;
        rl::Node again(c, lines);
        CHECK(rl::TestAccess::generation(again) != 77 && rl::TestAccess::generation(again) != drawn);
    }
    {   // what the caller puts in kept_deletes and deletes_damaged is
        // ignored: only the node's deletion file gives them
        rl::NodeConfig c = alone();
        c.spec.stores[0].deletes_damaged = true;
        rs::Item t = spent(1);
        t.keep_until = INT64_MAX;
        t.stamp.ms += 3600 * 1000;   // the clock would refuse it
        c.spec.stores[0].kept_deletes.emplace_back(1, t);
        CHECK(rl::Node::validate(c) == rl::Cause::none);
        Lines lines;
        rl::Node node(c, lines);
        CHECK(node.state(0) == rl::State::serving && node.report().stores[0].reason == rl::Cause::alone);
    }
}

void validation() {
    // A pair: node 1 of members 1 and 2. Nothing is opened to validate it.
    const auto pair = [] {
        rl::NodeConfig c = alone("/nowhere/deletions");
        c.spec.members = {1, 2};
        c.peers = {{2, "/nowhere/enrollment"}};
        return c;
    };
    CHECK(rl::Node::validate(pair()) == rl::Cause::none);
    {   // rotation always due
        rl::NodeConfig c = pair();
        c.rotate_after_s = 0;
        CHECK(rl::Node::validate(c) == rl::Cause::config);
        Lines lines;
        rl::NodeConfig one = alone();
        one.rotate_after_s = 0;
        rl::Node node(one, lines);   // and the constructor fails every store for it
        CHECK(node.state(0) == rl::State::failed && node.report().stores[0].reason == rl::Cause::config);
    }
    {   // a deletion bound that takes no entry at all; one that takes the least does
        rl::NodeConfig c = pair();
        c.deletion_max_bytes = rl::DeletionFile::least_bytes() - 1;
        CHECK(rl::Node::validate(c) == rl::Cause::config);
        c.deletion_max_bytes = rl::DeletionFile::least_bytes();
        CHECK(rl::Node::validate(c) == rl::Cause::none);
    }
    {   // a store whose own configuration does not hold
        rl::NodeConfig c = pair();
        c.spec.stores.push_back(plain("t"));
        c.spec.stores[1].config.max_value = 0;
        CHECK(rl::Node::validate(c) == rl::Cause::config);
    }
    {   // a tombstone retention the store takes, too short for the timing
        rl::NodeConfig c = pair();
        c.spec.stores[0].config.tombstone_seconds = 10;
        c.spec.stores[0].config.sweep_grace = 1;
        CHECK(rs::Store::validate(c.spec.stores[0].config) == rs::Status::ok);
        CHECK(rl::Node::validate(c) == rl::Cause::config);
    }
    {   // a clock tolerance of 0 with a peer; alone it is no problem
        rl::NodeConfig c = pair();
        c.spec.stores[0].config.clock_tolerance = 0;
        CHECK(rl::Node::validate(c) == rl::Cause::config);
        rl::NodeConfig one = alone();
        one.spec.stores[0].config.clock_tolerance = 0;
        CHECK(rl::Node::validate(one) == rl::Cause::none);
    }
    {   // a link allowance too small for the links
        rl::NodeConfig c = pair();
        c.spec.stores[0].link_allowance = 4096;
        CHECK(rl::Node::validate(c) == rl::Cause::link_allowance);
    }
    {   // the store-level verdicts fail that store only in the constructor
        rl::NodeConfig c = alone();
        c.spec.stores.push_back(plain("t"));
        c.spec.stores[1].config.max_value = 0;
        CHECK(rl::Node::validate(c) == rl::Cause::config);
        Lines lines;
        rl::Node node(c, lines);
        CHECK(node.state(0) == rl::State::serving && node.state(1) == rl::State::failed);
        CHECK(node.report().stores[1].reason == rl::Cause::config && node.report().stores[1].name == "t");
    }
}

}  // namespace

int main(int argc, char** argv) {
    // One part by its name, or all of them.
    const std::string only = argc > 1 ? argv[1] : "";
    if (only.empty() || only == "dir_lock") dir_lock();
    if (only.empty() || only == "lifetime") lifetime();
    if (only.empty() || only == "wake") wake();
    if (only.empty() || only == "pair_wake") pair_wake();
    if (only.empty() || only == "generation") generation();
    if (only.empty() || only == "validation") validation();
    return 0;
}
