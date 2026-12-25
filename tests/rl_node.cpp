// SPDX-License-Identifier: Apache-2.0
// rl::Node itself, as a host runs it: its configuration checks, its lifetime
// and the lock of its deletion directory. Each case uses a node that is its
// own only member, so no enrollment is needed; tests/stores.py runs pairs.
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "peer.hpp"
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
    void line(const char* label, uint16_t, unsigned, const rl::Counter*, size_t) noexcept override {
        std::lock_guard<std::mutex> lock(mutex);
        labels.emplace_back(label);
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
            std::unique_ptr<rl::DeleteFile> f;
            std::vector<std::pair<uint64_t, rs::Item>> read;
            CHECK(rl::DeleteFile::open(file.string(), 1 << 20, "s", f, read) == rl::DeleteFile::Opened::ok);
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

}  // namespace

int main() {
    dir_lock();
    return 0;
}
