// SPDX-License-Identifier: Apache-2.0
// The deletion file on disk, each case in a fresh temporary directory.
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "rl_dfile.hpp"
#include "rl_test_access.hpp"
#include "rs_check.hpp"
#include "rs_wire.hpp"

namespace {

// The seam on the directory sync: the next n syncs fail.
using Faults = rl::TestAccess;

namespace fs = std::filesystem;
using Entries = std::vector<std::pair<uint64_t, rs::Item>>;

const std::string binding = "dfile-test";

struct Dir {
    fs::path path;
    Dir() {
        std::random_device random;
        path = fs::temp_directory_path() / ("rl-dfile-" + std::to_string(random()) + std::to_string(random()));
        fs::create_directories(path);
    }
    ~Dir() {
        std::error_code error;
        fs::remove_all(path, error);
    }
    std::string file() const { return (path / "73.del").string(); }
};

rs::Item tombstone(int n) {
    rs::Item t;
    t.kind = rs::Item::tombstone;
    t.context = "ctx";
    t.key = "key" + std::to_string(n);
    t.stamp = {1000000u + static_cast<uint64_t>(n), static_cast<uint32_t>(n), 1};
    t.keep_until = 5000 + n;
    return t;
}

bool same(const rs::Item& a, const rs::Item& b) {
    return a.kind == b.kind && a.context == b.context && a.key == b.key && a.value == b.value &&
           a.version == b.version && a.expires == b.expires && a.incarnation == b.incarnation &&
           a.stamp == b.stamp && a.keep_until == b.keep_until;
}

std::string contents(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}
void overwrite(const std::string& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    CHECK(out.good());
}

// Opens the file, which must open ok, and appends the entries 1..n.
std::unique_ptr<rl::DeletionFile> with_entries(const std::string& path, int n, uint64_t max = 1 << 20) {
    std::unique_ptr<rl::DeletionFile> f;
    Entries read;
    CHECK(rl::DeletionFile::open(path, max, binding, f, read) == rl::DeletionFile::Opened::ok);
    CHECK(f && read.empty());
    for (int i = 1; i <= n; ++i) CHECK(f->append(static_cast<uint64_t>(i), tombstone(i)));
    return f;
}

// The size of the header and of one record holding tombstone(n).
const uint64_t header = 8;
uint64_t record_size(int n) {
    const rs::Item t = tombstone(n);
    return 8 + 4 + rs::item_head + rs::item_tag_size + t.context.size() + t.key.size();
}

}  // namespace

int main() {
    {   // an absent file opens ok with no entries, and nothing is created
        Dir d;
        std::unique_ptr<rl::DeletionFile> f;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, f, read) == rl::DeletionFile::Opened::ok);
        CHECK(f && read.empty() && f->bytes() == 0 && f->torn() == 0);
        CHECK(!fs::exists(d.file()));
        CHECK(fs::is_empty(d.path));   // the probe left nothing behind
    }
    {   // append and reopen: three entries come back with their ids and items
        Dir d;
        auto f = with_entries(d.file(), 3);
        CHECK(f->bytes() == fs::file_size(d.file()));
        CHECK(f->bytes() == header + record_size(1) + record_size(2) + record_size(3));
        f.reset();
        std::unique_ptr<rl::DeletionFile> again;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, again, read) == rl::DeletionFile::Opened::ok);
        CHECK(read.size() == 3);
        for (int i = 0; i < 3; ++i) CHECK(read[i].first == static_cast<uint64_t>(i + 1) && same(read[i].second, tombstone(i + 1)));
        // An id not above the last is refused, and the file is unchanged.
        const std::string before = contents(d.file());
        CHECK(!again->append(3, tombstone(4)));
        CHECK(contents(d.file()) == before);
        CHECK(again->append(4, tombstone(4)) && again->entries() == 4);
    }
    {   // drop: drop_through(2) leaves entry 3; drop_through(3) removes the file
        Dir d;
        auto f = with_entries(d.file(), 3);
        CHECK(f->drop_through(2));
        CHECK(f->entries() == 1 && f->bytes() == header + record_size(3));
        {
            std::unique_ptr<rl::DeletionFile> again;
            Entries read;
            CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, again, read) == rl::DeletionFile::Opened::ok);
            CHECK(read.size() == 1 && read[0].first == 3 && same(read[0].second, tombstone(3)));
        }
        f->drop_through(3);
        CHECK(!fs::exists(d.file()) && f->bytes() == 0 && f->entries() == 0);
        CHECK(fs::is_empty(d.path));   // and no new file was left beside it
        // The next append creates it again.
        CHECK(f->append(4, tombstone(4)) && fs::exists(d.file()) && f->bytes() == header + record_size(4));
    }
    {   // bound: with max_bytes one record long the second append returns
        // false, and the file is unchanged
        Dir d;
        auto f = with_entries(d.file(), 0, header + record_size(1));
        CHECK(f->append(1, tombstone(1)));
        const std::string before = contents(d.file());
        CHECK(!f->append(2, tombstone(2)));
        CHECK(contents(d.file()) == before && f->entries() == 1);
        // One byte less, and not even the first fits; no file is made.
        Dir e;
        auto g = with_entries(e.file(), 0, header + record_size(1) - 1);
        CHECK(!g->append(1, tombstone(1)) && !fs::exists(e.file()));
    }
    {   // torn tail: a file cut 3 bytes short opens ok with the earlier
        // entries, is cut back to them, and takes the next append after them
        Dir d;
        with_entries(d.file(), 3);
        const std::string whole = contents(d.file());
        overwrite(d.file(), whole.substr(0, whole.size() - 3));
        std::unique_ptr<rl::DeletionFile> f;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, f, read) == rl::DeletionFile::Opened::ok);
        CHECK(read.size() == 2 && read[1].first == 2 && f->torn() == 1);
        CHECK(fs::file_size(d.file()) == header + record_size(1) + record_size(2));
        CHECK(f->append(3, tombstone(3)));
        Entries again;
        std::unique_ptr<rl::DeletionFile> g;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, g, again) == rl::DeletionFile::Opened::ok);
        CHECK(again.size() == 3 && g->torn() == 0);
        // A record whose id and length are all that got written is torn too.
        overwrite(d.file(), whole.substr(0, header + record_size(1) + 12));
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, g, again) == rl::DeletionFile::Opened::ok);
        CHECK(again.size() == 1 && g->torn() == 1);
        // A torn first record leaves nothing, and the file goes.
        overwrite(d.file(), whole.substr(0, header + 5));
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, g, again) == rl::DeletionFile::Opened::ok);
        CHECK(again.empty() && g->torn() == 1 && !fs::exists(d.file()));
    }
    {   // damage: one flipped byte inside a record's item opens damaged, and
        // so does a wrong header
        Dir d;
        with_entries(d.file(), 3);
        const std::string whole = contents(d.file());
        std::unique_ptr<rl::DeletionFile> f;
        Entries read;
        std::string flipped = whole;
        flipped[header + record_size(1) + 12 + rs::item_head + tombstone(2).context.size()] ^= 0x01;   // the first byte of the second item's key
        // The reason a damaged open gives.
        const auto reason = [&](const std::string& with) {
            rl::DeletionFile::Problem why;
            CHECK(rl::DeletionFile::open(d.file(), 1 << 20, with, f, read, &why) == rl::DeletionFile::Opened::damaged);
            CHECK(!f);
            return why.reason;
        };
        overwrite(d.file(), flipped);
        CHECK(reason(binding) == rl::DeletionFile::bad_record);
        std::string header_off = whole;
        header_off[7] = 2;
        overwrite(d.file(), header_off);
        CHECK(reason(binding) == rl::DeletionFile::bad_header);
        // An id that does not rise.
        std::string ids = whole;
        ids[header + record_size(1) + 7] = 1;   // the second record's id becomes 1
        overwrite(d.file(), ids);
        CHECK(reason(binding) == rl::DeletionFile::bad_order);
        // Another binding fails every tag.
        overwrite(d.file(), whole);
        CHECK(reason("other") == rl::DeletionFile::bad_record);
        // A length that grew so that it runs past the end, in the first record,
        // is damage, not a torn tail that would hide the records after it.
        std::string longer = whole;
        longer[header + 8 + 2] = 0x10;
        overwrite(d.file(), longer);
        CHECK(reason(binding) == rl::DeletionFile::bad_record);
        // Untouched, it opens.
        overwrite(d.file(), whole);
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, f, read) == rl::DeletionFile::Opened::ok && read.size() == 3);
    }
    {   // a directory in which no file can be made is damage
        Dir d;
        const std::string missing = (d.path / "absent" / "73.del").string();
        std::unique_ptr<rl::DeletionFile> f;
        Entries read;
        rl::DeletionFile::Problem why;
        CHECK(rl::DeletionFile::open(missing, 1 << 20, binding, f, read, &why) == rl::DeletionFile::Opened::damaged && !f);
#ifndef _WIN32
        CHECK(why.reason == rl::DeletionFile::probe_failed && why.os_error == ENOENT);
#else
        CHECK(why.reason == rl::DeletionFile::probe_failed && why.os_error != 0);
#endif
    }
    {   // the lock of a deletion directory has one holder at a time, and is
        // free again once that holder is gone
        Dir d;
        std::unique_ptr<rl::DirLock> first, second;
        uint64_t error = 0;
        CHECK(rl::DirLock::take(d.path.string(), first, error) == rl::DirLock::Took::ok && first);
        CHECK(rl::DirLock::take(d.path.string(), second, error) == rl::DirLock::Took::held && !second);
        first.reset();
        CHECK(rl::DirLock::take(d.path.string(), second, error) == rl::DirLock::Took::ok && second);
        CHECK(rl::DirLock::take((d.path / "absent").string(), first, error) == rl::DirLock::Took::failed && !first);
    }
    {   // a failed directory sync after the first entry's file is made: the
        // file is taken away again and the append is refused, so the refused
        // delete is not read back; the next append makes the file
        Dir d;
        auto f = with_entries(d.file(), 0);
        Faults::fail_syncs(1);
        CHECK(!f->append(1, tombstone(1)));
        CHECK(Faults::faults_left() == 0);
        CHECK(f->entries() == 0 && f->bytes() == 0 && !f->failed());
        CHECK(!fs::exists(d.file()));
        CHECK(f->append(1, tombstone(1)));
        CHECK(f->bytes() == header + record_size(1) && fs::file_size(d.file()) == f->bytes());
        std::unique_ptr<rl::DeletionFile> again;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, again, read) == rl::DeletionFile::Opened::ok);
        CHECK(read.size() == 1 && read[0].first == 1 && same(read[0].second, tombstone(1)));
    }
    {   // the sync after taking the file away fails too: the file failed, and
        // every later append and drop does nothing
        Dir d;
        auto f = with_entries(d.file(), 0);
        Faults::fail_syncs(2);
        CHECK(!f->append(1, tombstone(1)));
        CHECK(Faults::faults_left() == 0);
        CHECK(f->failed() && f->entries() == 0 && f->bytes() == 0);
        CHECK(!fs::exists(d.file()));   // removed, though the removal may not be on the disk
        CHECK(!f->append(2, tombstone(2)) && !fs::exists(d.file()));
        f->drop_through(2);
        CHECK(f->failed() && f->entries() == 0);
    }
    {   // a rewrite replaces the file while a reader holds it open; on Windows the reader shares
        // delete, as the module's readers do, and the rename by handle replaces it
        Dir d;
        auto f = with_entries(d.file(), 3);
#ifdef _WIN32
        HANDLE held = CreateFileW(fs::path(d.file()).c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0,
                                  nullptr);
        CHECK(held != INVALID_HANDLE_VALUE);
#else
        std::ifstream held(d.file(), std::ios::binary);
        CHECK(held.good());
#endif
        CHECK(f->drop_through(2) && f->entries() == 1 && f->problem().reason == 0);
        CHECK(fs::file_size(d.file()) == f->bytes() && !fs::exists(d.file() + ".new"));
#ifdef _WIN32
        CloseHandle(held);
#endif
    }
    {   // a drop that cannot be done says so, and the file and the object stay as they were
        Dir d;
        auto f = with_entries(d.file(), 3);
        const std::string before = contents(d.file());
        fs::create_directories(d.file() + ".new/x");   // the rewrite cannot make its new file
        CHECK(!f->drop_through(2) && f->entries() == 3 && !f->failed() && contents(d.file()) == before);
        fs::remove_all(d.file() + ".new");
        CHECK(f->drop_through(2) && f->entries() == 1);
    }
    {   // a failed directory sync after the rewrite's rename: the object takes
        // the rewritten file, and the next append follows its new end
        Dir d;
        auto f = with_entries(d.file(), 3);
        Faults::fail_syncs(1);
        f->drop_through(2);
        CHECK(Faults::faults_left() == 0);
        CHECK(f->entries() == 1 && f->bytes() == header + record_size(3) && !f->failed());
        CHECK(fs::file_size(d.file()) == f->bytes() && !fs::exists(d.file() + ".new"));
        CHECK(f->append(4, tombstone(4)));
        CHECK(fs::file_size(d.file()) == f->bytes() && f->bytes() == header + record_size(3) + record_size(4));
        std::unique_ptr<rl::DeletionFile> again;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, again, read) == rl::DeletionFile::Opened::ok);
        CHECK(read.size() == 2 && read[0].first == 3 && read[1].first == 4 && same(read[1].second, tombstone(4)));
    }
    {   // the directory is owed that flush: the next append makes it first,
        // and is refused, the file unchanged, while it fails
        for (int left : {1, 0}) {   // after a rewrite, and after the removal of the last entry
            Dir d;
            auto f = with_entries(d.file(), 3);
            Faults::fail_syncs(2);
            CHECK(f->drop_through(left == 1 ? 2 : 3));
            CHECK(Faults::faults_left() == 1 && f->problem().reason == rl::DeletionFile::dir_sync_failed);
            const std::string before = fs::exists(d.file()) ? contents(d.file()) : std::string();
            CHECK(!f->append(4, tombstone(4)) && Faults::faults_left() == 0 && !f->failed());
            CHECK(f->problem().reason == rl::DeletionFile::dir_owed);
            CHECK(f->entries() == static_cast<uint64_t>(left));
            CHECK((fs::exists(d.file()) ? contents(d.file()) : std::string()) == before);
            // Once the flush is made the append goes through.
            CHECK(f->append(4, tombstone(4)) && f->entries() == static_cast<uint64_t>(left) + 1);
            CHECK(fs::file_size(d.file()) == f->bytes() && f->problem().reason == 0);
        }
    }
    {   // a failed directory sync after the last entry's file is removed: the
        // object holds nothing, and the next append makes the file again
        Dir d;
        auto f = with_entries(d.file(), 2);
        Faults::fail_syncs(1);
        f->drop_through(2);
        CHECK(Faults::faults_left() == 0);
        CHECK(f->entries() == 0 && f->bytes() == 0 && !f->failed() && !fs::exists(d.file()));
        CHECK(f->append(3, tombstone(3)));
        CHECK(f->entries() == 1 && fs::file_size(d.file()) == header + record_size(3));
        std::unique_ptr<rl::DeletionFile> again;
        Entries read;
        CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, again, read) == rl::DeletionFile::Opened::ok);
        CHECK(read.size() == 1 && read[0].first == 3);
    }
#ifndef _WIN32
    {   // mode: the file is the owner's alone
        Dir d;
        with_entries(d.file(), 1);
        struct stat st {};
        CHECK(stat(d.file().c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
        auto f = with_entries((d.path / "74.del").string(), 2);
        f->drop_through(1);   // the rewritten file too
        CHECK(stat((d.path / "74.del").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
        if (geteuid() != 0) {   // root may write anywhere
            fs::permissions(d.path, fs::perms::owner_read | fs::perms::owner_exec);
            std::unique_ptr<rl::DeletionFile> g;
            Entries read;
            CHECK(rl::DeletionFile::open(d.file(), 1 << 20, binding, g, read) == rl::DeletionFile::Opened::damaged);
            fs::permissions(d.path, fs::perms::owner_all);
        }
    }
#endif
    return 0;
}
