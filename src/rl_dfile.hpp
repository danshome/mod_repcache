// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "rs_types.hpp"

namespace rl {

struct TestAccess;   // tests/rl_test_access.hpp

// One store's deletion file (docs/store-link.md, "The deletion file"): the
// deletes this node answered and its peer may not hold yet, kept so that they
// survive the loss of this server. It is reached only by the node that owns
// the store, from one thread at a time.
//
// The file is an 8-byte header, RCDEL\0\0\1, then one record per entry: id
// 8 bytes, length 4 bytes and rs::encode(binding, item) of that length, all
// integers big-endian. Ids rise from record to record. The file exists only
// while it holds an entry: it is created by the first append and removed when
// the last entry is dropped.
//
// Not named DeleteFile: <windows.h> defines that as a macro, which would give
// the class another name in each file that sees windows.h.
class DeletionFile {
public:
    enum class Opened { ok, damaged };

    // What went wrong in the last call, for the operator's log: reason is
    // one of the codes below, 0 when nothing did, and os_error the errno (on
    // Windows GetLastError) of the system call that failed, 0 when the
    // reason is not a system call's. Every call sets it afresh.
    struct Problem { uint64_t reason = 0, os_error = 0; };
    enum : uint64_t {
        probe_failed = 1,      // open: a file cannot be made and taken away in the directory
        unreadable = 2,        // open: the file cannot be read, or is not a regular file
        bad_header = 3,        // open: the header is wrong
        bad_record = 4,        // open: a record does not decode, fails its tag, or has a wrong length
        bad_order = 5,         // open: an id is not above the one before it
        cut_failed = 6,        // open: the torn last record cannot be cut off
        create_failed = 7,     // the file, or a rewrite's new file, cannot be made and flushed
        write_failed = 8,      // an append cannot be written and flushed
        dir_sync_failed = 9,   // the directory cannot be flushed after a create, replace or remove
        rename_failed = 10,    // a rewrite cannot replace the file
        remove_failed = 11,    // the file cannot be removed
        full = 12,             // the entry would take the file past max_bytes
        id_not_above = 13,     // the entry's id is not above the last one
        dir_owed = 14,         // the flush the directory is owed still fails: the append is refused
        file_failed = 15,      // the file has failed (failed()): nothing is done
        lock_failed = 16       // the node: the directory's DirLock cannot be made
    };

    // Reads every entry back, ascending by id, into entries, and on ok sets
    // out to the file. An absent file is ok with no entries, and nothing is
    // created. A last record cut short (fewer bytes than its length says) is
    // an append that a crash interrupted, so its delete was never answered:
    // it is cut off the file and counted in torn(), and is not damage.
    //
    // damaged, with out null, for a wrong header, a complete record whose
    // item does not decode (its integrity tag included), a last record whose
    // length disagrees with its own fixed part, an id not above the one
    // before it, a file that cannot be read or cut back, or a directory in
    // which a file cannot be created and removed (checked at every open).
    // why, when given, says which.
    static Opened open(const std::string& path, uint64_t max_bytes, const std::string& binding,
                       std::unique_ptr<DeletionFile>& out, std::vector<std::pair<uint64_t, rs::Item>>& entries,
                       Problem* why = nullptr);

    // Appends one entry and flushes it to the disk (fsync, or
    // FlushFileBuffers) before it returns; the first entry creates the file,
    // mode 0600 on Unix (on Windows it inherits its directory's ACL), and on
    // Unix its directory is synced too. A directory owed a flush by an earlier
    // replace or remove (drop_through) is flushed first, and while that fails
    // every append is refused: no entry is answered before the file that holds
    // it is named on the disk. False on any error, for an id not above the
    // last one, or when the file would pass max_bytes, header included; the
    // file is then as it was, so a refused entry is never left in it. When
    // that cannot be made so (the new file, or the bytes written, cannot be
    // taken away again) failed() is true from then on.
    bool append(uint64_t id, const rs::Item&);
    // Rewrites the file without the entries whose id is <= id (to a new file,
    // flushed, then renamed over it), or removes it when none is left; on
    // Unix the directory is then synced. What this object holds always
    // follows the file: once the rename or the removal is done it takes the
    // new state, even when the directory sync after it fails, which leaves
    // the directory owed that flush (see append) and is named in problem();
    // when it is not done both stay as they were. False when it is not done
    // for an error (the new file, the rename or the removal); true otherwise,
    // also when there was nothing to drop or the file has failed.
    bool drop_through(uint64_t id);
    // The least max_bytes that takes any entry: the header and one record
    // whose item has an empty context and key. Below it every append fails.
    static uint64_t least_bytes();
    uint64_t bytes() const { return bytes_; }      // the file's size; 0 when there is no file
    uint64_t entries() const { return records_.size(); }
    uint64_t torn() const { return torn_; }        // 1 when open cut off a torn last record
    // True once an append failed and what it wrote could not be taken away:
    // the file may hold an entry whose delete was refused. Every later append
    // and drop does nothing, and the store must be failed.
    bool failed() const { return failed_; }
    // Why the last append or drop_through failed, or the directory sync it
    // could not make; reason 0 when nothing went wrong.
    const Problem& problem() const { return problem_; }

    DeletionFile(const DeletionFile&) = delete;
    DeletionFile& operator=(const DeletionFile&) = delete;

private:
    friend struct TestAccess;   // tests/rl_test_access.hpp
    // Set only through the test seam, before any file is used: the next this
    // many directory syncs fail (rl_dfile.cpp). Always 0 outside the tests.
    static unsigned sync_faults_;
    // Each sets error to the failing call's error, or 0, when it fails.
    static bool sync_dir(const std::string& path, uint64_t& error);    // syncs path's directory; true on Windows
    static bool take_away(const std::string& path, uint64_t& error);   // removes path, then syncs its directory
    static bool probe(const std::string& path, uint64_t& error);       // a file can be made and taken away beside path

    DeletionFile(std::string path, uint64_t max_bytes, std::string binding)
        : path_(std::move(path)), binding_(std::move(binding)), max_bytes_(max_bytes) {}

    std::string path_, binding_;
    uint64_t max_bytes_;
    // Each entry's id and its whole record as it is in the file.
    std::vector<std::pair<uint64_t, std::string>> records_;
    uint64_t bytes_ = 0, torn_ = 0;
    bool failed_ = false;
    bool dir_owed_ = false;   // a rename or removal is done whose directory sync failed
    bool file_flush_owed_ = false;   // and on Windows a rewrite whose own flush failed: the file is flushed
    Problem problem_;
};

// The exclusive lock of one deletion directory, held for as long as the
// object lives: a file named deletions.lock in it, locked with flock on Unix
// and opened without sharing on Windows. A second holder, in this process or
// another, is refused, so no two nodes ever read or write one directory's
// files at once.
class DirLock {
public:
    enum class Took { ok, held, failed };
    // ok: out holds the lock. held: another holder has it. failed: the lock
    // file cannot be made or opened (os_error says why); out is null then.
    static Took take(const std::string& dir, std::unique_ptr<DirLock>& out, uint64_t& os_error);
    ~DirLock();
    DirLock(const DirLock&) = delete;
    DirLock& operator=(const DirLock&) = delete;

private:
    DirLock() = default;
#ifdef _WIN32
    void* handle_ = nullptr;
#else
    int fd_ = -1;
#endif
};

}  // namespace rl
