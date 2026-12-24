// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "rs_types.hpp"

namespace rl {

// One store's deletion file (spec 4.5a): the deletes this node answered and
// its peer may not hold yet, kept so that they survive the loss of this
// server. It is reached only by the node that owns the store, from one
// thread at a time.
//
// The file is an 8-byte header, RCDEL\0\0\1, then one record per entry: id
// 8 bytes, length 4 bytes and rs::encode(binding, item) of that length, all
// integers big-endian. Ids rise from record to record. The file exists only
// while it holds an entry: it is created by the first append and removed when
// the last entry is dropped.
class DeleteFile {
public:
    enum class Opened { ok, damaged };

    // Reads every entry back, ascending by id, into entries, and on ok sets
    // out to the file. An absent file is ok with no entries, and nothing is
    // created. A last record cut short (fewer bytes than its length says) is
    // an append that a crash interrupted, so its delete was never answered:
    // it is cut off the file and counted in torn(), and is not damage.
    //
    // damaged, with out null, for a wrong header, a complete record whose
    // item does not decode (its integrity tag included), an id not above the
    // one before it, a file that cannot be read or cut back, or a directory
    // in which a file cannot be created and removed (checked at every open).
    static Opened open(const std::string& path, uint64_t max_bytes, const std::string& binding,
                       std::unique_ptr<DeleteFile>& out, std::vector<std::pair<uint64_t, rs::Item>>& entries);

    // Appends one entry and flushes it to the disk (fsync, or
    // FlushFileBuffers) before it returns; the first entry creates the file,
    // mode 0600 on Unix (on Windows it inherits its directory's ACL). False on
    // any error, for an id not above the last one, or when the file would
    // pass max_bytes, header included; the file is then as it was.
    bool append(uint64_t id, const rs::Item&);
    // Rewrites the file without the entries whose id is <= id (to a new file,
    // flushed, then renamed over it), or removes it when none is left. On an
    // error the file, and what this object holds, stay as they were.
    void drop_through(uint64_t id);
    uint64_t bytes() const { return bytes_; }      // the file's size; 0 when there is no file
    uint64_t entries() const { return records_.size(); }
    uint64_t torn() const { return torn_; }        // 1 when open cut off a torn last record

    DeleteFile(const DeleteFile&) = delete;
    DeleteFile& operator=(const DeleteFile&) = delete;

private:
    DeleteFile(std::string path, uint64_t max_bytes, std::string binding)
        : path_(std::move(path)), binding_(std::move(binding)), max_bytes_(max_bytes) {}

    std::string path_, binding_;
    uint64_t max_bytes_;
    // Each entry's id and its whole record as it is in the file.
    std::vector<std::pair<uint64_t, std::string>> records_;
    uint64_t bytes_ = 0, torn_ = 0;
};

}  // namespace rl
