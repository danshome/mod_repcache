// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "peer.hpp"
#ifdef _WIN32
#include <filesystem>
#include <vector>
#endif
namespace peer {
struct Profile {
    bool primary=false;
    std::string directory;
    std::string local;
    std::string remote;
    Pin cluster{}, key_name{}, local_pin{}, remote_pin{};
    uint64_t created=0;
    Pin staged_name{}, staged_pin{}, remote_next{}, retired{};
    static Profile load(const std::string& dir);
    void save(bool first=false) const;
    void validate() const;
};
class Instance {
    struct Impl;
    std::unique_ptr<Impl> impl;
public:
    explicit Instance(const std::string& dir);
    ~Instance();
    Instance(const Instance&)=delete;
    Instance& operator=(const Instance&)=delete;
};
void prepare_directory(const std::string& path, bool create);
#ifdef _WIN32
// Reads a small file this module keeps (a record or a key) through one
// handle that shares read, write and delete, so that the file can be
// replaced or removed while it is read. ok: it is a regular file on a
// disk, not a reparse point, with at most one link (a handle that meets a
// replace sees none), from 1 to max bytes, read whole, and with owner_only
// its ACL is the enrollment's private one. unreadable: it could not be
// opened or read, with the system's code in error. unsafe: it failed one
// of the checks.
enum class Read { ok, unreadable, unsafe };
Read read_checked_file(const std::filesystem::path& path, size_t max, bool owner_only,
                       std::vector<unsigned char>& out, unsigned long& error);
// Puts from in place of to, written through. yes: done; no: nothing was
// done and from is still there; unflushed: to holds the new file, but the
// flush that makes the rename durable failed. error holds the failing
// call's code, taken before any handle closes.
enum class Replaced { no, yes, unflushed };
Replaced replace_file(const std::filesystem::path& from, const std::filesystem::path& to,
                      unsigned long& error);
#endif
void enroll(bool primary, const std::string& dir,const std::string& local,
            const std::string& other);
} // namespace peer
