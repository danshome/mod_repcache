// SPDX-License-Identifier: Apache-2.0
#include "rl_dfile.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#include "bytes.hpp"
#include "rs_wire.hpp"

#ifdef _WIN32
#include <windows.h>

#include "profile.hpp"
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace rl {
namespace {

namespace fs = std::filesystem;

const char magic[8] = {'R', 'C', 'D', 'E', 'L', 0, 0, 1};
constexpr size_t header_size = sizeof(magic);
constexpr size_t record_head = 8 + 4;   // id and length

using rs::get_be;
using rs::put_be;

// The error of the system call that just failed.
uint64_t os_error() {
#ifdef _WIN32
    return GetLastError();
#else
    return static_cast<uint64_t>(errno);
#endif
}

// The few file operations the deletion file needs. None syncs the directory:
// DeletionFile does that, through its test seam. Each that fails sets error to
// the failing call's error.
//
// create makes a file, which must not exist, with data in it, flushed. absent:
// nothing was made. partial: the file was made but the write or the flush
// failed, and it is left for the caller to take away.
enum class Made { ok, absent, partial };
// write_at writes data at offset in a file that exists, cuts it there and
// flushes it. back: it failed, and the file was cut back to offset and
// flushed. left: it failed, and the cut back failed too, so the bytes may
// still be there.
enum class Wrote { ok, back, left };
// rename_over puts from in place of to. unflushed (Windows only): to holds the
// new file, but the flush that makes the rename durable failed.
enum class Renamed { no, yes, unflushed };
#ifdef _WIN32
HANDLE open_for_write(const std::string& path, DWORD disposition) {
    return CreateFileW(fs::path(path).c_str(), GENERIC_WRITE, 0, nullptr, disposition,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}
bool write_all(HANDLE h, const std::string& data) {
    size_t done = 0;
    while (done < data.size()) {
        DWORD wrote = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - done, 1u << 30));
        if (!WriteFile(h, data.data() + done, chunk, &wrote, nullptr)) return false;
        if (wrote == 0) {
            // A write that succeeds with nothing written sets no error; this
            // one is the error os_error() reads, as EIO is on POSIX.
            SetLastError(ERROR_WRITE_FAULT);
            return false;
        }
        done += wrote;
    }
    return true;
}
bool seek(HANDLE h, uint64_t offset) {
    LARGE_INTEGER at;
    at.QuadPart = static_cast<LONGLONG>(offset);
    return SetFilePointerEx(h, at, nullptr, FILE_BEGIN) != 0;
}
Made create(const std::string& path, const std::string& data, uint64_t& error) {
    HANDLE h = open_for_write(path, CREATE_NEW);
    if (h == INVALID_HANDLE_VALUE) {
        error = os_error();
        return Made::absent;
    }
    const bool ok = write_all(h, data) && FlushFileBuffers(h);
    if (!ok) error = os_error();
    CloseHandle(h);
    return ok ? Made::ok : Made::partial;
}
Wrote write_at(const std::string& path, uint64_t offset, const std::string& data, uint64_t& error) {
    HANDLE h = open_for_write(path, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) {
        error = os_error();
        return Wrote::back;
    }
    const bool ok = seek(h, offset) && write_all(h, data) && SetEndOfFile(h) && FlushFileBuffers(h);
    if (!ok) error = os_error();
    const bool cut = ok || (seek(h, offset) && SetEndOfFile(h) && FlushFileBuffers(h));
    CloseHandle(h);
    return ok ? Wrote::ok : cut ? Wrote::back : Wrote::left;
}
// As peer.conf is replaced (peer::replace_file): where the system and volume
// support the by-handle rename, a reader that shares delete cannot block it.
// The error is the one replace_file took before its handle closed.
Renamed rename_over(const std::string& from, const std::string& to, uint64_t& error) {
    unsigned long code = 0;
    const peer::Replaced done = peer::replace_file(fs::path(from), fs::path(to), code);
    if (done == peer::Replaced::yes) return Renamed::yes;
    error = code;
    return done == peer::Replaced::unflushed ? Renamed::unflushed : Renamed::no;
}
bool unlink_file(const std::string& path, uint64_t& error) {
    if (DeleteFileW(fs::path(path).c_str())) return true;
    error = os_error();
    return false;
}
// The write-through handle rename, MOVEFILE_WRITE_THROUGH and DeleteFileW
// need no directory sync after them.
bool sync_parent(const std::string&, uint64_t&) { return true; }
// The flush a rewrite whose own flush failed is owed (file_flush_owed_):
// Windows names a file in its directory through the file itself, so a flush
// of the file makes the rename onto it durable. A file that is gone needs
// nothing; any other failure keeps the debt, with its code.
bool flush_file(const std::string& path, uint64_t& error) {
    HANDLE h = CreateFileW(fs::path(path).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND) return true;
        error = code;
        return false;
    }
    const bool ok = FlushFileBuffers(h) != 0;
    if (!ok) error = os_error();
    CloseHandle(h);
    return ok;
}
#else
// Flushed to the disk. On Apple fsync leaves the bytes in the
// drive's cache and F_FULLFSYNC flushes it; fsync stands in only where the
// file system does not support that.
bool flush(int fd) {
#ifdef __APPLE__
    if (fcntl(fd, F_FULLFSYNC) == 0) return true;
    if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return false;
#endif
    return fsync(fd) == 0;
}
// A rename never comes back unflushed here (Renamed::unflushed is Windows
// only), so no file flush is ever owed.
bool flush_file(const std::string&, uint64_t&) { return true; }
bool sync_parent(const std::string& path, uint64_t& error) {
    const std::string dir = fs::path(path).parent_path().string();
    const int fd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        error = os_error();
        return false;
    }
    bool ok = flush(fd);
    if (!ok) error = os_error();
    if (::close(fd) != 0 && ok) {
        error = os_error();
        ok = false;
    }
    return ok;
}
bool write_all(int fd, uint64_t offset, const std::string& data) {
    size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = pwrite(fd, data.data() + done, data.size() - done, static_cast<off_t>(offset + done));
        if (n <= 0) {
            if (n == 0) errno = EIO;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}
// Once the flush has succeeded the bytes are on the disk, so the result of the
// close after it does not change what the file holds and is not an error.
Made create(const std::string& path, const std::string& data, uint64_t& error) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = os_error();
        return Made::absent;
    }
    const bool ok = write_all(fd, 0, data) && flush(fd);
    if (!ok) error = os_error();
    ::close(fd);
    return ok ? Made::ok : Made::partial;
}
Wrote write_at(const std::string& path, uint64_t offset, const std::string& data, uint64_t& error) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = os_error();
        return Wrote::back;
    }
    const bool ok = write_all(fd, offset, data) &&
                    ftruncate(fd, static_cast<off_t>(offset + data.size())) == 0 && flush(fd);
    if (!ok) error = os_error();
    const bool cut = ok || (ftruncate(fd, static_cast<off_t>(offset)) == 0 && flush(fd));
    ::close(fd);
    return ok ? Wrote::ok : cut ? Wrote::back : Wrote::left;
}
Renamed rename_over(const std::string& from, const std::string& to, uint64_t& error) {
    if (::rename(from.c_str(), to.c_str()) == 0) return Renamed::yes;
    error = os_error();
    return Renamed::no;
}
bool unlink_file(const std::string& path, uint64_t& error) {
    if (::unlink(path.c_str()) == 0) return true;
    error = os_error();
    return false;
}
#endif

}  // namespace

unsigned DeletionFile::sync_faults_ = 0;

bool DeletionFile::sync_dir(const std::string& path, uint64_t& error) {
    if (sync_faults_ > 0) {
        --sync_faults_;
        error = 0;   // the test seam's: no system call failed
        return false;
    }
    return sync_parent(path, error);
}

bool DeletionFile::take_away(const std::string& path, uint64_t& error) {
    return unlink_file(path, error) && sync_dir(path, error);
}

uint64_t DeletionFile::least_bytes() { return header_size + record_head + rs::item_head + rs::item_tag_size; }

bool DeletionFile::probe(const std::string& path, uint64_t& error) {
    const std::string name = path + ".probe";
    std::error_code ignored;
    fs::remove(name, ignored);   // left by a stop in the middle of an earlier probe
    const Made made = create(name, std::string(), error);
    if (made != Made::ok) {
        uint64_t unused = 0;
        if (made == Made::partial) unlink_file(name, unused);
        return false;
    }
    return sync_dir(name, error) && take_away(name, error);
}

DeletionFile::Opened DeletionFile::open(const std::string& path, uint64_t max_bytes, const std::string& binding,
                                        std::unique_ptr<DeletionFile>& out, std::vector<std::pair<uint64_t, rs::Item>>& entries,
                                        Problem* why) {
    out.reset();
    entries.clear();
    Problem seen;
    const auto damaged = [&seen, why](uint64_t reason, uint64_t error = 0) {
        seen = {reason, error};
        if (why) *why = seen;
        return Opened::damaged;
    };
    if (why) *why = {};
    uint64_t error = 0;
    if (!probe(path, error)) return damaged(probe_failed, error);
    std::unique_ptr<DeletionFile> f(new DeletionFile(path, max_bytes, binding));

    std::error_code status_error;
    const fs::file_status status = fs::symlink_status(path, status_error);
    if (status.type() == fs::file_type::not_found) {
        out = std::move(f);
        return Opened::ok;
    }
    if (status_error) return damaged(unreadable, static_cast<uint64_t>(status_error.value()));
    if (status.type() != fs::file_type::regular) return damaged(unreadable);
    std::string data;
    {   // closed before the file is cut back below, which Windows needs
        std::ifstream in(path, std::ios::binary);
        if (!in) return damaged(unreadable, os_error());
        data.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        if (in.bad()) return damaged(unreadable, os_error());
    }
    const auto* bytes = reinterpret_cast<const unsigned char*>(data.data());

    // The header, or the start of one that a crash cut short.
    const size_t head = std::min(data.size(), header_size);
    if (data.compare(0, head, magic, head) != 0) return damaged(bad_header);
    size_t at = head;
    bool torn = data.size() < header_size;
    uint64_t last = 0;
    while (!torn && at < data.size()) {
        const size_t left = data.size() - at;
        if (left < record_head) {
            torn = true;
            break;
        }
        const uint64_t id = get_be(bytes + at, 8);
        const uint64_t length = get_be(bytes + at + 8, 4);
        if (id <= last) return damaged(bad_order);
        if (length > left - record_head) {
            // Torn only when what is there agrees with the length: a length
            // that grew would otherwise hide the records after it.
            if (left - record_head >= rs::item_head &&
                rs::encoded_length(bytes + at + record_head) != length)
                return damaged(bad_record);
            torn = true;
            break;
        }
        rs::Item item;
        size_t consumed = 0;
        if (rs::decode(binding, bytes + at + record_head, static_cast<size_t>(length), item, consumed) !=
                rs::Status::ok ||
            consumed != length)
            return damaged(bad_record);
        const size_t size = record_head + static_cast<size_t>(length);
        f->records_.emplace_back(id, data.substr(at, size));
        entries.emplace_back(id, std::move(item));
        last = id;
        at += size;
    }
    if (torn) {
        // Cut the file back to the entries before the torn one, or remove it
        // when there are none; until that is done an append would follow the
        // torn bytes.
        f->torn_ = 1;
        if (f->records_.empty()) {
            if (!take_away(path, error)) return damaged(cut_failed, error);
            at = 0;
        } else if (write_at(path, at, std::string(), error) != Wrote::ok) {
            return damaged(cut_failed, error);
        }
    }
    f->bytes_ = at;
    out = std::move(f);
    return Opened::ok;
}

bool DeletionFile::append(uint64_t id, const rs::Item& item) {
    problem_ = {};
    const auto refuse = [this](uint64_t reason, uint64_t error = 0) {
        problem_ = {reason, error};
        return false;
    };
    if (failed_) return refuse(file_failed);
    if (!records_.empty() && id <= records_.back().first) return refuse(id_not_above);
    uint64_t error = 0;
    // The rename or removal before this one is named on the disk first: by a
    // directory sync, and on Windows after an unflushed rewrite by a flush of
    // the file itself.
    if (dir_owed_) {
        if (!sync_dir(path_, error) || (file_flush_owed_ && !flush_file(path_, error)))
            return refuse(dir_owed, error);
        dir_owed_ = false;
        file_flush_owed_ = false;
    }
    std::string record;
    put_be(record, id, 8);
    rs::append_prefixed(binding_, item, record);
    if (record.size() - record_head > UINT32_MAX) return refuse(full);
    const bool first = bytes_ == 0;
    const uint64_t grown = (first ? header_size : 0) + record.size();
    if (grown > max_bytes_ || bytes_ > max_bytes_ - grown) return refuse(full);
    if (first) {
        // The new file counts only once its directory entry is on the disk
        // too. Until then it is taken away again on any error, so that the
        // refused delete is not read back at the next start.
        const Made made = create(path_, std::string(magic, header_size) + record, error);
        if (made == Made::absent) return refuse(create_failed, error);
        const bool synced = made == Made::ok && sync_dir(path_, error);
        if (!synced) {
            problem_ = {made == Made::partial ? create_failed : dir_sync_failed, error};
            uint64_t unused = 0;
            if (!take_away(path_, unused)) failed_ = true;
            return false;
        }
    } else {
        const Wrote wrote = write_at(path_, bytes_, record, error);
        if (wrote == Wrote::left) failed_ = true;
        if (wrote != Wrote::ok) return refuse(write_failed, error);
    }
    bytes_ += grown;
    records_.emplace_back(id, std::move(record));
    return true;
}

bool DeletionFile::drop_through(uint64_t id) {
    problem_ = {};
    size_t keep = 0;
    while (keep < records_.size() && records_[keep].first <= id) ++keep;
    if (failed_ || keep == 0) return true;
    uint64_t error = 0;
    // A directory sync that fails after the removal or the rename leaves the
    // state taken: the file is gone or rewritten, and at worst a crash brings
    // back entries already acknowledged, which are dropped again later. The
    // directory is owed that flush: the next append makes it first.
    const auto synced = [this, &error] {
        if (sync_dir(path_, error)) {
            // This removal or flushed rename covers an earlier one that was owed.
            dir_owed_ = false;
            file_flush_owed_ = false;
        } else {
            dir_owed_ = true;
            problem_ = {dir_sync_failed, error};
        }
    };
    if (keep == records_.size()) {
        if (!unlink_file(path_, error)) {
            problem_ = {remove_failed, error};
            return false;
        }
        records_.clear();
        bytes_ = 0;
        synced();
        return true;
    }
    std::string data(magic, header_size);
    for (size_t i = keep; i < records_.size(); ++i) data += records_[i].second;
    const std::string temp = path_ + ".new";
    std::error_code ignored;
    fs::remove(temp, ignored);   // left by a stop in the middle of an earlier rewrite
    uint64_t unused = 0;
    const Made made = create(temp, data, error);
    if (made == Made::partial) unlink_file(temp, unused);
    if (made != Made::ok) {
        problem_ = {create_failed, error};
        return false;
    }
    const Renamed renamed = rename_over(temp, path_, error);
    if (renamed == Renamed::no) {
        problem_ = {rename_failed, error};
        unlink_file(temp, unused);
        return false;
    }
    records_.erase(records_.begin(), records_.begin() + static_cast<std::ptrdiff_t>(keep));
    bytes_ = data.size();
    // The rewrite is in place, but until its flush is made the old file may
    // come back after a power loss, without the deletes appended since: the
    // file is owed that flush, and the next append makes it first.
    if (renamed == Renamed::unflushed) {
        dir_owed_ = true;
        file_flush_owed_ = true;
        problem_ = {dir_sync_failed, error};
        return true;
    }
    synced();
    return true;
}

DirLock::Took DirLock::take(const std::string& dir, std::unique_ptr<DirLock>& out, uint64_t& error) {
    out.reset();
    error = 0;
    const std::string path = (fs::path(dir) / "deletions.lock").string();
    std::unique_ptr<DirLock> lock(new DirLock());
#ifdef _WIN32
    // No sharing: a second open, here or in another process, is refused.
    HANDLE h = CreateFileW(fs::path(path).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = os_error();
        return error == ERROR_SHARING_VIOLATION ? Took::held : Took::failed;
    }
    lock->handle_ = h;
#else
    lock->fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock->fd_ < 0) {
        error = os_error();
        return Took::failed;
    }
    // flock locks belong to the open file, so a second open in this process
    // is refused as one in another process is.
    if (flock(lock->fd_, LOCK_EX | LOCK_NB) != 0) {
        error = os_error();
        return error == EWOULDBLOCK ? Took::held : Took::failed;
    }
#endif
    out = std::move(lock);
    return Took::ok;
}

DirLock::~DirLock() {
#ifdef _WIN32
    if (handle_) CloseHandle(static_cast<HANDLE>(handle_));
#else
    if (fd_ >= 0) ::close(fd_);
#endif
}

}  // namespace rl
