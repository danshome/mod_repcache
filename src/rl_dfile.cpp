// SPDX-License-Identifier: Apache-2.0
#include "rl_dfile.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#include "rs_wire.hpp"

#ifdef _WIN32
#include <windows.h>
// windows.h maps DeleteFile to DeleteFileW, which would rename the class in
// this file alone; the Windows call is written DeleteFileW below.
#undef DeleteFile
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace rl {
namespace {

namespace fs = std::filesystem;

const char magic[8] = {'R', 'C', 'D', 'E', 'L', 0, 0, 1};
constexpr size_t header_size = sizeof(magic);
constexpr size_t record_head = 8 + 4;   // id and length

void put(std::string& out, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}
uint64_t get(const unsigned char* p, int bytes) {
    uint64_t v = 0;
    for (int i = 0; i < bytes; ++i) v = (v << 8) | p[i];
    return v;
}

// The few file operations the deletion file needs. None syncs the directory:
// DeleteFile does that, through its test seam.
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
        if (!WriteFile(h, data.data() + done, chunk, &wrote, nullptr) || wrote == 0) return false;
        done += wrote;
    }
    return true;
}
bool seek(HANDLE h, uint64_t offset) {
    LARGE_INTEGER at;
    at.QuadPart = static_cast<LONGLONG>(offset);
    return SetFilePointerEx(h, at, nullptr, FILE_BEGIN) != 0;
}
Made create(const std::string& path, const std::string& data) {
    HANDLE h = open_for_write(path, CREATE_NEW);
    if (h == INVALID_HANDLE_VALUE) return Made::absent;
    const bool ok = write_all(h, data) && FlushFileBuffers(h);
    CloseHandle(h);
    return ok ? Made::ok : Made::partial;
}
Wrote write_at(const std::string& path, uint64_t offset, const std::string& data) {
    HANDLE h = open_for_write(path, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return Wrote::back;
    const bool ok = seek(h, offset) && write_all(h, data) && SetEndOfFile(h) && FlushFileBuffers(h);
    const bool cut = ok || (seek(h, offset) && SetEndOfFile(h) && FlushFileBuffers(h));
    CloseHandle(h);
    return ok ? Wrote::ok : cut ? Wrote::back : Wrote::left;
}
bool rename_over(const std::string& from, const std::string& to) {
    return MoveFileExW(fs::path(from).c_str(), fs::path(to).c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}
bool unlink_file(const std::string& path) { return DeleteFileW(fs::path(path).c_str()) != 0; }
// MOVEFILE_WRITE_THROUGH and DeleteFileW need no directory sync after them.
bool sync_parent(const std::string&) { return true; }
#else
// Flushed to the disk (spec 4.5a). On Apple fsync leaves the bytes in the
// drive's cache and F_FULLFSYNC flushes it; fsync stands in only where the
// file system does not support that.
bool flush(int fd) {
#ifdef __APPLE__
    if (fcntl(fd, F_FULLFSYNC) == 0) return true;
    if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return false;
#endif
    return fsync(fd) == 0;
}
bool sync_parent(const std::string& path) {
    const std::string dir = fs::path(path).parent_path().string();
    const int fd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = flush(fd);
    return ::close(fd) == 0 && ok;
}
bool write_all(int fd, uint64_t offset, const std::string& data) {
    size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = pwrite(fd, data.data() + done, data.size() - done, static_cast<off_t>(offset + done));
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}
// Once the flush has succeeded the bytes are on the disk, so the result of the
// close after it does not change what the file holds and is not an error.
Made create(const std::string& path, const std::string& data) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return Made::absent;
    const bool ok = write_all(fd, 0, data) && flush(fd);
    ::close(fd);
    return ok ? Made::ok : Made::partial;
}
Wrote write_at(const std::string& path, uint64_t offset, const std::string& data) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return Wrote::back;
    const bool ok = write_all(fd, offset, data) &&
                    ftruncate(fd, static_cast<off_t>(offset + data.size())) == 0 && flush(fd);
    const bool cut = ok || (ftruncate(fd, static_cast<off_t>(offset)) == 0 && flush(fd));
    ::close(fd);
    return ok ? Wrote::ok : cut ? Wrote::back : Wrote::left;
}
bool rename_over(const std::string& from, const std::string& to) { return ::rename(from.c_str(), to.c_str()) == 0; }
bool unlink_file(const std::string& path) { return ::unlink(path.c_str()) == 0; }
#endif

}  // namespace

unsigned DeleteFile::sync_faults_ = 0;

bool DeleteFile::sync_dir(const std::string& path) {
    if (sync_faults_ > 0) {
        --sync_faults_;
        return false;
    }
    return sync_parent(path);
}

bool DeleteFile::take_away(const std::string& path) { return unlink_file(path) && sync_dir(path); }

bool DeleteFile::probe(const std::string& path) {
    const std::string name = path + ".probe";
    std::error_code error;
    fs::remove(name, error);   // left by a stop in the middle of an earlier probe
    const Made made = create(name, std::string());
    if (made != Made::ok) {
        if (made == Made::partial) unlink_file(name);
        return false;
    }
    return sync_dir(name) && take_away(name);
}

DeleteFile::Opened DeleteFile::open(const std::string& path, uint64_t max_bytes, const std::string& binding,
                                    std::unique_ptr<DeleteFile>& out, std::vector<std::pair<uint64_t, rs::Item>>& entries) {
    out.reset();
    entries.clear();
    if (!probe(path)) return Opened::damaged;
    std::unique_ptr<DeleteFile> f(new DeleteFile(path, max_bytes, binding));

    std::error_code error;
    const fs::file_status status = fs::symlink_status(path, error);
    if (status.type() == fs::file_type::not_found) {
        out = std::move(f);
        return Opened::ok;
    }
    if (error || status.type() != fs::file_type::regular) return Opened::damaged;
    std::string data;
    {   // closed before the file is cut back below, which Windows needs
        std::ifstream in(path, std::ios::binary);
        if (!in) return Opened::damaged;
        data.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        if (in.bad()) return Opened::damaged;
    }
    const auto* bytes = reinterpret_cast<const unsigned char*>(data.data());

    // The header, or the start of one that a crash cut short.
    const size_t head = std::min(data.size(), header_size);
    if (data.compare(0, head, magic, head) != 0) return Opened::damaged;
    size_t at = head;
    bool torn = data.size() < header_size;
    uint64_t last = 0;
    while (!torn && at < data.size()) {
        const size_t left = data.size() - at;
        if (left < record_head) {
            torn = true;
            break;
        }
        const uint64_t id = get(bytes + at, 8);
        const uint64_t length = get(bytes + at + 8, 4);
        if (id <= last) return Opened::damaged;
        if (length > left - record_head) {
            // Torn only when what is there agrees with the length: a length
            // that grew would otherwise hide the records after it.
            if (left - record_head >= rs::item_head) {
                const unsigned char* item = bytes + at + record_head;
                const uint64_t own =
                    rs::item_head + get(item + 1, 2) + get(item + 3, 2) + get(item + 5, 4) + rs::item_tag_size;
                if (own != length) return Opened::damaged;
            }
            torn = true;
            break;
        }
        rs::Item item;
        size_t consumed = 0;
        if (rs::decode(binding, bytes + at + record_head, static_cast<size_t>(length), item, consumed) !=
                rs::Status::ok ||
            consumed != length)
            return Opened::damaged;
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
            if (!take_away(path)) return Opened::damaged;
            at = 0;
        } else if (write_at(path, at, std::string()) != Wrote::ok) {
            return Opened::damaged;
        }
    }
    f->bytes_ = at;
    out = std::move(f);
    return Opened::ok;
}

bool DeleteFile::append(uint64_t id, const rs::Item& item) {
    if (failed_ || (!records_.empty() && id <= records_.back().first)) return false;
    std::string record;
    put(record, id, 8);
    put(record, 0, 4);
    rs::encode(binding_, item, record);
    const uint64_t length = record.size() - record_head;
    if (length > UINT32_MAX) return false;
    for (int i = 0; i < 4; ++i) record[8 + i] = static_cast<char>((length >> (8 * (3 - i))) & 0xff);
    const bool first = bytes_ == 0;
    const uint64_t grown = (first ? header_size : 0) + record.size();
    if (grown > max_bytes_ || bytes_ > max_bytes_ - grown) return false;
    if (first) {
        // The new file counts only once its directory entry is on the disk
        // too. Until then it is taken away again on any error, so that the
        // refused delete is not read back at the next start.
        const Made made = create(path_, std::string(magic, header_size) + record);
        if (made == Made::absent) return false;
        if (made == Made::partial || !sync_dir(path_)) {
            if (!take_away(path_)) failed_ = true;
            return false;
        }
    } else {
        const Wrote wrote = write_at(path_, bytes_, record);
        if (wrote == Wrote::left) failed_ = true;
        if (wrote != Wrote::ok) return false;
    }
    bytes_ += grown;
    records_.emplace_back(id, std::move(record));
    return true;
}

bool DeleteFile::drop_through(uint64_t id) {
    size_t keep = 0;
    while (keep < records_.size() && records_[keep].first <= id) ++keep;
    if (failed_ || keep == 0) return true;
    // A directory sync that fails after the removal or the rename leaves the
    // state taken: the file is gone or rewritten, and at worst a crash brings
    // back entries already acknowledged, which are dropped again later.
    if (keep == records_.size()) {
        if (!unlink_file(path_)) return false;
        records_.clear();
        bytes_ = 0;
        sync_dir(path_);
        return true;
    }
    std::string data(magic, header_size);
    for (size_t i = keep; i < records_.size(); ++i) data += records_[i].second;
    const std::string temp = path_ + ".new";
    std::error_code error;
    fs::remove(temp, error);   // left by a stop in the middle of an earlier rewrite
    const Made made = create(temp, data);
    if (made == Made::partial) unlink_file(temp);
    if (made != Made::ok) return false;
    if (!rename_over(temp, path_)) {
        unlink_file(temp);
        return false;
    }
    records_.erase(records_.begin(), records_.begin() + static_cast<std::ptrdiff_t>(keep));
    bytes_ = data.size();
    sync_dir(path_);
    return true;
}

}  // namespace rl
