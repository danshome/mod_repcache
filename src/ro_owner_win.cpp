// SPDX-License-Identifier: Apache-2.0
// The owner process on Windows, repcache-pair --owner, and the operator's
// endpoint there. Only the server's module starts it.
#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <stdexcept>
#include <thread>

#include "ro_launch.hpp"
#include "ro_owner.hpp"

int owner_main(int argc, char** argv);

namespace ro {
namespace {
struct Handle {
    HANDLE h = nullptr;
    ~Handle() { drop(); }
    void drop() {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = nullptr;
    }
};
constexpr const char* unknown = "unknown";
// The account at the other end, from the token the client connected with.
// Needs one read on the pipe before it. Nothing here may throw before the
// thread is itself again.
std::string caller_sid(HANDLE pipe) {
    if (!ImpersonateNamedPipeClient(pipe)) return unknown;
    Handle token;
    const bool opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.h) != 0;
    if (!RevertToSelf()) {               // never go on as somebody else
        TerminateProcess(GetCurrentProcess(), 4);
        std::abort();
    }
    std::string out = unknown;
    alignas(TOKEN_USER) char buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    LPSTR text = nullptr;
    if (opened && GetTokenInformation(token.h, TokenUser, buffer, sizeof buffer, &size) &&
        ConvertSidToStringSidA(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, &text)) {
        out = std::string("sid:") + text;
        LocalFree(text);
    }
    return out;
}

// The access list is the control: the system refuses everybody but the system
// account and elevated administrators before the owner hears of them. One
// caller at a time; the others find the pipe busy and try again.
class PipeEndpoint : public Endpoint {
public:
    explicit PipeEndpoint(const HostConfig& c) {
        const std::wstring name = wide(c.endpoint);
        if (name.compare(0, 9, L"\\\\.\\pipe\\") || name.size() == 9) throw std::runtime_error("endpoint is not a pipe name");
        SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, FALSE};
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("O:BAD:P(A;;GRGW;;;SY)(A;;GRGW;;;BA)", SDDL_REVISION_1,
                                                                  &sa.lpSecurityDescriptor, nullptr))
            throw std::runtime_error("endpoint cannot be opened");
        pipe_.h = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 256,
                                   0, &sa);
        LocalFree(sa.lpSecurityDescriptor);
        event_.h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        done_.h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (pipe_.h == INVALID_HANDLE_VALUE || !event_.h || !done_.h) throw std::runtime_error("endpoint cannot be opened");
    }
    ~PipeEndpoint() override { stop(); }
    void serve(Control c) override {
        thread_ = std::thread([this, c = std::move(c)] {
            while (!done()) {
                OVERLAPPED o = fresh();
                const bool connected = ConnectNamedPipe(pipe_.h, &o) != 0;
                const DWORD error = connected ? ERROR_PIPE_CONNECTED : GetLastError();
                DWORD ignored = 0;
                if (error == ERROR_PIPE_CONNECTED || (error == ERROR_IO_PENDING && settle(o, INFINITE, ignored))) {
                    // A lack of memory costs this caller its answer, not the stores.
                    try { talk(c); } catch (...) {}
                } else if (error != ERROR_IO_PENDING && error != ERROR_NO_DATA) {   // no data: it is gone again already
                    WaitForSingleObject(done_.h, 100);                              // do not spin
                }
                DisconnectNamedPipe(pipe_.h);
            }
        });
    }
    void stop() override {
        if (done_.h) SetEvent(done_.h);          // ends every wait below, a caller in progress included
        if (thread_.joinable()) thread_.join();
        pipe_.drop();
    }

private:
    bool done() const { return WaitForSingleObject(done_.h, 0) == WAIT_OBJECT_0; }
    OVERLAPPED fresh() {
        ResetEvent(event_.h);
        OVERLAPPED o{};
        o.hEvent = event_.h;
        return o;
    }
    // Waits for one operation, the end or the limit. An operation that did not
    // finish is cancelled and waited for, because it writes to its starter's stack.
    bool settle(OVERLAPPED& o, DWORD ms, DWORD& moved) {
        const HANDLE on[2] = {done_.h, o.hEvent};
        if (WaitForMultipleObjects(2, on, FALSE, ms) == WAIT_OBJECT_0 + 1) return GetOverlappedResult(pipe_.h, &o, &moved, FALSE) != 0;
        CancelIoEx(pipe_.h, &o);
        GetOverlappedResult(pipe_.h, &o, &moved, TRUE);
        return false;
    }
    bool move(bool out, char* data, size_t size, uint64_t until, DWORD& moved) {
        const uint64_t now = mono_ms();
        if (now >= until) return false;
        OVERLAPPED o = fresh();
        const DWORD most = static_cast<DWORD>(std::min<size_t>(size, 1u << 30));
        const BOOL at_once = out ? WriteFile(pipe_.h, data, most, nullptr, &o) : ReadFile(pipe_.h, data, most, nullptr, &o);
        if (!at_once && GetLastError() != ERROR_IO_PENDING) return false;
        moved = 0;
        return settle(o, static_cast<DWORD>(until - now), moved) && moved > 0;
    }
    // Whether whoever sent a request still waits for its answer. Nobody does
    // once the end began, because no answer is written after that.
    bool waits() {
        char more[256];
        for (int i = 0; i < 16; ++i) {           // what else was sent hides the end
            DWORD ready = 0, n = 0;
            if (!PeekNamedPipe(pipe_.h, nullptr, 0, nullptr, &ready, nullptr)) return false;
            if (!ready) return !done();
            if (!move(false, more, std::min<size_t>(ready, sizeof more), mono_ms() + 100, n)) return false;
        }
        return false;
    }
    // One line of at most 64 bytes: two seconds to send it and four for
    // everything, however the caller spreads them.
    void talk(const Control& c) {
        const uint64_t start = mono_ms();
        char line[64];
        size_t have = 0;
        const char* end = nullptr;
        DWORD n = 0;
        while (!end && have < sizeof line && move(false, line + have, sizeof line - have, start + 2000, n)) {
            have += n;
            end = static_cast<const char*>(std::memchr(line, '\n', have));
        }
        if (!have || done()) return;
        // A line without its end may be part of another, so it is no request.
        const std::string request = end ? std::string(line, static_cast<size_t>(end - line)) : std::string();
        const std::string who = caller_sid(pipe_.h);
        // One that hides its account got past the access list, but nobody could
        // say later who gave the instruction.
        std::string out = answer(request, who, who != unknown, c, [this] { return waits(); });
        for (size_t at = 0; at < out.size(); at += n)
            if (!move(true, &out[at], out.size() - at, start + 4000, n)) return;
        // To disconnect throws away what the caller has not read yet. It closes
        // its end when it has the last line, and that ends these reads.
        while (!out.empty() && move(false, line, sizeof line, start + 4000, n)) {}
    }
    Handle pipe_, event_, done_;                 // event_: of the one operation under way
    std::thread thread_;
};

// What the parent left in the section of this name. False when there is none
// that this version can read; good says whether the settings can be read.
bool read_launch(const char* name, Launch& l, HostConfig& config, bool& good) {
    Handle section;
    section.h = OpenFileMappingA(FILE_MAP_READ, FALSE, name);
    const void* view = section.h ? MapViewOfFile(section.h, FILE_MAP_READ, 0, 0, 0) : nullptr;
    if (!view) return false;
    MEMORY_BASIC_INFORMATION info{};
    bool known = VirtualQuery(view, &info, sizeof info) && info.RegionSize >= sizeof l;
    if (known) {
        std::memcpy(&l, view, sizeof l);
        known = l.magic == launch_magic;
    }
    try {
        good = known && l.length <= info.RegionSize - sizeof l &&
               decode({static_cast<const char*>(view) + sizeof l, static_cast<size_t>(l.length)}, config);
    } catch (...) {}
    UnmapViewOfFile(view);
    return known;
}
HANDLE given(uint64_t value) { return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(value)); }
// No destructor of a static runs beside the thread that guards the leave.
[[noreturn]] void end(UINT code) {
    TerminateProcess(GetCurrentProcess(), code);
    std::abort();
}
}  // namespace
std::unique_ptr<Endpoint> open_endpoint(const HostConfig& c) { return std::make_unique<PipeEndpoint>(c); }
// The account of the process is what counts, not the owner it gives the
// objects it makes, which that process may choose.
bool served_by_trusted(void* pipe, const void* account) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !pid) return false;
    Handle process, token;
    process.h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process.h || !OpenProcessToken(process.h, TOKEN_QUERY, &token.h)) return false;
    alignas(TOKEN_USER) char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    if (!GetTokenInformation(token.h, TokenUser, user, sizeof user, &size)) return false;
    const PSID who = reinterpret_cast<TOKEN_USER*>(user)->User.Sid;
    if (IsWellKnownSid(who, WinLocalSystemSid)) return true;
    if (account && IsValidSid(const_cast<void*>(account)) && EqualSid(who, const_cast<void*>(account))) return true;
    // An elevated administrator: the administrators group in force, not only
    // there to deny, as the endpoint's access list asks of a caller. That is
    // what elevation gives an administrator.
    size = 0;
    GetTokenInformation(token.h, TokenGroups, nullptr, 0, &size);
    if (!size) return false;
    std::unique_ptr<char[]> groups(new (std::nothrow) char[size]);
    if (!groups || !GetTokenInformation(token.h, TokenGroups, groups.get(), size, &size)) return false;
    const auto* list = reinterpret_cast<const TOKEN_GROUPS*>(groups.get());
    for (DWORD i = 0; i < list->GroupCount; ++i) {
        const SID_AND_ATTRIBUTES& g = list->Groups[i];
        if (IsWellKnownSid(g.Sid, WinBuiltinAdministratorsSid))
            return (g.Attributes & SE_GROUP_ENABLED) && !(g.Attributes & SE_GROUP_USE_FOR_DENY_ONLY);
    }
    return false;
}
}  // namespace ro

// 0 left as told, 2 not started by this version's module, 3 the settings or
// the page could not be read, as when the module is of another version, 4 stuck
// in a caller's account, 5 start, 6 the leave took too long.
int owner_main(int argc, char** argv) {
    using namespace ro;
    // Nobody could answer a dialog.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    HostConfig config;
    Launch l{};
    bool good = false;
    if (argc != 3 || !read_launch(argv[2], l, config, good)) {
        std::fputs("repcache-pair --owner is started by the web server's module of the same version, not by hand\n", stderr);
        return 2;
    }
    const HANDLE gone[2] = {given(l.stop), given(l.parent)};
    const auto leave = [&gone](unsigned ms) { return WaitForMultipleObjects(2, gone, FALSE, ms) != WAIT_TIMEOUT; };
    // Everything that can fail comes after the wait, so an owner that cannot
    // start is not started again without a pause.
    if (l.delay_ms && leave(l.delay_ms)) end(0);
    if (!good) end(3);
    try {
        auto* shared = static_cast<Page*>(MapViewOfFile(given(l.page), FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(Page)));
        CloseHandle(given(l.page));
        if (!shared || shared->version != page_version || shared->bytes != sizeof(Page)) end(3);
        Page& page = *shared;
        // Ends the process when the leave takes too long, or cannot begin
        // because the main thread is stuck.
        const DWORD longest = 2 * config.node.spec.timing.peer_wait + 700;
        std::thread([&gone, longest] {           // this function never returns from here on
            WaitForMultipleObjects(2, gone, FALSE, INFINITE);
            Sleep(longest);
            TerminateProcess(GetCurrentProcess(), 6);
        }).detach();
        // A name that is taken, by the last owner for a moment or by another
        // service for good, costs the operator command and not the stores.
        std::unique_ptr<Endpoint> endpoint;
        try { endpoint = open_endpoint(config); } catch (...) {}
        page.wants_endpoint.store(!endpoint);    // the parent says so in the server's error log
        std::unique_ptr<Channel> channel = make_channel(config);
        if (channel) channel->bind();
        Life life;
        life.epoch = l.epoch;
        life.leave = leave;
        life.reopen = [&config, &page] {
            std::unique_ptr<Endpoint> opened = open_endpoint(config);
            page.wants_endpoint.store(0);
            return opened;
        };
        run(config, page, std::move(endpoint), channel.get(), life);
    } catch (...) {
        end(5);
    }
    end(0);
}
