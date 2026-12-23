// SPDX-License-Identifier: Apache-2.0
// The operator's pipe without a server: who may use it, a name somebody else
// has, and callers that try to hold it. Needs an elevated administrator or the
// system account, as the endpoint does. A pipe that another account serves is
// checked only with such an account in RO_PIPE_OTHER_USER and
// RO_PIPE_OTHER_PASSWORD, and one that an administrator serves who is not
// elevated only with one in RO_PIPE_ADMIN_USER and RO_PIPE_ADMIN_PASSWORD;
// the CI run makes both.
#include <cstdio>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <cwchar>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

#include "ro_owner.hpp"
#include "rs_check.hpp"

namespace {
void rest(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// What the owner would do with the requests, noted.
struct Owner {
    std::atomic<int> reports{0}, alone{0};
    std::atomic<bool> broken{false}, held{false}, settles{false};
    std::string text = "owner pid=1\n";
    std::mutex mutex;
    std::string uses;
    void note(const std::string& what) {
        std::lock_guard<std::mutex> guard(mutex);
        uses += what;
    }
    ro::Control control() {
        return {[this] {
                    ++reports;
                    if (broken) throw std::runtime_error("no memory");
                    return text;
                },
                [this] { ++alone; return std::string("ok\n"); },
                [this](const std::string& request, const std::string& caller, bool allowed) {
                    note(request + " " + caller + " " + (allowed ? "1" : "0") + "\n");
                },
                [this](const std::string& request, const std::string& caller) { note("expired " + request + " " + caller + "\n"); },
                [this] {                              // as long as the node's lock is not free
                    settles = true;
                    while (held) rest(5);
                    settles = false;
                }};
    }
    std::string used() {
        std::lock_guard<std::mutex> guard(mutex);
        return uses;
    }
};
HANDLE connect(const std::string& name, DWORD shows = SECURITY_IDENTIFICATION) {
    return CreateFileA(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | shows, nullptr);
}
struct Caller {
    explicit Caller(const std::string& name, DWORD shows = SECURITY_IDENTIFICATION) {
        const uint64_t end = ro::mono_ms() + 10000;    // one caller at a time: the others find it busy
        while ((h = connect(name, shows)) == INVALID_HANDLE_VALUE) {
            CHECK(GetLastError() == ERROR_PIPE_BUSY && ro::mono_ms() < end);
            rest(5);
        }
    }
    ~Caller() { close(); }
    void close() {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
    }
    bool say(const std::string& text) {
        DWORD n = 0;
        return WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &n, nullptr) && n == text.size();
    }
    // Up to the last line of an answer, or to the end of the connection.
    std::string answer() {
        std::string out;
        char buffer[4096];
        DWORD n = 0;
        while ((out.size() < 4 || out.compare(out.size() - 4, 4, "end\n")) && ReadFile(h, buffer, sizeof buffer, &n, nullptr))
            out.append(buffer, n);
        return out;
    }
    HANDLE h = INVALID_HANDLE_VALUE;
};
std::string ask(const std::string& name, const std::string& text) {
    Caller c(name);
    CHECK(c.say(text));
    return c.answer();
}
std::string refusal(const ro::HostConfig& c) {
    try { ro::open_endpoint(c); } catch (const std::runtime_error& e) { return e.what(); }
    return "";
}
struct Token {
    HANDLE h = nullptr;
    ~Token() { if (h) CloseHandle(h); }
};
std::string own_sid(HANDLE token) {
    alignas(TOKEN_USER) char buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    LPSTR text = nullptr;
    CHECK(GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size));
    CHECK(ConvertSidToStringSidA(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, &text));
    std::string out = std::string("sid:") + text;
    LocalFree(text);
    return out;
}
struct Held {
    HANDLE h = nullptr;
    ~Held() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
// Adds an entry to what an object's access list allows; with old, the list
// before is kept there to be put back.
DWORD allow(HANDLE h, SE_OBJECT_TYPE type, PSID who, DWORD rights, PSECURITY_DESCRIPTOR* old = nullptr) {
    PACL list = nullptr, more = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD e = GetSecurityInfo(h, type, DACL_SECURITY_INFORMATION, nullptr, nullptr, &list, nullptr, &sd);
    if (e) return e;
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = rights;
    entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.ptstrName = static_cast<LPWSTR>(who);
    e = SetEntriesInAclW(1, &entry, list, &more);
    if (!e) e = SetSecurityInfo(h, type, DACL_SECURITY_INFORMATION, nullptr, nullptr, more, nullptr);
    LocalFree(more);
    if (old && !e) *old = sd; else LocalFree(sd);
    return e;
}
template <class F>
F from(HMODULE module, const char* name) {
    return reinterpret_cast<F>(reinterpret_cast<void (*)()>(GetProcAddress(module, name)));
}
// Puts back the access list that allow kept.
void restore(HANDLE h, SE_OBJECT_TYPE type, PSECURITY_DESCRIPTOR old) {
    PACL list = nullptr;
    BOOL present = FALSE, by_default = FALSE;
    if (old && GetSecurityDescriptorDacl(old, &present, &list, &by_default))
        SetSecurityInfo(h, type, DACL_SECURITY_INFORMATION, nullptr, nullptr, present ? list : nullptr, nullptr);
    LocalFree(old);
}
// A pipe that another process serves, made by the account given, until it is ended.
// Anyone may see whose process it is, so that a refusal of it is for its account
// and not for a look that failed.
int serve_other(const char* name, const char* owner) {
    alignas(SID) char everyone[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof everyone;
    if (!CreateWellKnownSid(WinWorldSid, nullptr, everyone, &n)) return 30000 + static_cast<int>(GetLastError());
    if (const DWORD e = allow(GetCurrentProcess(), SE_KERNEL_OBJECT, everyone, PROCESS_QUERY_LIMITED_INFORMATION)) return 30000 + static_cast<int>(e);
    // Its token may already be open to the test, which says so if it is not.
    Held mine;
    if (OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &mine.h)) allow(mine.h, SE_KERNEL_OBJECT, everyone, TOKEN_QUERY);
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA((std::string("O:") + owner + "D:(A;;GA;;;WD)").c_str(), SDDL_REVISION_1,
                                                              &sa.lpSecurityDescriptor, nullptr))
        return 10000 + static_cast<int>(GetLastError());
    const HANDLE h = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, 0, 1, 256, 256, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    if (h == INVALID_HANDLE_VALUE) return 20000 + static_cast<int>(GetLastError());
    ConnectNamedPipe(h, nullptr);
    Sleep(INFINITE);
    return 0;
}
// How a token holds the administrators group: 0 not at all, 1 in force,
// 2 only to deny, 3 otherwise; -1 when that cannot be read.
int admins_in(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &size);
    if (!size) return -1;
    std::unique_ptr<char[]> groups(new char[size]);
    if (!GetTokenInformation(token, TokenGroups, groups.get(), size, &size)) return -1;
    const auto* list = reinterpret_cast<const TOKEN_GROUPS*>(groups.get());
    for (DWORD i = 0; i < list->GroupCount; ++i) {
        if (!IsWellKnownSid(list->Groups[i].Sid, WinBuiltinAdministratorsSid)) continue;
        const DWORD a = list->Groups[i].Attributes;
        if ((a & SE_GROUP_ENABLED) && !(a & SE_GROUP_USE_FOR_DENY_ONLY)) return 1;
        return (a & SE_GROUP_USE_FOR_DENY_ONLY) && !(a & SE_GROUP_ENABLED) ? 2 : 3;
    }
    return 0;
}
// What a token's process makes without an access list of its own gets: the
// token's owner and default access list, as text.
std::string defaults_of(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenOwner, nullptr, 0, &size);
    std::unique_ptr<char[]> owner(new char[size ? size : 1]);
    if (!size || !GetTokenInformation(token, TokenOwner, owner.get(), size, &size)) return "owner not read: " + std::to_string(GetLastError());
    size = 0;
    GetTokenInformation(token, TokenDefaultDacl, nullptr, 0, &size);
    std::unique_ptr<char[]> list(new char[size ? size : 1]);
    if (!size || !GetTokenInformation(token, TokenDefaultDacl, list.get(), size, &size))
        return "default access list not read: " + std::to_string(GetLastError());
    SECURITY_DESCRIPTOR sd;
    LPSTR text = nullptr;
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&sd, reinterpret_cast<TOKEN_OWNER*>(owner.get())->Owner, FALSE) ||
        !SetSecurityDescriptorDacl(&sd, TRUE, reinterpret_cast<TOKEN_DEFAULT_DACL*>(list.get())->DefaultDacl, FALSE) ||
        !ConvertSecurityDescriptorToStringSecurityDescriptorA(&sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                                              &text, nullptr))
        return "defaults not shown: " + std::to_string(GetLastError());
    std::string out = text;
    LocalFree(text);
    return out;
}
// Whether what a token's process makes without an access list of its own is
// the account's, and open to it in full.
bool defaults_serve(HANDLE token, PSID account) {
    DWORD size = 0;
    GetTokenInformation(token, TokenOwner, nullptr, 0, &size);
    if (!size) return false;
    std::unique_ptr<char[]> owner(new char[size]);
    if (!GetTokenInformation(token, TokenOwner, owner.get(), size, &size) ||
        !EqualSid(reinterpret_cast<TOKEN_OWNER*>(owner.get())->Owner, account))
        return false;
    size = 0;
    GetTokenInformation(token, TokenDefaultDacl, nullptr, 0, &size);
    if (!size) return false;
    std::unique_ptr<char[]> buffer(new char[size]);
    if (!GetTokenInformation(token, TokenDefaultDacl, buffer.get(), size, &size)) return false;
    const PACL list = reinterpret_cast<TOKEN_DEFAULT_DACL*>(buffer.get())->DefaultDacl;
    if (!list) return false;
    for (DWORD i = 0; i < list->AceCount; ++i) {
        void* ace = nullptr;
        if (!GetAce(list, i, &ace)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(ace);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) return false;
        const auto* allowed = static_cast<const ACCESS_ALLOWED_ACE*>(ace);
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE && (allowed->Mask & GENERIC_ALL) &&
            EqualSid(const_cast<DWORD*>(&allowed->SidStart), account))
            return true;
    }
    return false;
}
// Makes what a token's process makes without an access list of its own the
// account's, open to it, its logon and the system. An administrator's logon
// gives such things to the administrators group, open only to that group and
// the system, which is no use to a copy that holds the group only to deny.
DWORD own_defaults(HANDLE token, PSID account, PSID system) {
    DWORD size = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &size);
    if (!size) return GetLastError();
    std::unique_ptr<char[]> groups(new char[size]);
    if (!GetTokenInformation(token, TokenGroups, groups.get(), size, &size)) return GetLastError();
    const auto* in = reinterpret_cast<const TOKEN_GROUPS*>(groups.get());
    EXPLICIT_ACCESSW entries[3]{};
    PSID to[3] = {account, system, nullptr};
    for (DWORD i = 0; i < in->GroupCount && !to[2]; ++i)
        if ((in->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID) to[2] = in->Groups[i].Sid;
    const ULONG count = to[2] ? 3 : 2;
    for (ULONG i = 0; i < count; ++i) {
        entries[i].grfAccessPermissions = GENERIC_ALL;
        entries[i].grfAccessMode = GRANT_ACCESS;
        entries[i].grfInheritance = NO_INHERITANCE;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.ptstrName = static_cast<LPWSTR>(to[i]);
    }
    PACL list = nullptr;
    DWORD e = SetEntriesInAclW(count, entries, nullptr, &list);
    if (e) return e;
    TOKEN_OWNER owner{account};
    TOKEN_DEFAULT_DACL fresh{list};
    if (!SetTokenInformation(token, TokenOwner, &owner, sizeof owner) ||
        !SetTokenInformation(token, TokenDefaultDacl, &fresh, sizeof fresh))
        e = GetLastError();
    LocalFree(list);
    return e;
}
// The same for the process that serves a pipe.
int server_admins(HANDLE pipe) {
    ULONG pid = 0;
    Held process, token;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !(process.h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) ||
        !OpenProcessToken(process.h, TOKEN_QUERY, &token.h)) {
        std::fprintf(stderr, "the account of the pipe's server was not read: %lu\n", static_cast<unsigned long>(GetLastError()));
        return -1;
    }
    return admins_in(token.h);
}
// A pipe that a process of the account named in the environment serves, as
// the operator command sees it: refused for this account and for another,
// while that account is what was seen. With admin, the account is in the
// administrators group, and its process holds that group only to deny, as one
// that is not elevated does; without, it is in no such group. CI makes the
// accounts for the run and gives them to this test alone; a password is taken
// out of this process's environment at once. Skipped without the account.
void foreign(const std::string& name, PSID mine, PSID other, bool admin) {
    const wchar_t* const user_var = admin ? L"RO_PIPE_ADMIN_USER" : L"RO_PIPE_OTHER_USER";
    const wchar_t* const secret_var = admin ? L"RO_PIPE_ADMIN_PASSWORD" : L"RO_PIPE_OTHER_PASSWORD";
    const char* const who = admin ? "the administrator" : "the other account";
    wchar_t account[257] = L"", secret[257] = L"";
    const DWORD u = GetEnvironmentVariableW(user_var, account, 257);
    const DWORD p = GetEnvironmentVariableW(secret_var, secret, 257);
    SetEnvironmentVariableW(secret_var, nullptr);
    if (!u || u >= 257 || !p || p >= 257) {
        SecureZeroMemory(secret, sizeof secret);
        if (admin)
            std::printf("skipped: a pipe served by an administrator that is not elevated, as RO_PIPE_ADMIN_USER and "
                        "RO_PIPE_ADMIN_PASSWORD do not name a local account in the administrators group\n");
        else
            std::printf("skipped: a pipe served by another account, as RO_PIPE_OTHER_USER and RO_PIPE_OTHER_PASSWORD "
                        "do not name a local account without administrator rights\n");
        return;
    }
    alignas(SID) char theirs[SECURITY_MAX_SID_SIZE];
    wchar_t domain[256];
    DWORD t = sizeof theirs, d = 256;
    SID_NAME_USE use{};
    if (!LookupAccountNameW(nullptr, account, theirs, &t, domain, &d, &use))
        std::fprintf(stderr, "%s was not found: %lu\n", who, static_cast<unsigned long>(GetLastError()));
    else if (use != SidTypeUser || EqualSid(theirs, mine))
        std::fprintf(stderr, "%s is not another user\n", who);
    CHECK(use == SidTypeUser && IsValidSid(theirs) && !EqualSid(theirs, mine));
    LPSTR text = nullptr;
    CHECK(ConvertSidToStringSidA(theirs, &text));
    const std::string their_sid = text;
    LocalFree(text);
    // That account may use the window station and desktop of this process,
    // which its process gets, until the end.
    using Name = BOOL(WINAPI*)(HANDLE, int, PVOID, DWORD, LPDWORD);
    using Station = HWINSTA(WINAPI*)();
    using Desk = HDESK(WINAPI*)(DWORD);
    using OpenStation = HWINSTA(WINAPI*)(LPCWSTR, BOOL, ACCESS_MASK);
    using OpenDesk = HDESK(WINAPI*)(LPCWSTR, DWORD, BOOL, ACCESS_MASK);
    using Close = BOOL(WINAPI*)(HANDLE);
    const HMODULE user32 = LoadLibraryW(L"user32.dll");                           // not imported: the child has no use for it
    CHECK(user32);
    const auto name_of = from<Name>(user32, "GetUserObjectInformationW");
    const auto station_of = from<Station>(user32, "GetProcessWindowStation");
    const auto desk_of = from<Desk>(user32, "GetThreadDesktop");
    const auto open_station = from<OpenStation>(user32, "OpenWindowStationW");
    const auto open_desk = from<OpenDesk>(user32, "OpenDesktopW");
    const auto close_station = from<Close>(user32, "CloseWindowStation");
    const auto close_desk = from<Close>(user32, "CloseDesktop");
    CHECK(name_of && station_of && desk_of && open_station && open_desk && close_station && close_desk);
    wchar_t station_name[256] = L"", desk_name[256] = L"";
    DWORD n = 0;
    CHECK(name_of(station_of(), UOI_NAME, station_name, sizeof station_name, &n) &&
          name_of(desk_of(GetCurrentThreadId()), UOI_NAME, desk_name, sizeof desk_name, &n));
    const HWINSTA station = open_station(station_name, FALSE, READ_CONTROL | WRITE_DAC);
    const HDESK desk = open_desk(desk_name, 0, FALSE, READ_CONTROL | WRITE_DAC);
    if (!station || !desk) std::fprintf(stderr, "window station or desktop not opened: %lu\n", static_cast<unsigned long>(GetLastError()));
    CHECK(station && desk);
    PSECURITY_DESCRIPTOR station_was = nullptr, desk_was = nullptr;
    DWORD e = allow(station, SE_WINDOW_OBJECT, theirs, GENERIC_ALL, &station_was);
    if (!e) e = allow(desk, SE_WINDOW_OBJECT, theirs, GENERIC_ALL, &desk_was);
    if (e) std::fprintf(stderr, "window station or desktop not shared: %lu\n", static_cast<unsigned long>(e));
    CHECK(!e);
    // The child ends with this process at the latest: it is in a job that
    // ends its processes when its last handle is closed.
    Held job;
    job.h = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(job.h && SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof limits));
    wchar_t self[MAX_PATH], folder[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, self, MAX_PATH);
    CHECK(length && length < MAX_PATH);
    std::wcscpy(folder, self);
    *std::wcsrchr(folder, L'\\') = 0;
    std::wstring command = L"\"" + std::wstring(self) + L"\" serve " + std::wstring(name.begin(), name.end()) + L" " +
                           std::wstring(their_sid.begin(), their_sid.end());
    std::wstring where = std::wstring(station_name) + L"\\" + desk_name;
    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.lpDesktop = &where[0];
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    BOOL started = FALSE;
    Held plain;
    if (!admin) {
        started = CreateProcessWithLogonW(account, L".", secret, 0, self, &command[0], CREATE_SUSPENDED, nullptr, folder, &si, &pi);
        e = GetLastError();
        SecureZeroMemory(secret, sizeof secret);
    } else {
        // Its own logon, then a copy of that token whose administrators group
        // is only there to deny, whatever user account control gives an
        // administrator that logs on.
        Held logon;
        const BOOL on = LogonUserW(account, L".", secret, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &logon.h);
        e = GetLastError();
        SecureZeroMemory(secret, sizeof secret);
        if (!on) std::fprintf(stderr, "the administrator did not log on: %lu\n", static_cast<unsigned long>(e));
        CHECK(on);
        alignas(SID) char admins[SECURITY_MAX_SID_SIZE], system[SECURITY_MAX_SID_SIZE];
        DWORD a = sizeof admins, s = sizeof system;
        CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &a) &&
              CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &s));
        SID_AND_ATTRIBUTES without[2] = {{admins, 0}, {system, 0}};
        CHECK(CreateRestrictedToken(logon.h, DISABLE_MAX_PRIVILEGE, 2, without, 0, nullptr, 0, nullptr, &plain.h));
        const int held = admins_in(plain.h);
        if (held != 2) std::fprintf(stderr, "the administrator's token holds the administrators group as %d\n", held);
        CHECK(held == 2);
        e = own_defaults(plain.h, theirs, system);
        if (e) std::fprintf(stderr, "the administrator's token was not given its own defaults: %lu\n", static_cast<unsigned long>(e));
        CHECK(!e);
        if (!defaults_serve(plain.h, theirs))
            std::fprintf(stderr, "what the child of the administrator makes is not its own: %s\n", defaults_of(plain.h).c_str());
        CHECK(defaults_serve(plain.h, theirs));
        started = CreateProcessWithTokenW(plain.h, 0, self, &command[0], CREATE_SUSPENDED, nullptr, folder, &si, &pi);
        e = GetLastError();
    }
    if (!started) std::fprintf(stderr, "the child of %s was not started: %lu\n", who, static_cast<unsigned long>(e));
    CHECK(started);
    Held process, thread;
    process.h = pi.hProcess;
    thread.h = pi.hThread;
    if (!AssignProcessToJobObject(job.h, process.h)) {
        std::fprintf(stderr, "the child of %s is in no job: %lu\n", who, static_cast<unsigned long>(GetLastError()));
        TerminateProcess(process.h, 1);
        CHECK(false);
    }
    CHECK(ResumeThread(thread.h) != static_cast<DWORD>(-1));
    for (const uint64_t until = ro::mono_ms() + 30000; !WaitNamedPipeA(name.c_str(), 1); rest(10)) {
        // A child that ends says why: 10000 + the error of its security descriptor,
        // 20000 + that of its pipe, 30000 + that of showing its process.
        DWORD code = 0;
        const bool ended = WaitForSingleObject(process.h, 0) != WAIT_TIMEOUT;
        if (ended && GetExitCodeProcess(process.h, &code)) {
            std::fprintf(stderr, "the child of %s ended with %lu\n", who, static_cast<unsigned long>(code));
        } else if (!ended && ro::mono_ms() >= until) {
            // How long it ran says whether it got as far as its own code.
            FILETIME made{}, gone{}, kernel{}, user{};
            const bool timed = GetProcessTimes(process.h, &made, &gone, &kernel, &user);
            const auto ms = [](const FILETIME& f) { return ((static_cast<uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime) / 10000; };
            std::fprintf(stderr, "the child of %s did not serve its pipe within 30 s, after %llu ms in the kernel and %llu ms of its own\n",
                         who, static_cast<unsigned long long>(timed ? ms(kernel) : 0), static_cast<unsigned long long>(timed ? ms(user) : 0));
            // And whether what it makes is open to it.
            Held seen;
            if (OpenProcessToken(process.h, TOKEN_QUERY, &seen.h))
                std::fprintf(stderr, "the child's token makes things as %s\n", defaults_of(seen.h).c_str());
            else
                std::fprintf(stderr, "the child's token was not read: %lu\n", static_cast<unsigned long>(GetLastError()));
            if (plain.h) std::fprintf(stderr, "the token it was started with makes things as %s\n", defaults_of(plain.h).c_str());
        }
        CHECK(!ended && ro::mono_ms() < until);
    }
    {
        Caller there(name);
        const int held = server_admins(there.h);                                   // what the refusals are about
        if (held != (admin ? 2 : 0)) std::fprintf(stderr, "the child of %s holds the administrators group as %d\n", who, held);
        CHECK(held == (admin ? 2 : 0));
        CHECK(!ro::served_by_trusted(there.h, mine));                              // a stranger's, also for this account
        CHECK(!ro::served_by_trusted(there.h, other));
        CHECK(ro::served_by_trusted(there.h, theirs));                             // and its account is what was seen
    }
    CHECK(TerminateJobObject(job.h, 0) && WaitForSingleObject(process.h, 10000) == WAIT_OBJECT_0);
    restore(desk, SE_WINDOW_OBJECT, desk_was);
    restore(station, SE_WINDOW_OBJECT, station_was);
    close_desk(desk);
    close_station(station);
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 4 && !std::strcmp(argv[1], "serve")) return serve_other(argv[2], argv[3]);
    ro::HostConfig c;
    c.endpoint = "\\\\.\\pipe\\ro_pipe_" + std::to_string(GetCurrentProcessId());
    Token token;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY, &token.h));
    const std::string me = own_sid(token.h);

    {   // one line, one answer
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
        CHECK(ask(c.endpoint, "other\n") == "unknown request\nend\n");
        CHECK(ask(c.endpoint, "report\nserve-alone\n") == "owner pid=1\nend\n");   // only the first line counts
        CHECK(owner.reports == 2 && owner.alone == 1);
        CHECK(owner.used() == "report " + me + " 1\nserve-alone " + me + " 1\nunknown " + me + " 1\nreport " + me + " 1\n");
        CHECK(ask(c.endpoint, std::string(63, 'x') + "\n") == "unknown request\nend\n");
        CHECK(ask(c.endpoint, std::string(200, 'x')) == "unknown request\nend\n");
        {   // a line that was cut off is not carried out, whatever it says so far
            Caller cut(c.endpoint);
            const uint64_t begin = ro::mono_ms();
            CHECK(cut.say("serve-alone") && cut.answer() == "unknown request\nend\n" && owner.alone == 1);
            CHECK(ro::mono_ms() - begin >= 1500);
        }
        {   // nor is nothing at all a use
            const std::string before = owner.used();
            Caller(c.endpoint).close();
            CHECK(ask(c.endpoint, "x\n") == "unknown request\nend\n" && owner.used() == before + "unknown " + me + " 1\n");
        }
        owner.broken = true;        // the answer cannot be made; the endpoint and the process stay
        CHECK(ask(c.endpoint, "report\n").empty());
        owner.broken = false;
        CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        end->stop();
        end->stop();
        CHECK(connect(c.endpoint) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    }
    {   // only the system and elevated administrators get to it at all
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        {
            Caller look(c.endpoint);
            PSID who = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            LPSTR text = nullptr;
            CHECK(!GetSecurityInfo(look.h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &who, nullptr,
                                   nullptr, nullptr, &sd));
            CHECK(IsWellKnownSid(who, WinBuiltinAdministratorsSid));
            PACL list = nullptr;
            BOOL present = FALSE, by_default = FALSE;
            CHECK(GetSecurityDescriptorDacl(sd, &present, &list, &by_default) && present && list && list->AceCount == 2);
            CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, nullptr));
            CHECK(std::strstr(text, ";;;SY)") && std::strstr(text, ";;;BA)"));
            LocalFree(text);
            LocalFree(sd);
        }
        {   // one that does not show its account is told nothing
            Caller hidden(c.endpoint, SECURITY_ANONYMOUS);
            CHECK(hidden.say("serve-alone\n") && hidden.answer() == "refused\nend\n" && owner.alone == 0);
            hidden.close();
            CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
            CHECK(owner.used() == "serve-alone unknown 0\nreport " + me + " 1\n");
        }
        const std::string before = owner.used();
        // The same account without its rights, as an administrator is who did
        // not ask for them.
        alignas(SID) char admins[SECURITY_MAX_SID_SIZE], system[SECURITY_MAX_SID_SIZE];
        DWORD a = sizeof admins, s = sizeof system;
        CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &a) &&
              CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &s));
        SID_AND_ATTRIBUTES without[2] = {{admins, 0}, {system, 0}};
        Token plain;
        CHECK(CreateRestrictedToken(token.h, DISABLE_MAX_PRIVILEGE, 2, without, 0, nullptr, 0, nullptr, &plain.h));
        CHECK(ImpersonateLoggedOnUser(plain.h));
        HANDLE got = INVALID_HANDLE_VALUE;
        DWORD error = ERROR_PIPE_BUSY;
        for (int i = 0; i < 200 && got == INVALID_HANDLE_VALUE && error == ERROR_PIPE_BUSY; ++i, rest(5)) {
            got = connect(c.endpoint);
            error = GetLastError();
        }
        CHECK(RevertToSelf());
        CHECK(got == INVALID_HANDLE_VALUE && error == ERROR_ACCESS_DENIED && owner.used() == before);
        CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
    }
    {   // a name that somebody has is left to them, whatever they do with it, and is free afterwards
        Owner owner;
        auto end = ro::open_endpoint(c);
        CHECK(refusal(c) == "endpoint cannot be opened");
        end->serve(owner.control());
        CHECK(refusal(c) == "endpoint cannot be opened" && ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        CHECK(owner.used() == "report " + me + " 1\n");
        end.reset();
        const HANDLE other = CreateNamedPipeA(c.endpoint.c_str(), PIPE_ACCESS_DUPLEX, 0, 2, 256, 256, 0, nullptr);
        CHECK(other != INVALID_HANDLE_VALUE && refusal(c) == "endpoint cannot be opened");
        CloseHandle(other);
        CHECK(refusal(c).empty());
        for (const char* name : {"", "ro_pipe", "C:\\ro_pipe", "\\\\.\\pipe\\", "\\\\server\\pipe\\ro_pipe", "\\\\.\\pipe\\\xff"}) {
            ro::HostConfig bad = c;
            bad.endpoint = name;
            CHECK(refusal(bad) == "endpoint is not a pipe name");
        }
    }
    {   // the operator command believes a pipe that the system, its own account or an elevated administrator serves
        alignas(TOKEN_USER) char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD size = 0;
        CHECK(GetTokenInformation(token.h, TokenUser, user, sizeof user, &size));
        const PSID mine = reinterpret_cast<TOKEN_USER*>(user)->User.Sid;
        alignas(SID) char other[SECURITY_MAX_SID_SIZE];
        DWORD o = sizeof other;
        CHECK(CreateWellKnownSid(WinLocalServiceSid, nullptr, other, &o));
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        {
            Caller look(c.endpoint);                                               // this process, an elevated administrator
            CHECK(ro::served_by_trusted(look.h, mine) && ro::served_by_trusted(look.h, other));
        }
        end.reset();
        CHECK(!ro::served_by_trusted(GetCurrentProcess(), mine));                 // nor is anything but a pipe believed
        foreign(c.endpoint + "_other", mine, other, false);                       // an account that is no administrator
        foreign(c.endpoint + "_admin", mine, other, true);                        // an administrator that is not elevated
    }
    {   // callers that write nothing, a little at a time, or never read
        Owner owner;
        owner.text = std::string(8 << 20, 'r') + "\n";
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        uint64_t begin = ro::mono_ms();
        {
            Caller silent(c.endpoint);
            CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
            CHECK(ro::mono_ms() - begin >= 1500 && ro::mono_ms() - begin < 3500);
        }
        begin = ro::mono_ms();
        {
            Caller drip(c.endpoint);
            std::atomic<bool> done{false};
            std::thread writer([&] { while (!done && drip.say("x")) rest(300); });
            CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
            CHECK(ro::mono_ms() - begin < 5500);                                   // it does not read its answer either
            done = true;
            writer.join();
        }
        begin = ro::mono_ms();
        {
            Caller deaf(c.endpoint);
            CHECK(deaf.say("report\n"));
            CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
            CHECK(ro::mono_ms() - begin >= 3500 && ro::mono_ms() - begin < 6000);
        }
        CHECK(ask(c.endpoint, "report\n") == owner.text + "end\n");                // one that reads gets all of it
        // Nor do they hold up the end, in either direction.
        const int before = owner.reports;
        Caller deaf(c.endpoint);
        CHECK(deaf.say("report\n"));
        while (owner.reports == before) rest(5);
        rest(50);
        begin = ro::mono_ms();
        end->stop();
        CHECK(ro::mono_ms() - begin < 1000);
        end = ro::open_endpoint(c);
        end->serve(owner.control());
        Caller silent(c.endpoint);
        rest(200);
        begin = ro::mono_ms();
        end.reset();
        CHECK(ro::mono_ms() - begin < 1000);
        end = ro::open_endpoint(c);                                                // and without any caller
        end->serve(owner.control());
        rest(50);
        begin = ro::mono_ms();
        end.reset();
        CHECK(ro::mono_ms() - begin < 1000);
    }
    {   // a request nobody waits for any more is not carried out
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        const auto until = [](int ms) { return "serve-alone " + std::to_string(static_cast<int64_t>(ro::mono_ms()) + ms) + "\n"; };
        const auto held = [&] {
            owner.held = true;
            return [&] {
                while (!owner.settles) rest(5);
            };
        };
        CHECK(ask(c.endpoint, until(8000)) == "ok\nend\n" && owner.alone == 1);
        CHECK(ask(c.endpoint, until(-1)).empty() && ask(c.endpoint, until(3600000)).empty() && owner.alone == 1);
        const std::string noted = "serve-alone " + me + " 1\n", dropped = "expired serve-alone " + me + "\n";
        std::string all = noted + noted + dropped + noted + dropped;
        CHECK(owner.used() == all);
        for (const std::string& line : {until(8000), std::string("serve-alone\n"), "serve-alone\n" + std::string(150, 'x')}) {
            const auto wait = held();                                              // the caller goes while the node is busy
            Caller gone(c.endpoint);
            CHECK(gone.say(line));
            wait();
            gone.close();
            owner.held = false;
            CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
            all += noted + dropped + "report " + me + " 1\n";
            CHECK(owner.used() == all && owner.alone == 1);
        }
        {   // or its time passes
            const auto wait = held();
            Caller late(c.endpoint);
            CHECK(late.say(until(200)));
            wait();
            rest(300);
            owner.held = false;
            CHECK(late.answer().empty() && owner.alone == 1 && owner.used() == all + noted + dropped);
        }
        {   // one that waits is served, also when it sent more than a line
            const auto wait = held();
            Caller there(c.endpoint);
            CHECK(there.say("serve-alone\n" + std::string(150, 'x')));
            wait();
            owner.held = false;
            CHECK(there.answer() == "ok\nend\n" && owner.alone == 2);
        }
        // Nor is one that still waits when the endpoint is told to stop.
        all = owner.used();
        const auto wait = held();
        Caller last(c.endpoint);
        CHECK(last.say(until(8000)));
        wait();
        std::thread stopper([&] { end->stop(); });
        rest(300);
        owner.held = false;
        stopper.join();
        CHECK(owner.alone == 2 && owner.used() == all + noted + dropped && last.answer().empty());
    }
    return 0;
}
