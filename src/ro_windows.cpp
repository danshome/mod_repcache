// SPDX-License-Identifier: Apache-2.0
#include "ro_windows.h"

#include <windows.h>
#include <process.h>
#include <sddl.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <new>
#include <random>
#include <string>

#include "ro_launch.hpp"
#include "ro_page.hpp"

namespace {
constexpr DWORD hung_ms = 30000, again_ms = 10000, check_ms = 5000, retry_ms = 30000, quick_ms = 1000;
constexpr uint32_t quick_ends = 3;
constexpr size_t helper_most = sizeof(ro_win::helper) / sizeof(wchar_t);

// An owner that ran this long did not fail at its start.
uint64_t steady_ms() {
#ifdef REPCACHE_STAND_IN            // a test of it need not run for a minute
    if (const char* given = std::getenv("REPCACHE_STAND_IN_STEADY_MS")) return std::strtoull(given, nullptr, 10);
#endif
    return 60000;
}
std::string fresh_name(const char* what) {
    std::random_device source;
    char text[96];
    std::snprintf(text, sizeof text, "Local\\repcache-%s-%lu-%08x%08x%08x%08x", what, GetCurrentProcessId(),
                  source(), source(), source(), source());
    return text;
}
// A new named section that only the system, administrators and the account
// that made it can open. Null when the name exists.
HANDLE section(const std::string& name, size_t bytes) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)", SDDL_REVISION_1,
                                                              &sa.lpSecurityDescriptor, nullptr))
        return nullptr;
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, static_cast<DWORD>(bytes), name.c_str());
    const DWORD error = GetLastError();
    LocalFree(sa.lpSecurityDescriptor);
    if (h && error == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        h = nullptr;
    }
    SetLastError(error);
    return h;
}
void drop(void*& h) {
    if (h) CloseHandle(h);
    h = nullptr;
}
void forget_settings(ro_win* w) {
    if (w->encoded) HeapFree(GetProcessHeap(), 0, w->encoded);
    w->encoded = nullptr;
    w->length = 0;
}
// The handle of a running owner, or null with the last error set.
HANDLE start(ro_win* w, uint32_t delay, DWORD& pid) {
    const std::string name = fresh_name("launch");
    std::wstring line = L"\"" + std::wstring(w->helper) + L"\" --owner " + std::wstring(name.begin(), name.end());
    drop(w->launch);
    w->launch = section(name, sizeof(ro::Launch) + w->length);
    auto* l = w->launch ? static_cast<ro::Launch*>(MapViewOfFile(w->launch, FILE_MAP_WRITE, 0, 0, 0)) : nullptr;
    if (!l) return nullptr;

    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    // Suspended, and with nothing inheritable anywhere: the MPM can create a
    // worker at any moment on another thread, and a worker would inherit
    // whatever was inheritable then.
    bool ok = CreateProcessW(w->helper, &line[0], nullptr, nullptr, FALSE,
                             CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi) != 0;
    DWORD error = ok ? 0 : GetLastError();
    if (ok) {
        HANDLE self = GetCurrentProcess(), parent = nullptr, stop = nullptr, page = nullptr;
        ok = ResetEvent(w->stop) &&
             DuplicateHandle(self, self, pi.hProcess, &parent, SYNCHRONIZE, FALSE, 0) &&
             DuplicateHandle(self, w->stop, pi.hProcess, &stop, SYNCHRONIZE, FALSE, 0) &&
             DuplicateHandle(self, w->mapping, pi.hProcess, &page, FILE_MAP_READ | FILE_MAP_WRITE, FALSE, 0);
        std::memcpy(l + 1, w->encoded, w->length);
        *l = {ro::launch_magic, reinterpret_cast<uintptr_t>(parent), reinterpret_cast<uintptr_t>(stop),
              reinterpret_cast<uintptr_t>(page), w->epoch, delay, w->length};
        ok = ok && ResumeThread(pi.hThread) != static_cast<DWORD>(-1);
        if (!ok) {
            error = GetLastError();
            TerminateProcess(pi.hProcess, 8);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(pi.hThread);
        pid = pi.dwProcessId;
    }
    UnmapViewOfFile(l);
    SetLastError(error);
    return ok ? pi.hProcess : nullptr;
}

// The owner's process has ended. True when the next one has to wait in the
// parent, because this one cannot have waited out its delay: it was of another
// version, which ends with 2 before it reads its delay, or the system could
// not run it and gave a status of its own. So does an executable that ends of
// itself at once: after the third end in a row within 1 s of its start.
bool bury(ro_win& w, ro_say say, void* arg) {
    char text[200];
    DWORD code = 0;
    GetExitCodeProcess(w.owner, &code);
    w.quick = ro::mono_ms() < w.started + quick_ms ? w.quick + 1 : 0;
    const char* why = code == 2 ? "; its executable is of another version than the module"
                    : code == 3 ? "; it could not read what the module handed it: check that its executable is of the module's version"
                                : "";
    std::snprintf(text, sizeof text, "store owner %lu ended with code %lu; its records are gone from this node%s", GetProcessId(w.owner),
                  code, why);
    drop(w.owner);
    ro_page_no_owner(w.page, w.epoch);
    ++w.early;
    say(arg, 1, text);
    return code == 2 || code >= 0xC0000000u || w.quick >= quick_ends;
}

struct Supervisor { ro_win* w; ro_say say; void* arg; };
unsigned __stdcall supervise(void* p) {
    const Supervisor s = *static_cast<Supervisor*>(p);
    delete static_cast<Supervisor*>(p);
    ro_win& w = *s.w;
    char text[200];
    // While there is no owner, when one is started again. An owner waits out
    // its delay itself, so after a death, also one during that wait, the next
    // starts at once and waits its own, longer one. An executable that could
    // not have waited, or that keeps ending at once, is started again only
    // when the last delay is over.
    uint64_t next = w.told ? ro::mono_ms() + retry_ms : w.started + w.delay;
    for (;;) {
        const uint64_t before = ro::mono_ms();
        const DWORD wait = w.owner ? check_ms : next > before ? static_cast<DWORD>(next - before) : 0;
        const HANDLE on[2] = {w.wake, w.owner};
        const DWORD got = WaitForMultipleObjects(w.owner ? 2 : 1, on, FALSE, wait);
        if (got == WAIT_OBJECT_0) return 0;
        if (got == WAIT_FAILED) {
            s.say(s.arg, 1, "the store owner is not supervised until the next reload");
            return 0;
        }
        if (got == WAIT_OBJECT_0 + 1) {
            next = bury(w, s.say, s.arg) ? w.started + w.delay : ro::mono_ms();
            continue;
        }
        if (!w.owner) {
            if (!ro_win_launch(&w, s.say, s.arg)) next = ro::mono_ms() + retry_ms;
            continue;
        }
        const uint64_t now = ro::mono_ms();
        uint64_t beat = ro_page_beat(w.page);
        if (!beat) beat = w.started + w.delay;
        // An owner that shows no life holds nothing anybody can read, so
        // ending it loses nothing more. The same heartbeat has to be too old
        // at two looks, because after the machine was paused the first one can
        // come before the owner had a turn. A look from before the pause does
        // not count.
        if (now <= beat + hung_ms) {
            w.seen_at = 0;
        } else if (!w.seen_at || beat != w.seen) {
            w.seen = beat;
            w.seen_at = now;
        } else if (now >= w.seen_at + again_ms) {
            std::snprintf(text, sizeof text, "store owner %lu shows no life, ending it", GetProcessId(w.owner));
            s.say(s.arg, 1, text);
            TerminateProcess(w.owner, 7);     // its handle is signalled then
        }
        const uint32_t failures = ro_page_log_failures(w.page);
        if (failures > w.log_failures) s.say(s.arg, 1, "the store owner cannot write its log");
        w.log_failures = failures;
        if (!w.told_endpoint && ro_page_wants_endpoint(w.page)) {
            w.told_endpoint = 1;
            s.say(s.arg, 0, "the store owner's operator endpoint cannot be opened; running without the operator command, trying again");
        }
    }
}
}  // namespace

extern "C" {
int ro_win_open(ro_win* w) {
    try {
        const std::string name = fresh_name("page");
        w->mapping = section(name, sizeof(ro::Page));
        if (!w->mapping) return 0;
        w->page = static_cast<ro_page*>(MapViewOfFile(w->mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(ro::Page)));
        w->stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        std::snprintf(w->name, sizeof w->name, "%s", name.c_str());
    } catch (...) {}
    if (w->page && w->stop) return 1;
    if (w->page) UnmapViewOfFile(w->page);
    w->page = nullptr;
    drop(w->stop);
    drop(w->mapping);
    return 0;
}
int ro_win_settings(ro_win* w, const char* encoded, size_t length, uint32_t leave_ms, const char* helper) {
    forget_settings(w);
    w->told = 0;                    // a start that fails with these is reported again
    if (helper) {
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, helper, -1, w->helper, static_cast<int>(helper_most))) return 0;
        // The web server writes paths with slashes. The system looks for the
        // libraries of a program in the directory before its last backslash.
        for (wchar_t* c = w->helper; *c; ++c)
            if (*c == L'/') *c = L'\\';
    } else {                        // beside the web server's own executable
        const wchar_t own[] = L"repcache-pair.exe";
        const DWORD n = GetModuleFileNameW(nullptr, w->helper, static_cast<DWORD>(helper_most));
        wchar_t* slash = n && n < helper_most ? std::wcsrchr(w->helper, L'\\') : nullptr;
        if (!slash || static_cast<size_t>(slash + 1 - w->helper) + sizeof own / sizeof *own > helper_most) return 0;
        std::memcpy(slash + 1, own, sizeof own);
    }
    if (!ro_page_lay_out(w->page, encoded, length, w->epoch + 1)) return 0;
    w->encoded = static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, length));
    if (!w->encoded) return 0;
    std::memcpy(w->encoded, encoded, length);
    w->length = length;
    w->leave_ms = leave_ms;
    return 1;
}
void ro_win_forget(ro_win* w) { forget_settings(w); }
int ro_win_lives(ro_win* w, ro_say say, void* arg) {
    if (w->owner && WaitForSingleObject(w->owner, 0) == WAIT_OBJECT_0) bury(*w, say, arg);
    return w->owner != nullptr;
}
int ro_win_launch(ro_win* w, ro_say say, void* arg) {
    if (!w->encoded) return 0;      // no settings, so no owner is wanted
    if (w->started && ro::mono_ms() >= w->started + w->delay + steady_ms()) w->early = 0;
    const uint32_t delay = w->early ? (w->early > 5 ? 30000u : 1000u << (w->early - 1)) : 0;
    ro_page_no_owner(w->page, ++w->epoch);
    DWORD pid = 0, error = 0;
    char text[200];
    try {
        w->owner = start(w, delay, pid);
        if (!w->owner) error = GetLastError();
    } catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; }
    if (!w->owner) {
        std::snprintf(text, sizeof text, "the store owner cannot be started, error %lu; hosts that need a store answer 503 while the "
                      "server goes on trying", error);
        if (!w->told) say(arg, 1, text);
        w->told = 1;
        return 0;
    }
    w->told = w->told_endpoint = 0;
    w->started = ro::mono_ms();
    w->delay = delay;
    w->seen = w->seen_at = 0;
    w->log_failures = 0;
    std::snprintf(text, sizeof text, "store owner %lu started, epoch %u, delay %u ms", pid, w->epoch, delay);
    say(arg, 0, text);
    return 1;
}
int ro_win_watch(ro_win* w, ro_say say, void* arg) {
    w->wake = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!w->wake) return 0;
    auto* s = new (std::nothrow) Supervisor{w, say, arg};
    if (s) w->thread = reinterpret_cast<void*>(_beginthreadex(nullptr, 0, supervise, s, 0, nullptr));
    if (w->thread) return 1;
    delete s;
    drop(w->wake);
    return 0;
}
void ro_win_unwatch(ro_win* w) {
    if (w->thread) {
        SetEvent(w->wake);
        WaitForSingleObject(w->thread, INFINITE);
    }
    drop(w->thread);
    drop(w->wake);
}
void ro_win_close(ro_win* w) {
    ro_win_unwatch(w);
    if (w->owner) {
        SetEvent(w->stop);
        if (WaitForSingleObject(w->owner, w->leave_ms + 1000) != WAIT_OBJECT_0) {
            TerminateProcess(w->owner, 9);
            WaitForSingleObject(w->owner, 1000);
        }
    }
    if (w->page) {
        ro_page_no_owner(w->page, w->epoch);
        UnmapViewOfFile(w->page);
    }
    w->page = nullptr;
    w->name[0] = 0;
    for (void** h : {&w->owner, &w->stop, &w->launch, &w->mapping}) drop(*h);
    forget_settings(w);
}
const ro_page* ro_win_view(const char* name) {
    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, name);
    if (!h) return nullptr;
    const void* view = MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(ro::Page));
    CloseHandle(h);
    return static_cast<const ro_page*>(view);
}
int ro_win_setenv(const char* name, const char* value) {
    using Put = int(__cdecl*)(const char*, const char*);
    using Get = char*(__cdecl*)(const char*);
    HMODULE runtime = GetModuleHandleW(L"ucrtbase.dll");
    if (!runtime) return 0;
    const auto put = reinterpret_cast<Put>(reinterpret_cast<void*>(GetProcAddress(runtime, "_putenv_s")));
    const auto get = reinterpret_cast<Get>(reinterpret_cast<void*>(GetProcAddress(runtime, "getenv")));
    if (!put || !get || put(name, value)) return 0;
    const char* now = get(name);
    return *value ? now && !std::strcmp(now, value) : !now;
}
}
