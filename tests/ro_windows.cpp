// SPDX-License-Identifier: Apache-2.0
// check_ro_windows <repcache-pair.exe>: the parent's side with real owner
// processes, the operator command, and no Apache. Needs an elevated
// administrator, as the operator's endpoint does.
#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <string>
#include <thread>

#include "ro_config.hpp"
#include "ro_launch.hpp"
#include "ro_page.hpp"
#include "ro_windows.h"
#include "rs_check.hpp"

namespace {
struct Said { std::atomic<int> errors{0}, all{0}, versions{0}, unread{0}; };
void say(void* arg, int error, const char* text) {
    std::printf("%s%s\n", error ? "error: " : "", text);
    std::fflush(stdout);
    auto& said = *static_cast<Said*>(arg);
    said.errors += error;
    said.versions += std::strstr(text, "another version") != nullptr;
    said.unread += std::strstr(text, "ended with code 3;") && std::strstr(text, "check that its executable is of the module's version");
    ++said.all;
}
template <class F> bool wait_for(F f, uint64_t ms = 15000) {
    for (const uint64_t end = ro::mono_ms() + ms; ro::mono_ms() < end; Sleep(20))
        if (f()) return true;
    return false;
}
const ro::Page* page_of(const ro_win& w) { return reinterpret_cast<const ro::Page*>(w.page); }
bool lives(const ro::Page* p) { return p->beat_ms.load() != 0; }

ro::HostConfig config(const std::string& log, const std::string& endpoint) {
    ro::Builder b;
    CHECK(b.node("RepCacheNode", {"1"}).empty() && b.node("RepCacheNodeLog", {log}).empty());
    CHECK(b.begin_store("s").empty() && b.store("RepCacheStoreBinding", {"b"}).empty());
    CHECK(b.store("RepCacheStoreClass", {"only", "1M", "4096"}).empty() && b.end_store().empty() && b.finish().empty());
    b.config.endpoint = endpoint;
    return b.config;
}
struct Ran { DWORD code; std::string text; };
// A program with its output and errors in one text.
Ran run(const std::string& program, const std::wstring& arguments, DWORD ms = 20000) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE read = nullptr, write = nullptr;
    CHECK(CreatePipe(&read, &write, &sa, 1 << 20) && SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0));
    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = write;
    PROCESS_INFORMATION pi{};
    std::wstring line = L"\"" + ro::wide(program) + L"\" " + arguments;
    CHECK(CreateProcessW(ro::wide(program).c_str(), &line[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
    CloseHandle(write);
    CloseHandle(pi.hThread);
    CHECK(WaitForSingleObject(pi.hProcess, ms) == WAIT_OBJECT_0);
    Ran out{};
    CHECK(GetExitCodeProcess(pi.hProcess, &out.code));
    CloseHandle(pi.hProcess);
    char buffer[4096];
    for (DWORD n = 0; ReadFile(read, buffer, sizeof buffer, &n, nullptr) && n;) out.text.append(buffer, n);
    CloseHandle(read);
    return out;
}
bool has(const std::string& in, const char* what) { return in.find(what) != std::string::npos; }
std::string own_sid() {
    HANDLE token = nullptr;
    alignas(TOKEN_USER) char buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    LPSTR text = nullptr;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
          GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size) &&
          ConvertSidToStringSidA(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, &text));
    const std::string out = text;
    LocalFree(text);
    CloseHandle(token);
    return out;
}
// A pipe that is not the store owner's, made by the account given.
HANDLE foreign_pipe(const std::string& name, const std::string& owner) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, FALSE};
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(("O:" + owner + "D:(A;;GA;;;WD)").c_str(), SDDL_REVISION_1,
                                                               &sa.lpSecurityDescriptor, nullptr));
    HANDLE h = CreateNamedPipeA(name.c_str(), PIPE_ACCESS_DUPLEX, 0, 1, 256, 256, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    CHECK(h != INVALID_HANDLE_VALUE);
    return h;
}
// What an owner's log says; its files are gone after it.
std::string take_log(const std::wstring& prefix) {
    WIN32_FIND_DATAW found{};
    HANDLE search = FindFirstFileW((prefix + L"_????????.log").c_str(), &found);
    CHECK(search != INVALID_HANDLE_VALUE);
    std::string text;
    do {
        const std::wstring name = prefix.substr(0, prefix.rfind(L'\\') + 1) + found.cFileName;
        std::FILE* f = _wfopen(name.c_str(), L"rb");
        CHECK(f);
        char buffer[4096];
        for (size_t n; (n = std::fread(buffer, 1, sizeof buffer, f)) > 0;) text.append(buffer, n);
        std::fclose(f);
        CHECK(DeleteFileW(name.c_str()));
    } while (FindNextFileW(search, &found));
    FindClose(search);
    return text;
}

// A server's parent in a process of its own, which the test then kills.
int parent(const char* pair, const char* log, const char* endpoint, const char* tell) {
    const std::string bytes = ro::encode(config(log, endpoint));
    ro_win w{};
    Said said;
    CHECK(ro_win_open(&w) && ro_win_settings(&w, bytes.data(), bytes.size(), 1000, pair));
    CHECK(ro_win_launch(&w, say, &said) && ro_win_watch(&w, say, &said));
    CHECK(wait_for([&] { return lives(page_of(w)); }));
    std::ofstream(tell) << w.name << '\n';
    Sleep(60000);
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 6 && !std::strcmp(argv[1], "parent")) return parent(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 3 && !std::strcmp(argv[1], "--owner")) {                         // as an older version answers what it does not know
        if (const char* life = std::getenv("RO_WINDOWS_OWNER_LIFE_MS")) Sleep(std::strtoul(life, nullptr, 10));
        const char* code = std::getenv("RO_WINDOWS_OWNER_EXIT");                 // or as the system ends a program it cannot run
        return code ? static_cast<int>(std::strtoul(code, nullptr, 10)) : 2;
    }
    CHECK(argc == 2);
    const std::string pair = argv[1], id = std::to_string(GetCurrentProcessId());
    char temp[MAX_PATH], self[MAX_PATH];
    CHECK(GetTempPathA(sizeof temp, temp) && GetModuleFileNameA(nullptr, self, sizeof self));
    // The log's directory and the endpoint have a name that is no ASCII.
    const std::wstring dir = ro::wide(std::string(temp) + "ro_windows_" + id + "_\xc3\xa9\xe2\x82\xac");
    CHECK(!dir.empty() && CreateDirectoryW(dir.c_str(), nullptr));
    const std::string log = std::string(temp) + "ro_windows_" + id + "_\xc3\xa9\xe2\x82\xac\\store";
    const std::string endpoint = "\\\\.\\pipe\\ro_windows_" + id + "_\xc3\xa9\xe2\x82\xac";
    const std::string plain = "\\\\.\\pipe\\ro_windows_" + id;
    const std::string control = std::string(temp) + "ro_windows_" + id + ".control";
    const std::string bytes = ro::encode(config(log, endpoint));
    const std::wstring store = L"--store " + ro::wide(endpoint);
    CHECK(!_putenv_s("REPCACHE_STAND_IN", control.c_str()));                    // the owners read it
    Said said;

    // By hand the owner's mode and a wrong command only say what they are for.
    for (const wchar_t* arguments : {L"--owner", L"--owner Local\\repcache-launch-none", L"--owner a b"}) {
        const Ran r = run(pair, arguments);
        CHECK(r.code == 2 && has(r.text, "not by hand") && r.text.find('\n') == r.text.size() - 1);
    }
    for (const wchar_t* arguments : {L"--store", L"--store x", L"--store x other", L"--store x report y"}) {
        const Ran r = run(pair, arguments);
        CHECK(r.code == 2 && has(r.text, "Usage: repcache-pair --store ENDPOINT report|serve-alone"));
    }
    {
        const Ran r = run(pair, L"");
        CHECK(r.code == 2 && has(r.text, "repcache-pair --check DIRECTORY") && has(r.text, "repcache-pair --store ENDPOINT") &&
              !has(r.text, "--owner"));
    }
    for (const std::wstring& nowhere : {store, std::wstring(L"--store x"), L"--store \"" + ro::wide(self) + L"\""}) {
        const Ran r = run(pair, nowhere + L" serve-alone");
        CHECK(r.code == 3 && has(r.text, "cannot be reached") && !has(r.text, "not known"));
    }

    // Another process has the pipe's name: the stores run all the same.
    HANDLE taken = CreateNamedPipeW(ro::wide(endpoint).c_str(), PIPE_ACCESS_DUPLEX, 0, 1, 256, 256, 0, nullptr);
    CHECK(taken != INVALID_HANDLE_VALUE);
    ro_win w{};
    CHECK(ro_win_open(&w) && ro_win_settings(&w, bytes.data(), bytes.size(), 1000, pair.c_str()));
    CHECK(ro_win_launch(&w, say, &said) && ro_win_watch(&w, say, &said));
    const ro::Page* page = page_of(w);
    CHECK(wait_for([&] { return lives(page) && page->slot[0].state.load() == 1; }));

    const auto* view = reinterpret_cast<const ro::Page*>(ro_win_view(w.name));   // as a worker sees it
    CHECK(view && view->slot[0].state.load() == 1 && !ro::admits(view, ro::need(view, "s", false), ro::mono_ms()));
    DWORD old = 0;
    CHECK(!VirtualProtect(const_cast<ro::Page*>(view), sizeof(ro::Page), PAGE_READWRITE, &old));
    CHECK(!ro_win_view("Local\\repcache-page-none"));
    CHECK(wait_for([&] { return said.all == 2; }) && !said.errors);              // the server's log says that the endpoint is missing
    CHECK(CloseHandle(taken));
    CHECK(wait_for([&] { return WaitNamedPipeW(ro::wide(endpoint).c_str(), 1) && !page->wants_endpoint.load(); }));   // the pipe is there first

    for (HANDLE h : {w.mapping, w.launch, w.owner, w.stop}) {
        DWORD flags = 0;
        CHECK(GetHandleInformation(h, &flags) && !(flags & HANDLE_FLAG_INHERIT));
    }
    {   // the operator command
        Ran r = run(pair, store + L" report");
        CHECK(r.code == 0 && has(r.text, "owner pid=") && has(r.text, " epoch=1 ") && has(r.text, "store name=s state=joining") &&
              !has(r.text, "end\n"));
        r = run(pair, store + L" serve-alone");
        CHECK(r.code == 0 && has(r.text, "ok") && ro::admits(view, ro::need(view, "s", false), ro::mono_ms()));
        CHECK(has(run(pair, store + L" report").text, "store name=s state=serving cause=by_operator"));
    }

    const uint32_t first = page->pid.load();                                     // a configuration reload
    ro_win_unwatch(&w);
    CHECK(lives(page) && WaitForSingleObject(w.owner, 0) == WAIT_TIMEOUT);
    CHECK(ro_win_watch(&w, say, &said) && page->pid.load() == first && !said.errors);
    CHECK(ro::admits(view, ro::need(view, "s", false), ro::mono_ms()));

    CHECK(TerminateProcess(w.owner, 99));                                        // a crash
    CHECK(wait_for([&] { return page->epoch.load() == 2 && lives(page); }) && page->pid.load() != first);
    CHECK(said.errors == 1 && !ro::admits(view, ro::need(view, "s", false), ro::mono_ms()));
    for (uint32_t epoch : {3u, 4u}) {                                            // the second of these dies in its wait
        const uint64_t killed = ro::mono_ms();
        CHECK(TerminateProcess(w.owner, 99));
        CHECK(wait_for([&] { return page->epoch.load() == epoch; }));
        CHECK(ro::mono_ms() - killed < 1000);                                    // the next one starts at once, and waits itself
        Sleep(300);                                                              // launched, and waiting
    }
    ro_win_unwatch(&w);
    CHECK(w.delay == 4000 && w.early == 3 && !lives(page));
    CHECK(ro_win_watch(&w, say, &said) && wait_for([&] { return lives(page); }));

    ro_win_unwatch(&w);                                                          // one that ends while nobody watches
    CHECK(TerminateProcess(w.owner, 99) && WaitForSingleObject(w.owner, 5000) == WAIT_OBJECT_0);
    CHECK(!_putenv_s("REPCACHE_STAND_IN_STEADY_MS", "1"));
    CHECK(ro_win_watch(&w, say, &said));                                         // it ran long enough, so the count starts again
    CHECK(wait_for([&] { return page->epoch.load() == 5 && lives(page); }));
    ro_win_unwatch(&w);
    CHECK(w.early == 0 && w.delay == 0 && said.errors == 4);
    CHECK(!_putenv_s("REPCACHE_STAND_IN_STEADY_MS", ""));

    CHECK(ro_win_watch(&w, say, &said));                                         // one that shows no life
    CHECK(run(pair, store + L" serve-alone").code == 0 && ro::admits(view, ro::need(view, "s", false), ro::mono_ms()));
    std::ofstream(control) << "1 hang\n";
    const uint64_t hung = ro::mono_ms();
    CHECK(wait_for([&] { return !ro::admits(view, ro::need(view, "s", false), ro::mono_ms()); }, 6000));
    CHECK(wait_for([&] { return page->epoch.load() == 6 && lives(page); }, 90000) && ro::mono_ms() - hung >= 39000);
    CHECK(said.errors == 6);                                                     // "shows no life" and "ended with code 7"

    LoadLibraryW(L"ucrtbase.dll");                                               // a server has it; a debug build of this test may not
    CHECK(ro_win_setenv("RO_WINDOWS_TEST", "x") && ro_win_setenv("RO_WINDOWS_TEST", ""));

    HANDLE last = nullptr;
    CHECK(DuplicateHandle(GetCurrentProcess(), w.owner, GetCurrentProcess(), &last, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0));
    ro_win_close(&w);
    DWORD code = 99;
    CHECK(WaitForSingleObject(last, 0) == WAIT_OBJECT_0 && GetExitCodeProcess(last, &code) && code == 0);
    CHECK(!w.page && !w.owner && !w.encoded && !w.thread && !w.wake && !w.mapping && !w.launch && !w.stop);
    CHECK(!lives(view));
    CloseHandle(last);

    {   // who has the pipe matters: one an administrator did not make is told nothing
        HANDLE fake = foreign_pipe(plain, own_sid());
        const std::wstring there = L"--store " + ro::wide(plain);
        Ran r = run(pair, there + L" serve-alone");
        CHECK(r.code == 3 && has(r.text, "cannot be reached"));
        CHECK(has(r.text, "served by another account"));
        ConnectNamedPipe(fake, nullptr);
        char got[256];
        DWORD n = 0;
        CHECK(!ReadFile(fake, got, sizeof got, &n, nullptr) && !n);
        CloseHandle(fake);
        // One that never answers: the command ends in time and says what is not known.
        fake = foreign_pipe(plain, "BA");
        std::string line;
        std::thread reader([&] {
            char text[256];
            DWORD size = 0;
            if (!ConnectNamedPipe(fake, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) return;
            if (ReadFile(fake, text, sizeof text, &size, nullptr)) line.assign(text, size);
        });
        const uint64_t begin = ro::mono_ms();
        r = run(pair, there + L" serve-alone");
        const uint64_t end = ro::mono_ms();
        reader.join();
        CloseHandle(fake);
        CHECK(r.code == 3 && has(r.text, "the answer is not complete") && has(r.text, "It is not known whether"));
        CHECK(end - begin >= 4500 && end - begin < 9000);
        CHECK(line.size() > 13 && line.compare(0, 12, "serve-alone ") == 0 && line.back() == '\n');
        const uint64_t until = std::stoull(line.substr(12));
        CHECK(until >= begin + 5000 && until <= end + 100);
    }
    {   // the server's parent is killed: its owner leaves
        const std::string prefix = std::string(temp) + "ro_windows_" + id, tell = prefix + ".page";
        std::string command = "\"" + std::string(self) + "\" parent \"" + pair + "\" \"" + prefix + "\" " + plain + " \"" + tell + "\"";
        STARTUPINFOA si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi{};
        CHECK(CreateProcessA(self, &command[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
        std::string name;
        CHECK(wait_for([&] { std::ifstream in(tell); return static_cast<bool>(std::getline(in, name)) && !in.eof(); }));
        const auto* theirs = reinterpret_cast<const ro::Page*>(ro_win_view(name.c_str()));
        CHECK(theirs && lives(theirs));
        HANDLE orphan = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, theirs->pid.load());
        CHECK(orphan && WaitForSingleObject(orphan, 0) == WAIT_TIMEOUT);
        CHECK(TerminateProcess(pi.hProcess, 1) && WaitForSingleObject(orphan, 5000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(orphan, &code) && code == 0 && !lives(theirs));
        for (HANDLE h : {pi.hProcess, pi.hThread, orphan}) CloseHandle(h);
        DeleteFileA(tell.c_str());
        CHECK(has(take_log(ro::wide(prefix)), "event=owner_leave epoch=1"));
    }

    ro_win none{};                                                               // an executable that is not there
    CHECK(ro_win_open(&none) && !ro_win_launch(&none, say, &said));              // nor any settings yet
    CHECK(!ro_win_settings(&none, bytes.data(), bytes.size(), 1000, "\xff") && !none.encoded);
    CHECK(!ro_win_settings(&none, "x", 1, 1000, pair.c_str()) && !none.encoded);
    CHECK(ro_win_settings(&none, bytes.data(), bytes.size(), 1000, nullptr));    // beside this program
    CHECK(std::wcsstr(none.helper, L"\\repcache-pair.exe"));
    CHECK(ro_win_settings(&none, bytes.data(), bytes.size(), 1000, "C:\\no\\such.exe"));
    said.errors = 0;
    CHECK(!ro_win_launch(&none, say, &said) && said.errors == 1 && !none.owner);
    CHECK(!ro_win_launch(&none, say, &said) && said.errors == 1);                // said once
    CHECK(ro_win_settings(&none, bytes.data(), bytes.size(), 1000, "C:/no/such.exe") && !std::wcscmp(none.helper, L"C:\\no\\such.exe"));
    CHECK(!ro_win_launch(&none, say, &said) && said.errors == 2 && !ro_win_lives(&none, say, &said));   // and again with new settings
    // One that ended while no supervisor ran, as during a reload of the server.
    CHECK(ro_win_settings(&none, bytes.data(), bytes.size(), 1000, pair.c_str()) && ro_win_launch(&none, say, &said));
    CHECK(wait_for([&] { return lives(page_of(none)); }) && ro_win_lives(&none, say, &said) && said.errors == 2);
    CHECK(TerminateProcess(none.owner, 99) && WaitForSingleObject(none.owner, 5000) == WAIT_OBJECT_0);
    CHECK(!ro_win_lives(&none, say, &said) && !none.owner && !lives(page_of(none)) && none.early == 1 && said.errors == 3);
    CHECK(!ro_win_lives(&none, say, &said) && said.errors == 3);                 // said once
    ro_win_forget(&none);                                                        // nobody wants one any more
    CHECK(!none.encoded && !ro_win_launch(&none, say, &said) && !none.owner && said.errors == 3);
    none.early = 0;
    // One of another version, which the parent says, and starts it again only after a pause.
    CHECK(ro_win_settings(&none, bytes.data(), bytes.size(), 1000, self));
    CHECK(ro_win_launch(&none, say, &said) && ro_win_watch(&none, say, &said) && !said.versions);
    const uint64_t begin = ro::mono_ms();
    CHECK(wait_for([&] { return said.versions == 4; }, 30000) && ro::mono_ms() - begin >= 3000);   // at once, then after 1 s and 2 s
    ro_win_unwatch(&none);
    CHECK(none.early == 4 && none.delay == 4000 && !none.owner);
    // One that the system could not run, as when a library is missing, cannot
    // have waited either.
    CHECK(!_putenv_s("RO_WINDOWS_OWNER_EXIT", "3221225781"));                    // 0xC0000135
    none.early = 0;
    said.errors = 0;
    CHECK(ro_win_launch(&none, say, &said) && ro_win_watch(&none, say, &said));
    const uint64_t unloadable = ro::mono_ms();
    CHECK(wait_for([&] { return said.errors == 4; }, 30000) && ro::mono_ms() - unloadable >= 3000);
    ro_win_unwatch(&none);
    CHECK(none.early == 4 && none.delay == 4000 && !none.owner);
    CHECK(!_putenv_s("RO_WINDOWS_OWNER_EXIT", ""));
    // One that ends by itself at once, here with the code of one that could not
    // read what it was handed, is started again at once twice. After the third
    // such end in a row the parent waits for the last delay to be over.
    CHECK(!_putenv_s("RO_WINDOWS_OWNER_EXIT", "3"));
    none.early = none.quick = 0;
    said.errors = 0;
    const uint64_t quick = ro::mono_ms();
    CHECK(ro_win_launch(&none, say, &said) && ro_win_watch(&none, say, &said));
    CHECK(wait_for([&] { return said.errors >= 3; }) && ro::mono_ms() - quick < 1500);
    CHECK(wait_for([&] { return said.errors >= 4; }) && ro::mono_ms() - quick >= 2000);
    ro_win_unwatch(&none);
    CHECK(said.errors == 4 && said.unread == 4 && none.quick == 4 && none.early == 4 && none.delay == 4000 && !none.owner);
    // One that lives past 1 s begins that count again, so the next one is started at once.
    CHECK(!_putenv_s("RO_WINDOWS_OWNER_LIFE_MS", "1500"));
    CHECK(ro_win_watch(&none, say, &said) && wait_for([&] { return said.errors >= 5; }));
    const uint64_t lived = ro::mono_ms();
    CHECK(wait_for([&] { return said.errors >= 6; }) && ro::mono_ms() - lived < 4000);
    ro_win_unwatch(&none);
    CHECK(none.quick == 0);
    CHECK(!_putenv_s("RO_WINDOWS_OWNER_LIFE_MS", "") && !_putenv_s("RO_WINDOWS_OWNER_EXIT", ""));
    ro_win_close(&none);

    const std::string text = take_log(ro::wide(log));
    CHECK(has(text, "event=owner_start epoch=1 ") && has(text, "event=endpoint_failed") && has(text, "event=endpoint_open"));
    CHECK(has(text, "event=endpoint_failed operator_command=refuses_pipe_of_other_account"));
    CHECK(has(text, ("event=operator request=serve-alone caller=sid:" + own_sid() + " allowed=1").c_str()));
    CHECK(has(text, "event=owner_leave epoch=6"));
    RemoveDirectoryW(dir.c_str());
    DeleteFileA(control.c_str());
    DeleteFileA((control + ".reply").c_str());
    return 0;
}
