// SPDX-License-Identifier: Apache-2.0
// The operator's pipe without a server: who may use it, a name somebody else
// has, and callers that try to hold it. Needs an elevated administrator or the
// system account, as the endpoint does.
#include <cstdio>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <cstring>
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
// A pipe that another process serves, made by the account given, until it is ended.
int serve_other(const char* name, const char* owner) {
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
        // This account without its rights, in a process of its own.
        alignas(SID) char admins[SECURITY_MAX_SID_SIZE], system[SECURITY_MAX_SID_SIZE];
        DWORD a = sizeof admins, s = sizeof system;
        CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &a) &&
              CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &s));
        SID_AND_ATTRIBUTES without[2] = {{admins, 0}, {system, 0}};
        Token plain;
        CHECK(CreateRestrictedToken(token.h, DISABLE_MAX_PRIVILEGE, 2, without, 0, nullptr, 0, nullptr, &plain.h));
        char self[MAX_PATH];
        CHECK(GetModuleFileNameA(nullptr, self, sizeof self));
        const std::string name = c.endpoint + "_other";
        std::string command = "\"" + std::string(self) + "\" serve " + name + " " + me.substr(4);
        STARTUPINFOA si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi{};
        CHECK(CreateProcessAsUserA(plain.h, self, &command[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
        for (const uint64_t until = ro::mono_ms() + 10000; !WaitNamedPipeA(name.c_str(), 1); rest(10)) {
            // A child that ended says why: 10000 + the error of its security descriptor, 20000 + that of its pipe.
            DWORD code = 0;
            if (WaitForSingleObject(pi.hProcess, 0) != WAIT_TIMEOUT && GetExitCodeProcess(pi.hProcess, &code))
                std::fprintf(stderr, "the restricted child ended with %lu\n", static_cast<unsigned long>(code));
            CHECK(ro::mono_ms() < until && WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT);
        }
        {
            Caller there(name);
            CHECK(!ro::served_by_trusted(there.h, other));                         // for another account it is a stranger's
            CHECK(ro::served_by_trusted(there.h, mine));
            CHECK(!ro::served_by_trusted(GetCurrentProcess(), mine));             // nor is anything but a pipe believed
        }
        CHECK(TerminateProcess(pi.hProcess, 0));
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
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
