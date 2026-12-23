// SPDX-License-Identifier: Apache-2.0
// repcache-pair --store ENDPOINT report|serve-alone
// Asks the owner of this machine's stores through its local endpoint.
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <shellapi.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#include "ro_owner.hpp"
#endif

int admin_main(int argc, char** argv);

namespace {
using Clock = std::chrono::steady_clock;
constexpr const char* last_line = "\nend\n";
constexpr size_t longest_answer = 4 << 20;

bool complete(const std::string& s) {
    const size_t n = std::strlen(last_line);
    return s.size() >= n && !s.compare(s.size() - n, n, last_line);
}
// The owner's mono_ms(): this clock is the same in every process here. The
// request says by it how long this command waits, and the owner carries out
// nothing that it gets to later.
std::string until(Clock::time_point end) {
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(end.time_since_epoch()).count() + 1);
}
// On each platform exchange is false, and ask is not yes, when the owner did
// not take the whole request, and then nothing is carried out. The answer is
// whatever came before the end of the time, so the caller asks whether it is
// complete. Foreign: a pipe that is not the owner's, which got nothing.
enum class Asked { yes, unreachable, foreign };
#ifdef _WIN32
// A pipe of this name that somebody else made first must not get an
// instruction or be believed. Its owner, which its maker sets, and the
// account of the process that serves it are both looked at.
bool made_by_an_administrator(HANDLE pipe) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetFileType(pipe) != FILE_TYPE_PIPE ||
        GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd))
        return false;
    const bool ok = owner && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || IsWellKnownSid(owner, WinLocalSystemSid));
    LocalFree(sd);
    return ok;
}
bool served_by_trusted(HANDLE pipe) {
    HANDLE token = nullptr;
    alignas(TOKEN_USER) char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    const bool known = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
                       GetTokenInformation(token, TokenUser, user, sizeof user, &size);
    if (token) CloseHandle(token);
    return ro::served_by_trusted(pipe, known ? reinterpret_cast<TOKEN_USER*>(user)->User.Sid : nullptr);
}
// The owner's pipe has room for a whole request, so to write one does not
// wait. To read could, so nothing is read before it is there.
bool exchange(HANDLE pipe, const std::string& request, Clock::time_point end, std::string& out) {
    const std::string line = request + " " + until(end) + "\n";
    DWORD n = 0;
    if (!WriteFile(pipe, line.data(), static_cast<DWORD>(line.size()), &n, nullptr) || n != line.size()) return false;
    char buffer[4096];
    while (!complete(out) && out.size() < longest_answer && Clock::now() < end) {
        DWORD there = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &there, nullptr)) break;
        if (!there) {
            Sleep(10);
            continue;
        }
        const size_t room = std::min(sizeof buffer, longest_answer - out.size());
        if (!ReadFile(pipe, buffer, static_cast<DWORD>(std::min<size_t>(room, there)), &n, nullptr)) break;
        out.append(buffer, n);
    }
    return true;
}
Asked ask(const char*, const std::string& request, std::string& out) {
    const auto end = Clock::now() + std::chrono::seconds(5);
    // Taken from the whole command line: the endpoint can hold characters that
    // main's arguments cannot.
    int count = 0;
    wchar_t** words = CommandLineToArgvW(GetCommandLineW(), &count);
    const std::wstring name = words && count == 4 ? words[2] : L"";
    LocalFree(words);
    if (name.compare(0, 9, L"\\\\.\\pipe\\")) return Asked::unreachable;     // never another machine and never a file
    for (;;) {
        // The owner may see who calls and may not act as the caller.
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            const Asked asked = !made_by_an_administrator(pipe) || !served_by_trusted(pipe) ? Asked::foreign
                                : exchange(pipe, request, end, out)                         ? Asked::yes
                                                                                            : Asked::unreachable;
            CloseHandle(pipe);
            return asked;
        }
        // Another caller is served at the moment.
        if (GetLastError() != ERROR_PIPE_BUSY || Clock::now() >= end) return Asked::unreachable;
        Sleep(20);
    }
}
#else
bool ready(int fd, short what, Clock::time_point end) {
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
        if (left <= 0) return false;
        pollfd p{fd, what, 0};
        const int n = poll(&p, 1, static_cast<int>(left));
        if (n > 0) return true;
        if (n == 0 || errno != EINTR) return false;
    }
}
bool exchange(int fd, const sockaddr_un& to, const std::string& request, std::string& out) {
    const auto end = Clock::now() + std::chrono::seconds(5);
    const std::string line = request + " " + until(end) + "\n";
    if (fcntl(fd, F_SETFL, O_NONBLOCK)) return false;
    while (connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof to)) {
        // Too many callers wait at the moment.
        if ((errno != EAGAIN && errno != EINTR) || Clock::now() >= end) return false;
        poll(nullptr, 0, 50);
    }
    for (size_t at = 0; at < line.size();) {
        const ssize_t n = write(fd, line.data() + at, line.size() - at);
        if (n > 0) at += static_cast<size_t>(n);
        else if (n == 0 || (errno != EAGAIN && errno != EINTR) || !ready(fd, POLLOUT, end)) return false;
    }
    char buffer[4096];
    while (!complete(out) && out.size() < longest_answer && ready(fd, POLLIN, end)) {
        const ssize_t n = read(fd, buffer, std::min(sizeof buffer, longest_answer - out.size()));
        if (n > 0) out.append(buffer, static_cast<size_t>(n));
        else if (n == 0 || (errno != EAGAIN && errno != EINTR)) break;
    }
    return true;
}
Asked ask(const char* endpoint, const std::string& request, std::string& out) {
    signal(SIGPIPE, SIG_IGN);
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    if (std::strlen(endpoint) >= sizeof to.sun_path) return Asked::unreachable;
    std::strcpy(to.sun_path, endpoint);
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    const bool asked = fd >= 0 && exchange(fd, to, request, out);
    if (fd >= 0) close(fd);
    return asked ? Asked::yes : Asked::unreachable;
}
#endif
// The request was sent and its answer did not get to whoever asked.
int unanswered(const std::string& request, const char* why) {
    std::fprintf(stderr, "%s\n", why);
    if (request == "serve-alone")
        std::fputs("It is not known whether the stores were told to serve alone. Check with report before any other node is told to "
                   "serve alone.\n", stderr);
    return 3;
}
}  // namespace

// 0 done, 2 usage, 3 not reachable or no whole answer, which leaves the outcome
// of serve-alone open, 4 refused, 5 no node to instruct.
int admin_main(int argc, char** argv) {
    if (argc != 4 || (std::strcmp(argv[3], "report") && std::strcmp(argv[3], "serve-alone"))) {
        std::fputs("Usage: repcache-pair --store ENDPOINT report|serve-alone\n", stderr);
        return 2;
    }
    std::string out;
    const Asked asked = ask(argv[2], argv[3], out);
    if (asked != Asked::yes) {
        std::fputs(asked == Asked::foreign ? "the store owner cannot be reached with this account: the pipe of that name is served by "
                                             "another account, and nothing was sent to it\n"
                                           : "the store owner cannot be reached with this account\n",
                   stderr);
        return 3;
    }
    if (!complete(out)) return unanswered(argv[3], out.size() < longest_answer ? "the answer is not complete" : "the answer is too long");
    out.resize(out.size() - std::strlen(last_line) + 1);
    const int code = out == "refused\n" || out == "unknown request\n" ? 4 : out == "unavailable\n" ? 5 : 0;
    // An owner writes plain text. Whatever else answers must not steer the terminal.
    std::replace_if(out.begin(), out.end(), [](unsigned char c) { return c != '\n' && (c < 32 || c > 126); }, '?');
    if (std::fputs(out.c_str(), stdout) < 0 || std::fflush(stdout)) return unanswered(argv[3], "the answer cannot be written");
    return code;
}
