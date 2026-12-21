// SPDX-License-Identifier: Apache-2.0
// repcache-pair --store ENDPOINT report|serve-alone
// Asks the owner of this machine's stores through its local endpoint.
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

int admin_main(int argc, char** argv);

namespace {
using Clock = std::chrono::steady_clock;
constexpr const char* last_line = "\nend\n";
constexpr size_t longest_answer = 4 << 20;

bool complete(const std::string& s) {
    const size_t n = std::strlen(last_line);
    return s.size() >= n && !s.compare(s.size() - n, n, last_line);
}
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
// The owner's mono_ms(): this clock is the same in every process here. The
// request says by it how long this command waits, and the owner carries out
// nothing that it gets to later.
std::string until(Clock::time_point end) {
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(end.time_since_epoch()).count() + 1);
}
// False when the owner did not take the whole request, and then nothing is
// carried out. The answer is whatever came before the end of the time, so the
// caller asks whether it is complete.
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
    signal(SIGPIPE, SIG_IGN);
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    std::string out;
    bool asked = false;
    if (std::strlen(argv[2]) < sizeof to.sun_path) {
        std::strcpy(to.sun_path, argv[2]);
        const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        asked = fd >= 0 && exchange(fd, to, argv[3], out);
        if (fd >= 0) close(fd);
    }
    if (!asked) {
        std::fputs("the store owner cannot be reached with this account\n", stderr);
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
