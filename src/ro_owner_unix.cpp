// SPDX-License-Identifier: Apache-2.0
// The forked child's side of the owner on Linux and macOS, and the operator's
// endpoint there. The child is a copy of the server's parent process. It runs
// no other program, so it gives up everything it does not need itself, and it
// looks up no name: the parent did that before the fork.
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>

#include "ro_host.h"
#include "ro_owner.hpp"

namespace ro {
namespace {
constexpr int waiting = 8;                 // callers in the endpoint's queue
#ifdef MSG_NOSIGNAL
constexpr int no_wait = MSG_DONTWAIT | MSG_NOSIGNAL;
#else                                      // both the server and the owner ignore the signal
constexpr int no_wait = MSG_DONTWAIT;
#endif
bool caller_uid(int fd, uid_t& uid) {
#ifdef __linux__
    ucred c{};
    socklen_t size = sizeof c;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &size)) return false;
    uid = c.uid;
    return true;
#else
    gid_t gid = 0;
    return getpeereid(fd, &uid, &gid) == 0;
#endif
}

// Whether whoever sent a request still waits for its answer. One that closed
// only its sending side counts as gone: not every system tells the two apart.
bool waits(int fd) {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL))) return false;
    char more[256];
    for (int i = 0; i < 16; ++i) {         // what else was sent hides the end
        const ssize_t n = recv(fd, more, sizeof more, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
    }
    return false;
}
// Whether the socket at this path has nobody behind it. Only a refusal says
// so: a queue that is full, a socket of another kind or one this account may
// not use belongs to somebody. Does not wait. On systems other than Linux a
// full queue refuses, too, and cannot be told from a socket left behind.
bool left_behind(const sockaddr_un& a) {
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    const bool refused = !fcntl(fd, F_SETFL, O_NONBLOCK) &&
                         connect(fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) && errno == ECONNREFUSED;
    close(fd);
    return refused;
}

// The operator's socket. Its file mode lets only the operator's account
// connect, and each caller's account is asked of the system again, in case
// somebody changes that mode.
class UnixEndpoint : public Endpoint {
public:
    explicit UnixEndpoint(const HostConfig& c) : allowed_(c.operator_uid) {
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        if (c.endpoint.empty() || c.endpoint[0] != '/' || c.endpoint.size() >= sizeof a.sun_path)
            throw std::runtime_error("endpoint path is not usable");
        std::memcpy(a.sun_path, c.endpoint.data(), c.endpoint.size());
        // Nobody else may be able to put something at the path between the
        // steps below.
        const std::string dir = c.endpoint.substr(0, std::max<size_t>(c.endpoint.rfind('/'), 1));
        struct stat st{};
        if (stat(dir.c_str(), &st)) throw std::runtime_error("endpoint cannot be opened");
        if ((st.st_uid != 0 && st.st_uid != geteuid()) || (st.st_mode & 022))
            throw std::runtime_error("endpoint directory can be changed by others");
        if (lstat(a.sun_path, &st) == 0 && (!S_ISSOCK(st.st_mode) || !left_behind(a) || unlink(a.sun_path)))
            throw std::runtime_error("endpoint path is taken");
        fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        const mode_t before = umask(0177);
        const bool bound = fd_ >= 0 && !bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        umask(before);
        // Not blocking, because a caller can be gone again before it is accepted.
        if (!bound || fcntl(fd_, F_SETFL, O_NONBLOCK) || listen(fd_, waiting) ||
            (geteuid() == 0 && lchown(a.sun_path, allowed_, static_cast<gid_t>(-1)))) {
            if (fd_ >= 0) close(fd_);
            throw std::runtime_error("endpoint cannot be opened");
        }
    }
    UnixEndpoint(int opened, uid_t allowed) : allowed_(allowed), fd_(opened) {}
    ~UnixEndpoint() override { stop(); }
    int socket_fd() const { return fd_; }
    int release() {                        // it is the caller's from now on
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }
    void serve(Control c) override {
        thread_ = std::thread([this, c = std::move(c)] {
            while (!done_) {
                pollfd p{fd_, POLLIN, 0};
                if (::poll(&p, 1, 100) <= 0) continue;
                const int one = accept(fd_, nullptr, nullptr);
                if (one < 0) {             // no descriptor left, perhaps; do not spin
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
                holds(one);
                // A lack of memory costs this caller its answer, not the stores.
                try { talk(one, c); } catch (...) {}
                holds(-1);
                close(one);
            }
        });
    }
    void stop() override {
        done_ = true;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (caller_ >= 0) shutdown(caller_, SHUT_RDWR);      // ends a wait for a slow caller now
        }
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
    }

private:
    void holds(int fd) {
        std::lock_guard<std::mutex> guard(mutex_);
        caller_ = fd;
    }
    bool ready(int fd, short what, uint64_t until) {
        while (!done_) {
            const uint64_t now = mono_ms();
            if (now >= until) return false;
            pollfd p{fd, what, 0};
            const int n = ::poll(&p, 1, static_cast<int>(until - now));
            if (n > 0) return !done_;
            if (n == 0 || errno != EINTR) return false;
        }
        return false;
    }
    // One line of at most 64 bytes: two seconds to send it and four for
    // everything, however the caller spreads them.
    void talk(int fd, const Control& c) {
        const uint64_t start = mono_ms();
        uid_t uid = 0;
        if (fcntl(fd, F_SETFL, O_NONBLOCK) || !caller_uid(fd, uid)) return;
        char line[64];
        size_t have = 0;
        const char* end = nullptr;
        while (!end && have < sizeof line && ready(fd, POLLIN, start + 2000)) {
            const ssize_t n = recv(fd, line + have, sizeof line - have, 0);
            if (n > 0) {
                have += static_cast<size_t>(n);
                end = static_cast<const char*>(std::memchr(line, '\n', have));
            } else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
                break;
            }
        }
        if (!have || done_) return;
        // A line without its end may be part of another, so it is no request.
        const std::string request = end ? std::string(line, static_cast<size_t>(end - line)) : std::string();
        const std::string out = answer(request, "uid:" + std::to_string(uid), uid == allowed_, c,
                                       [fd] { return waits(fd); });
        for (size_t at = 0; at < out.size() && ready(fd, POLLOUT, start + 4000);) {
            const ssize_t n = send(fd, out.data() + at, out.size() - at, 0);
            if (n > 0) at += static_cast<size_t>(n);
            else if (n == 0 || (errno != EAGAIN && errno != EINTR)) return;
        }
    }
    const uid_t allowed_;
    int fd_ = -1, caller_ = -1;
    std::mutex mutex_;                     // of caller_
    std::atomic<bool> done_{false};
    std::thread thread_;
};
}  // namespace

std::unique_ptr<Endpoint> open_endpoint(const HostConfig& c) { return std::make_unique<UnixEndpoint>(c); }

// The sender's own descriptor has to stay open until the endpoint was taken:
// macOS shuts down a socket that only a message holds as soon as any local
// socket of the machine goes.
int give_endpoint(const HostConfig& c, int to) {
    UnixEndpoint opened(c);
    const int fd = opened.socket_fd();
    char byte = 0;
    iovec text{&byte, 1};
    alignas(cmsghdr) unsigned char space[CMSG_SPACE(sizeof fd)] = {};
    msghdr m{};
    m.msg_iov = &text;
    m.msg_iovlen = 1;
    m.msg_control = space;
    m.msg_controllen = sizeof space;
    cmsghdr* h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof fd);
    std::memcpy(CMSG_DATA(h), &fd, sizeof fd);
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || sendmsg(to, &m, no_wait) != 1) return -1;
    return opened.release();
}
bool endpoint_taken(int to) {
    char bytes[64];
    bool taken = false;
    while (recv(to, bytes, sizeof bytes, MSG_DONTWAIT) > 0) taken = true;
    return taken;
}
// Another module's daemon, forked by the parent, can hold its end of the pair,
// too. So only a socket with the configured path is taken, which needs the
// right to write there. Whose requests are carried out does not depend on it:
// each caller's account is asked for.
//
// macOS cannot tell whether a socket listens. To listen again changes nothing
// for one that does, and fails for one without a path and one of another kind.
// A connection has the path, too, and some Linux kernels report no error for it.
std::unique_ptr<Endpoint> take_endpoint(const HostConfig& c, int from) {
    int fd = -1;
    char byte = 0;
    iovec text{&byte, 1};
    alignas(cmsghdr) unsigned char space[CMSG_SPACE(sizeof fd)] = {};
    msghdr m{};
    m.msg_iov = &text;
    m.msg_iovlen = 1;
    m.msg_control = space;
    m.msg_controllen = CMSG_LEN(sizeof fd);    // room for one
    if (recvmsg(from, &m, MSG_DONTWAIT) <= 0) return nullptr;
    // Whatever becomes of it, it is not on its way any more. When this cannot
    // be sent, the parent keeps its descriptor until this owner ends.
    (void)send(from, &byte, 1, no_wait);
    const cmsghdr* h = CMSG_FIRSTHDR(&m);
    if (!h || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS || h->cmsg_len != CMSG_LEN(sizeof fd)) return nullptr;
    std::memcpy(&fd, CMSG_DATA(h), sizeof fd);
    auto taken = std::make_unique<UnixEndpoint>(fd, c.operator_uid);
    sockaddr_un a{};
    socklen_t size = sizeof a;
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &size) || a.sun_family != AF_UNIX ||
        std::string(a.sun_path, strnlen(a.sun_path, sizeof a.sun_path)) != c.endpoint ||
        fcntl(fd, F_SETFL, O_NONBLOCK) || listen(fd, waiting))
        return nullptr;
    size = sizeof a;
    if (!getpeername(fd, reinterpret_cast<sockaddr*>(&a), &size)) return nullptr;
    return taken;
}

namespace {
std::atomic<bool> told{false};             // to leave, by a signal
static_assert(std::atomic<bool>::is_always_lock_free, "a signal handler sets it");
void on_signal(int) { told = true; }

void close_others(int kept) {
    try {
        if (DIR* d = opendir("/dev/fd")) {
            std::vector<int> open;
            open.reserve(1024);
            while (const dirent* e = readdir(d)) open.push_back(std::atoi(e->d_name));
            closedir(d);
            for (int fd : open)
                if (fd > 2 && fd != kept) close(fd);
            return;
        }
    } catch (...) {}
    for (int fd = 3; fd < 65536; ++fd)
        if (fd != kept) close(fd);
}
// Fixed texts only. The server's error log is descriptor 2 until the end of
// the start. Nothing here allocates, because it also reports a lack of memory.
void say(const char* text) {
    char line[256] = "repcache: store owner: ";
    std::strncat(line, text, sizeof line - std::strlen(line) - 2);
    std::strcat(line, "\n");
    if (write(2, line, std::strlen(line)) < 0) return;
}
[[noreturn]] void fail(const char* text) {
    say(text);
    _exit(5);
}
// The parent's memory came along with the fork, keys included, so no core file
// and no reading by another process of the same account.
bool not_dumpable() {
    const rlimit off{0, 0};
    bool done = !setrlimit(RLIMIT_CORE, &off);
#ifdef __linux__
    done = !prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) && done;
#endif
    return done;
}
// Root only for as long as the endpoint and the channel need it.
void change_account(const HostConfig& c) {
    constexpr uint32_t unset = UINT32_MAX;
    if (c.uid == 0 || c.gid == 0) fail("the settings would leave the owner running as root");
    if (c.uid == unset || c.gid == unset) fail("the settings give the owner no account");
    if (geteuid() == 0) {
        const std::vector<gid_t> groups(c.groups.begin(), c.groups.end());
        if (setgroups(static_cast<int>(groups.size()), groups.empty() ? nullptr : groups.data()) ||
            setgid(c.gid) || setuid(c.uid))
            fail("the account cannot be changed");
        if (setuid(0) == 0) fail("the account can be changed back");
    }
    if (geteuid() != c.uid || getuid() != c.uid || getegid() != c.gid || getgid() != c.gid)
        fail("the account is not the configured one");
}
}  // namespace
}  // namespace ro

extern "C" int ro_endpoint_give(const char* encoded, size_t length, int handover) {
    try {
        ro::HostConfig config;
        if (ro::decode({encoded, length}, config)) return ro::give_endpoint(config, handover);
    } catch (...) {}
    return -1;
}
extern "C" int ro_endpoint_taken(int handover) { return ro::endpoint_taken(handover); }
extern "C" void ro_owner_main(const char* encoded, size_t length, ro_page* shared, uint32_t epoch, uint32_t delay_ms, long parent,
                              int handover) {
    using namespace ro;
    // The server's own handlers came along with the fork and would only set
    // the parent's flags.
    struct sigaction act{};
    sigemptyset(&act.sa_mask);
    act.sa_handler = SIG_DFL;
    for (int s : {SIGCHLD, SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL}) sigaction(s, &act, nullptr);
    act.sa_handler = SIG_IGN;
    for (int s : {SIGPIPE, SIGUSR1, SIGUSR2, SIGWINCH}) sigaction(s, &act, nullptr);
    act.sa_handler = on_signal;
    for (int s : {SIGTERM, SIGHUP, SIGINT}) sigaction(s, &act, nullptr);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, nullptr);
    setpgid(0, 0);   // some MPMs signal their whole group
    umask(0077);
    not_dumpable();  // for the wait, too; what counts is asked again below
    try {
        HostConfig config;
        bool readable = false;
        try { readable = decode({encoded, length}, config); } catch (...) {}
        close_others(handover);
        const auto gone = [parent] { return told || getppid() != static_cast<pid_t>(parent); };
        const auto leave = [gone](unsigned ms) {
            for (unsigned waited = 0; !gone() && waited < ms; waited += 50)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            return gone();
        };
        // Everything that can fail comes after the wait, so an owner that
        // cannot start is not started again without a pause.
        if (delay_ms && leave(delay_ms)) _exit(0);
        if (!readable) fail("the settings cannot be read");

        // After a change of account the endpoint's directory is out of reach,
        // and only the parent can open an endpoint that is free later.
        const bool root = geteuid() == 0;
        std::unique_ptr<Endpoint> endpoint;
        try {
            endpoint = open_endpoint(config);
        } catch (const std::runtime_error& e) {
            say(e.what());
        } catch (...) {
            say("endpoint cannot be opened");
        }
        if (!endpoint)
            say(root && handover < 0 ? "running without the operator command until the server is restarted"
                                     : "running without the operator command, trying again");
        std::unique_ptr<Channel> channel = make_channel(config);
        if (channel) channel->bind();
        change_account(config);
        // Again, because a change of account can take it back.
        if (!not_dumpable()) fail("the process cannot be protected from a dump");
        const int null = open("/dev/null", O_RDWR);
        if (null < 0) fail("no null device");
        for (int fd : {0, 1, 2})
            if (dup2(null, fd) < 0) fail("the error log cannot be let go");
        if (null > 2) close(null);

        // Ends the process when the leave takes too long, or cannot begin
        // because the main thread is stuck.
        const uint64_t longest = 2 * uint64_t{config.node.spec.timing.peer_wait} + 700;
        std::thread([gone, longest] {
            while (!gone()) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            std::this_thread::sleep_for(std::chrono::milliseconds(longest));
            _exit(6);
        }).detach();

        Life life;
        life.epoch = epoch;
        life.leave = leave;
        Page& page = *reinterpret_cast<Page*>(shared);
        if (!root) {
            life.reopen = [&config] { return open_endpoint(config); };
        } else if (handover >= 0) {
            life.reopen = [&config, &page, handover] {
                std::unique_ptr<Endpoint> sent = take_endpoint(config, handover);
                page.wants_endpoint.store(!sent);
                return sent;
            };
        }
        run(config, page, std::move(endpoint), channel.get(), life);
    } catch (const std::system_error&) {   // its text can hold a path
        fail("a system call failed");
    } catch (const std::runtime_error& e) {
        fail(e.what());
    } catch (...) {
        fail("internal");
    }
    _exit(0);   // no exit handlers and no pool cleanups of the parent's
}
