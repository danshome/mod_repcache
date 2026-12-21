// SPDX-License-Identifier: Apache-2.0
// The forked child's side of the owner on Linux and macOS. The child is a copy
// of the server's parent process. It runs no other program, so it gives up
// everything it does not need itself, and it looks up no name: the parent did
// that before the fork.
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>

#include "ro_host.h"
#include "ro_owner.hpp"

namespace ro {
std::unique_ptr<Endpoint> open_endpoint(const HostConfig&) {
    throw std::runtime_error("there is no operator endpoint on this system yet");
}

namespace {
std::atomic<bool> told{false};             // to leave, by a signal
static_assert(std::atomic<bool>::is_always_lock_free, "a signal handler sets it");
void on_signal(int) { told = true; }

void close_others() {
    try {
        if (DIR* d = opendir("/dev/fd")) {
            std::vector<int> open;
            open.reserve(1024);
            while (const dirent* e = readdir(d)) open.push_back(std::atoi(e->d_name));
            closedir(d);
            for (int fd : open)
                if (fd > 2) close(fd);
            return;
        }
    } catch (...) {}
    for (int fd = 3; fd < 65536; ++fd) close(fd);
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

extern "C" void ro_owner_main(const char* encoded, size_t length, ro_page* shared, uint32_t epoch, uint32_t delay_ms, long parent) {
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
        close_others();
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

        std::unique_ptr<Endpoint> endpoint;
        try {
            endpoint = open_endpoint(config);
        } catch (const std::runtime_error& e) {
            say(e.what());
        }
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
        run(config, *reinterpret_cast<Page*>(shared), std::move(endpoint), channel.get(), life);
    } catch (const std::system_error&) {   // its text can hold a path
        fail("a system call failed");
    } catch (const std::runtime_error& e) {
        fail(e.what());
    } catch (...) {
        fail("internal");
    }
    _exit(0);   // no exit handlers and no pool cleanups of the parent's
}
