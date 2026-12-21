// SPDX-License-Identifier: Apache-2.0
// The operator's socket without a server: who may use it, what it refuses to
// open, and callers that try to hold it. Run under the sanitizers.
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#include "ro_owner.hpp"
#include "rs_check.hpp"

#ifdef __linux__
// Not every system tells whether a socket listens. Here none does.
extern "C" int getsockopt(int fd, int level, int name, void* value, socklen_t* size) noexcept {
    if (level == SOL_SOCKET && name == SO_ACCEPTCONN) {
        errno = ENOPROTOOPT;
        return -1;
    }
    return static_cast<int>(syscall(SYS_getsockopt, fd, level, name, value, size));
}
#endif

namespace {
namespace fs = std::filesystem;
void rest(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// What the owner would do with the requests, noted.
struct Owner {
    std::atomic<int> reports{0}, alone{0};
    std::atomic<bool> broken{false};
    std::string text = "owner pid=1\n";
    std::mutex mutex;
    std::string uses;
    ro::Control control() {
        return {[this] {
                    ++reports;
                    if (broken) throw std::runtime_error("no memory");
                    return text;
                },
                [this] { ++alone; return std::string("ok\n"); },
                [this](const std::string& request, const std::string& caller, bool allowed) {
                    std::lock_guard<std::mutex> guard(mutex);
                    uses += request + " " + caller + " " + (allowed ? "1" : "0") + "\n";
                },
                [this](const std::string& request, const std::string& caller) {
                    std::lock_guard<std::mutex> guard(mutex);
                    uses += "expired " + request + " " + caller + "\n";
                },
                {}};
    }
    std::string used() {
        std::lock_guard<std::mutex> guard(mutex);
        return uses;
    }
};
struct Caller {
    explicit Caller(const std::string& path) : fd(socket(AF_UNIX, SOCK_STREAM, 0)) {
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::strncpy(a.sun_path, path.c_str(), sizeof a.sun_path - 1);
        CHECK(fd >= 0 && connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    }
    ~Caller() { close(fd); }
    bool say(const std::string& text) { return send(fd, text.data(), text.size(), 0) == static_cast<ssize_t>(text.size()); }
    std::string rest_of_it() {
        std::string out;
        char buffer[4096];
        for (ssize_t n; (n = recv(fd, buffer, sizeof buffer, 0)) > 0;) out.append(buffer, static_cast<size_t>(n));
        return out;
    }
    int fd;
};
std::string ask(const std::string& path, const std::string& text) {
    Caller c(path);
    CHECK(c.say(text));
    return c.rest_of_it();
}
std::string refusal(const ro::HostConfig& c) {
    try { ro::open_endpoint(c); } catch (const std::runtime_error& e) { return e.what(); }
    return "";
}
}  // namespace

int main() {
    signal(SIGPIPE, SIG_IGN);
    const fs::path dir = fs::temp_directory_path() / ("ro_end_" + std::to_string(getpid()));
    fs::create_directory(dir);
    CHECK(chmod(dir.c_str(), 0755) == 0);
    ro::HostConfig c;
    c.endpoint = (dir / "s").string();
    c.operator_uid = geteuid();
    const std::string me = "uid:" + std::to_string(geteuid());

    {   // one line, one answer
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        struct stat st{};
        CHECK(lstat(c.endpoint.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600 && st.st_uid == geteuid());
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
            CHECK(cut.say("serve-alone") && shutdown(cut.fd, SHUT_WR) == 0);
            CHECK(cut.rest_of_it() == "unknown request\nend\n" && owner.alone == 1);
        }
        {   // nor is nothing at all a use
            const std::string before = owner.used();
            Caller silent(c.endpoint);
            CHECK(shutdown(silent.fd, SHUT_WR) == 0 && silent.rest_of_it().empty() && owner.used() == before);
        }
        owner.broken = true;        // the answer cannot be made; the endpoint and the process stay
        CHECK(ask(c.endpoint, "report\n").empty());
        owner.broken = false;
        CHECK(ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        end->stop();
        end->stop();
        CHECK(fs::is_socket(c.endpoint));
    }
    {   // the socket left behind is replaced; another account is refused although it could connect
        Owner owner;
        ro::HostConfig other = c;
        if (geteuid() == 0) other.operator_uid = 12345;
        else ++other.operator_uid;
        auto end = ro::open_endpoint(other);
        end->serve(owner.control());
        struct stat st{};
        CHECK(lstat(c.endpoint.c_str(), &st) == 0 && st.st_uid == (geteuid() == 0 ? 12345 : geteuid()));
        CHECK(ask(c.endpoint, "report\n") == "refused\nend\n" && ask(c.endpoint, "serve-alone\n") == "refused\nend\n");
        CHECK(ask(c.endpoint, "x\n") == "refused\nend\n");
        CHECK(owner.reports == 0 && owner.alone == 0);
        CHECK(owner.used() == "report " + me + " 0\nserve-alone " + me + " 0\nunknown " + me + " 0\n");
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
            CHECK(ro::mono_ms() - begin >= 1500 && ro::mono_ms() - begin < 3000);
        }
        begin = ro::mono_ms();
        {
            Caller drip(c.endpoint);
            std::atomic<bool> done{false};
            std::thread writer([&] { while (!done && drip.say("x")) rest(300); });
            CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
            CHECK(ro::mono_ms() - begin < 3000);
            done = true;
            writer.join();
        }
        begin = ro::mono_ms();
        {
            Caller deaf(c.endpoint);
            CHECK(deaf.say("report\n"));
            CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n");
            CHECK(ro::mono_ms() - begin >= 3500 && ro::mono_ms() - begin < 5500);
        }
        // Nor do they hold up the end, in either direction.
        Caller deaf(c.endpoint);
        CHECK(deaf.say("report\n"));
        while (owner.reports < 2) rest(5);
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
    }
    {   // a request nobody waits for any more is not carried out
        Owner owner;
        auto end = ro::open_endpoint(c);
        end->serve(owner.control());
        const auto until = [](int ms) { return "serve-alone " + std::to_string(static_cast<int64_t>(ro::mono_ms()) + ms) + "\n"; };
        CHECK(ask(c.endpoint, until(8000)) == "ok\nend\n" && owner.alone == 1);
        CHECK(ask(c.endpoint, until(-1)).empty() && ask(c.endpoint, until(3600000)).empty() && owner.alone == 1);
        const std::string noted = "serve-alone " + me + " 1\n", dropped = "expired serve-alone " + me + "\n";
        CHECK(owner.used() == noted + noted + dropped + noted + dropped);
        {   // the time passes, or the caller goes, while another one is waited for
            Caller silent(c.endpoint);
            Caller late(c.endpoint);
            CHECK(late.say(until(200)));
            {
                Caller gone(c.endpoint), gone_untimed(c.endpoint), gone_after_more(c.endpoint);
                CHECK(gone.say(until(8000)) && gone_untimed.say("serve-alone\n") && gone_after_more.say("serve-alone\n" + std::string(500, 'x')));
            }
            Caller half(c.endpoint);
            CHECK(half.say(until(8000)) && shutdown(half.fd, SHUT_WR) == 0);
            Caller there(c.endpoint);
            CHECK(there.say("report\n") && there.rest_of_it() == "owner pid=1\nend\n");
            CHECK(late.rest_of_it().empty() && half.rest_of_it().empty() && owner.alone == 1);
        }
        const std::string all = owner.used();
        size_t drops = 0;
        for (size_t at = all.find(dropped); at != std::string::npos; at = all.find(dropped, at + 1)) ++drops;
        CHECK(drops == 7);
    }
    {   // an endpoint that somebody serves is left to them, also when they do not take callers at the moment
        Owner owner;
        auto end = ro::open_endpoint(c);
        CHECK(refusal(c) == "endpoint path is taken");
        end->serve(owner.control());
        CHECK(refusal(c) == "endpoint path is taken" && ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        CHECK(owner.used() == "report " + me + " 1\n");                            // the look itself is no request
        end->stop();
        end = ro::open_endpoint(c);
#ifdef __linux__        // elsewhere a socket whose queue is full refuses, as a dead one does
        {
            std::vector<int> waiting;
            sockaddr_un a{};
            a.sun_family = AF_UNIX;
            std::strncpy(a.sun_path, c.endpoint.c_str(), sizeof a.sun_path - 1);
            int failed = 0;
            while (!failed) {
                waiting.push_back(socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0));
                CHECK(waiting.back() >= 0 && waiting.size() < 1000);
                if (connect(waiting.back(), reinterpret_cast<sockaddr*>(&a), sizeof a)) failed = errno;
            }
            CHECK(failed == EAGAIN && refusal(c) == "endpoint path is taken" && fs::is_socket(c.endpoint));
            for (int fd : waiting) close(fd);
        }
#endif
        end->stop();
        CHECK(refusal(c).empty());                                                 // and nobody serves it now
        fs::remove(c.endpoint);
        const int other = socket(AF_UNIX, SOCK_DGRAM, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::strncpy(a.sun_path, c.endpoint.c_str(), sizeof a.sun_path - 1);
        CHECK(other >= 0 && bind(other, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        CHECK(refusal(c) == "endpoint path is taken" && fs::is_socket(c.endpoint));  // of another kind, and in use
        close(other);
        fs::remove(c.endpoint);
        CHECK(refusal(c).empty());
    }
    {   // an endpoint that another process opens and sends once the path is free
        Owner before, owner;
        int ends[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
        int held = -1;
        const auto given = [&] {
            try {
                const int fd = ro::give_endpoint(c, ends[0]);
                if (fd >= 0) held = fd;
                return fd >= 0;
            } catch (const std::runtime_error&) { return false; }
        };
        const auto let_go = [&] {
            CHECK(held >= 0 && close(held) == 0);
            held = -1;
        };
        const auto send_one = [&](int fd) {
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
            CHECK(sendmsg(ends[0], &m, 0) == 1);
        };
        auto end = ro::open_endpoint(c);
        end->serve(before.control());
        CHECK(!given() && !ro::take_endpoint(c, ends[1]) && ask(c.endpoint, "report\n") == "owner pid=1\nend\n");
        end->stop();
        CHECK(given() && !given());                                                // the one on its way is not replaced
        struct stat name{};
        CHECK(fstat(held, &name) == 0 && S_ISSOCK(name.st_mode) && fcntl(held, F_GETFD) == FD_CLOEXEC);
        CHECK(!ro::endpoint_taken(ends[0]));                                       // and the sender must keep it until then
        end = ro::take_endpoint(c, ends[1]);
        CHECK(end && ro::endpoint_taken(ends[0]) && !ro::endpoint_taken(ends[0]));
        CHECK(!ro::take_endpoint(c, ends[1]) && !ro::endpoint_taken(ends[0]));
        let_go();
        end->serve(owner.control());
        struct stat st{};
        CHECK(lstat(c.endpoint.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600 && st.st_uid == geteuid());
        CHECK(ask(c.endpoint, "serve-alone\n") == "ok\nend\n" && owner.alone == 1 && before.alone == 0 && !given());
        end->stop();
        CHECK(refusal(c).empty());                                                 // nobody else kept it
        {   // others can send something, too, but nothing that is taken
            ro::HostConfig other = c;
            other.endpoint = (dir / "other").string();
            held = ro::give_endpoint(other, ends[0]);
            CHECK(held >= 0 && !ro::take_endpoint(c, ends[1]));
            CHECK(ro::endpoint_taken(ends[0]));                                    // refused, but not on its way any more
            let_go();
            fs::remove(other.endpoint);
            fs::remove(c.endpoint);
            sockaddr_un a{};
            a.sun_family = AF_UNIX;
            std::strncpy(a.sun_path, c.endpoint.c_str(), sizeof a.sun_path - 1);
            const int datagram = socket(AF_UNIX, SOCK_DGRAM, 0);
            CHECK(datagram >= 0 && bind(datagram, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
            send_one(datagram);                                                    // of another kind
            CHECK(!ro::take_endpoint(c, ends[1]));
            close(datagram);
            fs::remove(c.endpoint);
            const int idle = socket(AF_UNIX, SOCK_STREAM, 0);
            CHECK(idle >= 0);
            send_one(idle);                                                        // no name
            CHECK(!ro::take_endpoint(c, ends[1]) && bind(idle, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
            send_one(0);                                                           // perhaps no socket at all
            CHECK(send(ends[0], "x", 1, 0) == 1);
            for (int i = 0; i < 2; ++i) CHECK(!ro::take_endpoint(c, ends[1]));
            send_one(idle);                                                        // did not listen yet, and does from now on
            end = ro::take_endpoint(c, ends[1]);
            CHECK(end);
            {   // a connection has the name of the socket it came through
                Caller there(c.endpoint);
                const int one = accept(idle, nullptr, nullptr);
                CHECK(one >= 0);
                send_one(one);
                CHECK(!ro::take_endpoint(c, ends[1]));
                close(one);
            }
            end->stop();
            close(idle);
        }
        CHECK(given());                                                            // over the dead one just made
        CHECK(ro::take_endpoint(c, ends[1]));
        let_go();
        close(ends[1]);
        CHECK(!given());                                                           // no owner any more
        close(ends[0]);
        CHECK(refusal(c).empty());
    }
    {   // what cannot be an endpoint, and nothing of it is touched
        fs::remove(c.endpoint);
        std::ofstream(c.endpoint) << "mine";
        CHECK(refusal(c) == "endpoint path is taken" && fs::file_size(c.endpoint) == 4);
        fs::rename(c.endpoint, dir / "file");
        fs::create_symlink(dir / "file", c.endpoint);
        CHECK(refusal(c) == "endpoint path is taken" && fs::is_symlink(c.endpoint) && fs::file_size(dir / "file") == 4);
        fs::remove(c.endpoint);
        for (mode_t open : {0775, 0757, 01777}) {
            CHECK(chmod(dir.c_str(), open) == 0);
            CHECK(refusal(c) == "endpoint directory can be changed by others" && !fs::exists(c.endpoint));
        }
        CHECK(chmod(dir.c_str(), 0755) == 0);
        if (geteuid() == 0) {
            CHECK(chown(dir.c_str(), 12345, static_cast<gid_t>(-1)) == 0);
            CHECK(refusal(c) == "endpoint directory can be changed by others" && chown(dir.c_str(), 0, static_cast<gid_t>(-1)) == 0);
        }
        ro::HostConfig bad = c;
        bad.endpoint = (dir / "none" / "s").string();
        CHECK(refusal(bad) == "endpoint cannot be opened");
        for (const std::string& path : {std::string(), std::string("s"), "/" + std::string(200, 'x')}) {
            bad.endpoint = path;
            CHECK(refusal(bad) == "endpoint path is not usable");
        }
        CHECK(refusal(c).empty());
    }
    fs::remove_all(dir);
    return 0;
}
