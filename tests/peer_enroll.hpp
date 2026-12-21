// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef _WIN32
#include <winsock2.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include "poll.hpp"
#include "profile.hpp"
#include "rs_check.hpp"
#include <filesystem>
#include <future>

struct TempDir {
    const std::string path = (std::filesystem::temp_directory_path() /
        ("rc-" + peer::hex(peer::random_id()).substr(0, 20))).lexically_normal().string();
    TempDir() { peer::prepare_directory(path, true); }
    std::string file(const char* name) const { return (std::filesystem::path(path) / name).string(); }
    TempDir(const TempDir&) = delete;
    ~TempDir() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
        CHECK(!error);
    }
};

inline uint16_t port_of(const peer::Socket& socket) {
    sockaddr_in bound{};
#ifdef _WIN32
    int length = sizeof(bound);
    auto fd = static_cast<SOCKET>(socket.get());
#else
    socklen_t length = sizeof(bound);
    auto fd = static_cast<int>(socket.get());
#endif
    CHECK(getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0);
    return ntohs(bound.sin_port);
}

inline uint16_t free_port() {
    peer::Address local("127.0.0.1:1");
    local.port = 0;
    return port_of(peer::Socket::listen_on(local));
}

inline void make_pair(const std::string& first_dir, const std::string& first_address,
                      const std::string& second_dir, const std::string& second_address,
                      const std::string& dial_address = {}) {
    auto setup = [](const std::string& dir, const std::string& local, const std::string& remote) {
        peer::prepare_directory(dir, true);
        peer::Profile p;
        p.directory = dir;
        p.local = local;
        p.remote = remote;
        p.key_name = peer::random_nonce();
        p.local_pin = peer::Identity::create(dir, peer::hex(p.key_name)).pin;
        p.created = peer::utc();
        return p;
    };
    auto a = setup(first_dir, first_address, second_address);
    auto b = setup(second_dir, second_address, dial_address.empty() ? first_address : dial_address);
    a.primary = true;
    a.cluster = b.cluster = peer::random_nonce();
    a.remote_pin = b.local_pin;
    b.remote_pin = a.local_pin;
    a.save(true);
    b.save(true);
}

inline void loopback_pair(const TempDir& dir) {
    const std::string host = "127.0.0.1:";
    auto a = free_port(), b = free_port();
    while (b == a) b = free_port();
    make_pair(dir.file("a"), host + std::to_string(a), dir.file("b"), host + std::to_string(b));
}

inline peer::Deadline soon() { return peer::Clock::now() + std::chrono::seconds(10); }

// Waits until the other side has closed. Windows reports a close as failed
// without readable, which Socket::wait takes for an error.
inline void wait_closed(const peer::Socket& socket) {
    peer::Waiter waiter;
    auto slot = waiter.add(socket, true, false);
    for (auto until = soon(); peer::Clock::now() < until;) {
        waiter.wait(100);
        if (waiter.readable(slot) || waiter.failed(slot)) return;
    }
    CHECK(!"the other side did not close");
}

inline peer::Identity open_identity(const peer::Profile& p) {
    return peer::Identity::open(p.directory, peer::hex(p.key_name));
}

template<class F> bool throws_with(const char* text, F action) {
    try { action(); }
    catch (const peer::Error& e) { return std::strcmp(e.what(), text) == 0; }
    return false;
}

inline std::future<void> echo_one(const peer::Socket& listener, const peer::Profile& p) {
    return std::async(std::launch::async, [&listener, p] {
        auto id = open_identity(p);
        peer::Channel ch(listener.accept_one(soon()), id, true, peer::Channel::Purpose::Data,
                         p.remote_pin, soon());
        auto frame = ch.read(soon(), 1 << 20);
        ch.write(frame, soon());
    });
}
