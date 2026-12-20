// SPDX-License-Identifier: Apache-2.0
#include "peer_enroll.hpp"

int main() {
    TempDir dir, other;
    loopback_pair(dir.path);
    auto a = peer::Profile::load(dir.path + "/a");
    auto b = peer::Profile::load(dir.path + "/b");
    CHECK(a.primary && !b.primary && a.remote_pin == b.local_pin &&
          b.remote_pin == a.local_pin && a.cluster == b.cluster);
    auto listener = peer::Socket::listen_on(peer::Address(a.local));
    auto connect = [&](const peer::Profile& client) {
        auto socket = peer::Socket::connect_to(peer::Address(client.local), peer::Address(a.local), soon());
        return peer::Channel(std::move(socket), open_identity(client), false,
                             peer::Channel::Purpose::Data, client.remote_pin, soon());
    };
    auto server = echo_one(listener, a);
    auto ch = connect(b);
    peer::Bytes frame(70000, 0x5a);
    ch.write(frame, soon());
    CHECK(ch.read(soon(), 1 << 20) == frame);
    server.get();

    loopback_pair(other.path);
    auto outsider = peer::Profile::load(other.path + "/b");
    auto refused = echo_one(listener, a);
    CHECK(throws_with("peer key mismatch", [&] { connect(outsider); }));
    CHECK(throws_with("peer key mismatch", [&] { refused.get(); }));
}
