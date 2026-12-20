// SPDX-License-Identifier: Apache-2.0
#include <string>

#include "rs_check.hpp"
#include "rs_tag.hpp"
#include "rs_wire.hpp"

namespace {

const unsigned char* bytes(const std::string& s) {
    return reinterpret_cast<const unsigned char*>(s.data());
}

bool same(const rs::Item& x, const rs::Item& y) {
    return x.kind == y.kind && x.context == y.context && x.key == y.key && x.value == y.value &&
           x.version == y.version && x.expires == y.expires && x.incarnation == y.incarnation &&
           x.stamp == y.stamp && x.keep_until == y.keep_until;
}

void round_trip(const rs::Item& item) {
    std::string buf;
    rs::encode("b1", item, buf);
    rs::Item out;
    size_t used = 0;
    CHECK(rs::decode("b1", bytes(buf), buf.size(), out, used) == rs::Status::ok);
    CHECK(used == buf.size());
    CHECK(same(item, out));
}

}  // namespace

int main() {
    unsigned char v[15];
    for (int i = 0; i < 15; ++i) v[i] = static_cast<unsigned char>(i);
    CHECK(rs::siphash24(v, 15) == 0xa129ca6149be45e5ULL);  // reference vector from the SipHash paper

    rs::Item a;
    a.context = "ab";
    a.key = "c";
    a.value = std::string("x\0y", 3);
    a.version = 1;
    a.expires = 100;
    a.incarnation = {5, 0, 1};
    a.stamp = {5, 0, 1};
    rs::Item b = a;
    b.context = "a";
    b.key = "bc";
    CHECK(rs::item_tag("b1", a) != rs::item_tag("b1", b));  // concatenation-equal pairs differ
    CHECK(rs::item_tag("b1", a) != rs::item_tag("b2", a));  // binding is covered

    std::string buf;
    rs::encode("b1", a, buf);
    rs::Item out;
    size_t used = 0;
    CHECK(rs::decode("b1", bytes(buf), buf.size(), out, used) == rs::Status::ok);
    CHECK(used == buf.size() && out.value == a.value && out.context == "ab" && out.key == "c");
    CHECK(rs::decode("b2", bytes(buf), buf.size(), out, used) == rs::Status::corrupt);
    for (size_t n = 0; n < buf.size(); ++n)  // every truncation is refused
        CHECK(rs::decode("b1", bytes(buf), n, out, used) == rs::Status::invalid);
    for (size_t i = 0; i < buf.size(); ++i) {  // every single-bit flip is refused
        for (int bit = 0; bit < 8; ++bit) {
            std::string bad = buf;
            bad[i] = static_cast<char>(bad[i] ^ (1 << bit));
            CHECK(rs::decode("b1", bytes(bad), bad.size(), out, used) != rs::Status::ok);
        }
    }

    // Oversized value length: bytes 5..8 hold the value length.
    std::string huge = buf;
    for (size_t i = 5; i < 9; ++i) huge[i] = static_cast<char>(0xFF);
    CHECK(rs::decode("b1", bytes(huge), huge.size(), out, used) == rs::Status::invalid);
    // Oversized context length: bytes 1..2.
    std::string bigctx = buf;
    bigctx[1] = static_cast<char>(0xFF);
    bigctx[2] = static_cast<char>(0xFF);
    CHECK(rs::decode("b1", bytes(bigctx), bigctx.size(), out, used) == rs::Status::invalid);
    // Unknown kinds are refused.
    for (int kind : {0, 6, 255}) {
        std::string k = buf;
        k[0] = static_cast<char>(kind);
        CHECK(rs::decode("b1", bytes(k), k.size(), out, used) == rs::Status::invalid);
    }
    // Trailing bytes are left alone and not consumed.
    std::string more = buf + "trailing";
    CHECK(rs::decode("b1", bytes(more), more.size(), out, used) == rs::Status::ok);
    CHECK(used == buf.size());
    // Items are self-delimiting: two in a row decode one at a time.
    std::string two = buf;
    rs::encode("b1", b, two);
    CHECK(rs::decode("b1", bytes(two), two.size(), out, used) == rs::Status::ok && used == buf.size());
    CHECK(rs::decode("b1", bytes(two) + used, two.size() - used, out, used) == rs::Status::ok);
    CHECK(out.context == "a" && out.key == "bc");
    CHECK(rs::decode("b1", nullptr, 0, out, used) == rs::Status::invalid);

    // One item of each kind, with extreme field values.
    rs::Item rec = a;
    rec.version = INT32_MAX;
    rec.expires = INT64_MAX;
    rec.incarnation = {UINT64_MAX, UINT32_MAX, UINT16_MAX};
    rec.stamp = {UINT64_MAX - 1, 7, 65534};
    round_trip(rec);

    rs::Item tomb;
    tomb.kind = rs::Item::tombstone;
    tomb.context = "ctx";
    tomb.key = "k";
    tomb.stamp = {9, 1, 2};
    tomb.keep_until = 12345;
    round_trip(tomb);

    rs::Item ctomb;
    ctomb.kind = rs::Item::context_tombstone;
    ctomb.context = std::string("c\0\xff", 3);
    ctomb.stamp = {10, 0, 3};
    ctomb.keep_until = 99;
    round_trip(ctomb);

    rs::Item touch;
    touch.kind = rs::Item::touch;
    touch.context = "ctx";
    touch.key = "k";
    touch.expires = 777;
    touch.stamp = {11, 2, 4};
    round_trip(touch);

    // A husk: a record's identity and a keep_until, without value or expiry.
    rs::Item husk;
    husk.kind = rs::Item::husk;
    husk.context = "ctx";
    husk.key = std::string("k\0\xff", 3);
    husk.version = INT32_MAX;
    husk.incarnation = {12, 3, 5};
    husk.stamp = {UINT64_MAX, UINT32_MAX, UINT16_MAX};
    husk.keep_until = INT64_MAX;
    round_trip(husk);
    std::string wire;
    rs::encode("b1", husk, wire);
    CHECK(static_cast<unsigned char>(wire[0]) == 5);  // the kind on the wire
    CHECK(rs::decode("b1", bytes(wire), wire.size(), out, used) == rs::Status::ok);
    CHECK(out.kind == rs::Item::husk && out.value.empty() && out.expires == 0);
    CHECK(rs::decode("b2", bytes(wire), wire.size(), out, used) == rs::Status::corrupt);
    for (size_t n = 0; n < wire.size(); ++n)  // every truncation is refused
        CHECK(rs::decode("b1", bytes(wire), n, out, used) == rs::Status::invalid);
    for (size_t i = 0; i < wire.size(); ++i) {  // every single-bit flip is refused
        for (int bit = 0; bit < 8; ++bit) {
            std::string bad = wire;
            bad[i] = static_cast<char>(bad[i] ^ (1 << bit));
            CHECK(rs::decode("b1", bytes(bad), bad.size(), out, used) != rs::Status::ok);
        }
    }
    // The tag covers the kind: a husk is not its record without a value.
    rs::Item bare = husk;
    bare.kind = rs::Item::record;
    CHECK(rs::item_tag("b1", bare) != rs::item_tag("b1", husk));

    rs::Item empty;  // zero-length fields survive the codec; the store polices them
    round_trip(empty);

    rs::Item big = a;
    big.value.assign(1u << 20, '\x5a');
    round_trip(big);
    return 0;
}
