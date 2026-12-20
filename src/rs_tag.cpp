// SPDX-License-Identifier: Apache-2.0
#include "rs_tag.hpp"

#include <string>

namespace rs {
namespace {

inline uint64_t rotl(uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }

inline uint64_t load_le64(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

struct Sip {
    uint64_t v0 = 0x736f6d6570736575ULL, v1 = 0x646f72616e646f6dULL;
    uint64_t v2 = 0x6c7967656e657261ULL, v3 = 0x7465646279746573ULL;

    void round() {
        v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
        v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
        v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
        v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
    }
};

void put_be(std::string& out, uint64_t value, int width) {
    for (int i = width - 1; i >= 0; --i) out.push_back(static_cast<char>((value >> (8 * i)) & 0xff));
}

// Every field is written as a 4-byte length followed by its bytes, so no two
// distinct field sequences produce the same input to the hash.
void put_field(std::string& out, std::string_view bytes) {
    put_be(out, bytes.size(), 4);
    out.append(bytes.data(), bytes.size());
}

void put_int(std::string& out, uint64_t value, int width) {
    put_be(out, static_cast<uint64_t>(width), 4);
    put_be(out, value, width);
}

void put_stamp(std::string& out, const Stamp& s) {
    put_be(out, 14, 4);
    put_be(out, s.ms, 8);
    put_be(out, s.counter, 4);
    put_be(out, s.node, 2);
}

}  // namespace

uint64_t siphash24(const unsigned char* data, size_t length) {
    static const unsigned char key[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    const uint64_t k0 = load_le64(key), k1 = load_le64(key + 8);
    Sip s;
    s.v0 ^= k0;
    s.v1 ^= k1;
    s.v2 ^= k0;
    s.v3 ^= k1;
    const size_t whole = length - (length % 8);
    for (size_t i = 0; i < whole; i += 8) {
        uint64_t m = load_le64(data + i);
        s.v3 ^= m;
        s.round();
        s.round();
        s.v0 ^= m;
    }
    uint64_t last = static_cast<uint64_t>(length) << 56;
    for (size_t i = 0; i < length % 8; ++i) last |= static_cast<uint64_t>(data[whole + i]) << (8 * i);
    s.v3 ^= last;
    s.round();
    s.round();
    s.v0 ^= last;
    s.v2 ^= 0xff;
    for (int i = 0; i < 4; ++i) s.round();
    return s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
}

uint64_t item_tag(std::string_view binding, const Item& item) {
    std::string buf;
    buf.reserve(binding.size() + item.context.size() + item.key.size() + item.value.size() + 160);
    put_field(buf, binding);
    put_int(buf, static_cast<uint8_t>(item.kind), 1);
    put_field(buf, item.context);
    put_field(buf, item.key);
    put_int(buf, static_cast<uint32_t>(item.version), 4);
    put_int(buf, static_cast<uint64_t>(item.expires), 8);
    put_stamp(buf, item.incarnation);
    put_stamp(buf, item.stamp);
    put_int(buf, static_cast<uint64_t>(item.keep_until), 8);
    put_field(buf, item.value);
    return siphash24(reinterpret_cast<const unsigned char*>(buf.data()), buf.size());
}

}  // namespace rs
