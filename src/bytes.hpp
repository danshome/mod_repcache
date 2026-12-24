// SPDX-License-Identifier: Apache-2.0
#pragma once
// Big-endian integers of 1 to 8 bytes, as every encoding of the store and the
// link writes them.
#include <cstdint>
#include <string>

namespace rs {

// Appends the low `width` bytes of v, most significant first.
inline void put_be(std::string& out, uint64_t v, int width) {
    for (int i = width - 1; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

// Writes the same bytes over at[0, width).
inline void set_be(char* at, uint64_t v, int width) {
    for (int i = width - 1; i >= 0; --i, ++at) *at = static_cast<char>((v >> (8 * i)) & 0xff);
}

inline uint64_t get_be(const unsigned char* p, int width) {
    uint64_t v = 0;
    for (int i = 0; i < width; ++i) v = (v << 8) | p[i];
    return v;
}

}  // namespace rs
