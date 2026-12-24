// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "rs_types.hpp"

namespace rs {

// Hard ceiling on one encoded item's variable-length content.
constexpr size_t max_item = 16 + 255 + 1024 + (64u << 20);

// The fixed part of an encoded item, before its context, key and value, and
// the tag after them (layout in rs_wire.cpp).
constexpr size_t item_head = 1 + 2 + 2 + 4 + 4 + 8 + 14 + 14 + 8;
constexpr size_t item_tag_size = 8;

// Appends the encoding of item, tag included. The context must fit 16 bits,
// the key 16 bits and the value 32 bits; callers enforce the real limits.
void encode(std::string_view binding, const Item& item, std::string& out);

// Decodes one item from data[0, length). Returns ok, invalid (malformed,
// truncated or oversized) or corrupt (tag mismatch). On ok, consumed is the
// number of bytes used; on any other result out and consumed are unspecified.
Status decode(std::string_view binding, const unsigned char* data, size_t length, Item& out,
              size_t& consumed);

}  // namespace rs
