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

// The length of the whole encoded item whose fixed part, item_head bytes the
// caller holds, starts at head: that part, context, key, value and tag.
uint64_t encoded_length(const unsigned char* head);

// Appends the encoding of item, tag included. The context must fit 16 bits,
// the key 16 bits and the value 32 bits; callers enforce the real limits.
void encode(std::string_view binding, const Item& item, std::string& out);

// Decodes one item from data[0, length). Returns ok, invalid (malformed,
// truncated or oversized) or corrupt (tag mismatch). On ok, consumed is the
// number of bytes used; on any other result out and consumed are unspecified.
Status decode(std::string_view binding, const unsigned char* data, size_t length, Item& out,
              size_t& consumed);

// Items packed one after another, each as a u32 length and its bytes: the
// open batch of a write frame, the items of a frame, an export's chunk.
void append_prefixed(std::string& out, std::string_view item);
// The same for the encoding of item, which is made in place.
void append_prefixed(std::string_view binding, const Item& item, std::string& out);
// The item of packed that starts at `at`, which then moves past it. False at
// the end, or when fewer bytes are left than its length says.
bool next_prefixed(std::string_view packed, size_t& at, std::string_view& item);

}  // namespace rs
