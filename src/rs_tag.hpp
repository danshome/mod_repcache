// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "rs_types.hpp"

namespace rs {

// SipHash-2-4 with the fixed key 00 01 02 .. 0f. This is an integrity check
// against corruption and mix-ups, not authentication.
uint64_t siphash24(const unsigned char* data, size_t length);

// Tag over binding, kind, context, key, version, expires, incarnation, stamp,
// keep_until and value, each field length-prefixed and integers big-endian.
uint64_t item_tag(std::string_view binding, const Item& item);

}  // namespace rs
