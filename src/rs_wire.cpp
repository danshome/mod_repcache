// SPDX-License-Identifier: Apache-2.0
#include "rs_wire.hpp"

#include <utility>

#include "rs_tag.hpp"

// Layout, all integers big-endian:
//   kind u8 | context length u16 | key length u16 | value length u32
//   version i32 | expires i64 | incarnation (ms u64, counter u32, node u16)
//   stamp (same) | keep_until i64 | context | key | value | tag u64
namespace rs {
namespace {

constexpr size_t header_size = 1 + 2 + 2 + 4 + 4 + 8 + 14 + 14 + 8;
constexpr size_t tag_size = 8;

void put(std::string& out, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put_stamp(std::string& out, const Stamp& s) {
    put(out, s.ms, 8);
    put(out, s.counter, 4);
    put(out, s.node, 2);
}

uint64_t get(const unsigned char* p, int bytes) {
    uint64_t v = 0;
    for (int i = 0; i < bytes; ++i) v = (v << 8) | p[i];
    return v;
}

Stamp get_stamp(const unsigned char* p) {
    Stamp s;
    s.ms = get(p, 8);
    s.counter = static_cast<uint32_t>(get(p + 8, 4));
    s.node = static_cast<uint16_t>(get(p + 12, 2));
    return s;
}

}  // namespace

void encode(std::string_view binding, const Item& item, std::string& out) {
    out.reserve(out.size() + header_size + item.context.size() + item.key.size() + item.value.size() +
                tag_size);
    put(out, static_cast<uint8_t>(item.kind), 1);
    put(out, item.context.size(), 2);
    put(out, item.key.size(), 2);
    put(out, item.value.size(), 4);
    put(out, static_cast<uint32_t>(item.version), 4);
    put(out, static_cast<uint64_t>(item.expires), 8);
    put_stamp(out, item.incarnation);
    put_stamp(out, item.stamp);
    put(out, static_cast<uint64_t>(item.keep_until), 8);
    out.append(item.context);
    out.append(item.key);
    out.append(item.value);
    put(out, item_tag(binding, item), tag_size);
}

Status decode(std::string_view binding, const unsigned char* data, size_t length, Item& out,
              size_t& consumed) {
    if (data == nullptr || length < header_size + tag_size) return Status::invalid;
    const unsigned kind = data[0];
    if (kind < Item::record || kind > Item::touch) return Status::invalid;
    const uint64_t context_len = get(data + 1, 2);
    const uint64_t key_len = get(data + 3, 2);
    const uint64_t value_len = get(data + 5, 4);
    // Each length is at most 32 bits, so the sum cannot overflow 64 bits.
    const uint64_t content = context_len + key_len + value_len;
    if (content > max_item) return Status::invalid;
    const uint64_t available = length - header_size - tag_size;  // length checked above
    if (content > available) return Status::invalid;

    Item item;
    item.kind = static_cast<Item::Kind>(kind);
    item.version = static_cast<int32_t>(static_cast<uint32_t>(get(data + 9, 4)));
    item.expires = static_cast<int64_t>(get(data + 13, 8));
    item.incarnation = get_stamp(data + 21);
    item.stamp = get_stamp(data + 35);
    item.keep_until = static_cast<int64_t>(get(data + 49, 8));
    const unsigned char* p = data + header_size;
    item.context.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(context_len));
    p += context_len;
    item.key.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(key_len));
    p += key_len;
    item.value.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(value_len));
    p += value_len;
    if (get(p, tag_size) != item_tag(binding, item)) return Status::corrupt;

    out = std::move(item);
    consumed = static_cast<size_t>(header_size + content + tag_size);
    return Status::ok;
}

}  // namespace rs
