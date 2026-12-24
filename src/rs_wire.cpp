// SPDX-License-Identifier: Apache-2.0
#include "rs_wire.hpp"

#include <utility>

#include "bytes.hpp"
#include "rs_tag.hpp"

// Layout, all integers big-endian:
//   kind u8 | context length u16 | key length u16 | value length u32
//   version i32 | expires i64 | incarnation (ms u64, counter u32, node u16)
//   stamp (same) | keep_until i64 | context | key | value | tag u64
namespace rs {
namespace {

constexpr size_t header_size = item_head;
constexpr size_t tag_size = item_tag_size;
constexpr size_t prefix_size = 4;

void put_stamp(std::string& out, const Stamp& s) {
    put_be(out, s.ms, 8);
    put_be(out, s.counter, 4);
    put_be(out, s.node, 2);
}

Stamp get_stamp(const unsigned char* p) {
    Stamp s;
    s.ms = get_be(p, 8);
    s.counter = static_cast<uint32_t>(get_be(p + 8, 4));
    s.node = static_cast<uint16_t>(get_be(p + 12, 2));
    return s;
}

}  // namespace

uint64_t encoded_length(const unsigned char* head) {
    // Each length is at most 32 bits, so the sum cannot overflow 64 bits.
    return header_size + get_be(head + 1, 2) + get_be(head + 3, 2) + get_be(head + 5, 4) + tag_size;
}

void encode(std::string_view binding, const Item& item, std::string& out) {
    out.reserve(out.size() + header_size + item.context.size() + item.key.size() + item.value.size() +
                tag_size);
    put_be(out, static_cast<uint8_t>(item.kind), 1);
    put_be(out, item.context.size(), 2);
    put_be(out, item.key.size(), 2);
    put_be(out, item.value.size(), 4);
    put_be(out, static_cast<uint32_t>(item.version), 4);
    put_be(out, static_cast<uint64_t>(item.expires), 8);
    put_stamp(out, item.incarnation);
    put_stamp(out, item.stamp);
    put_be(out, static_cast<uint64_t>(item.keep_until), 8);
    out.append(item.context);
    out.append(item.key);
    out.append(item.value);
    put_be(out, item_tag(binding, item), tag_size);
}

Status decode(std::string_view binding, const unsigned char* data, size_t length, Item& out,
              size_t& consumed) {
    if (data == nullptr || length < header_size + tag_size) return Status::invalid;
    const unsigned kind = data[0];
    if (kind < Item::record || kind > Item::husk) return Status::invalid;
    const uint64_t context_len = get_be(data + 1, 2);
    const uint64_t key_len = get_be(data + 3, 2);
    const uint64_t value_len = get_be(data + 5, 4);
    const uint64_t content = encoded_length(data) - header_size - tag_size;
    if (content > max_item) return Status::invalid;
    const uint64_t available = length - header_size - tag_size;  // length checked above
    if (content > available) return Status::invalid;

    Item item;
    item.kind = static_cast<Item::Kind>(kind);
    item.version = static_cast<int32_t>(static_cast<uint32_t>(get_be(data + 9, 4)));
    item.expires = static_cast<int64_t>(get_be(data + 13, 8));
    item.incarnation = get_stamp(data + 21);
    item.stamp = get_stamp(data + 35);
    item.keep_until = static_cast<int64_t>(get_be(data + 49, 8));
    const unsigned char* p = data + header_size;
    item.context.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(context_len));
    p += context_len;
    item.key.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(key_len));
    p += key_len;
    item.value.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(value_len));
    p += value_len;
    if (get_be(p, tag_size) != item_tag(binding, item)) return Status::corrupt;

    out = std::move(item);
    consumed = static_cast<size_t>(header_size + content + tag_size);
    return Status::ok;
}

void append_prefixed(std::string& out, std::string_view item) {
    put_be(out, item.size(), prefix_size);
    out.append(item);
}

void append_prefixed(std::string_view binding, const Item& item, std::string& out) {
    const size_t before = out.size();
    out.append(prefix_size, '\0');
    encode(binding, item, out);
    // An encoded item is far below 4 GiB: see max_item.
    set_be(&out[before], out.size() - before - prefix_size, prefix_size);
}

bool next_prefixed(std::string_view packed, size_t& at, std::string_view& item) {
    if (at > packed.size() || packed.size() - at < prefix_size) return false;
    const uint64_t length = get_be(reinterpret_cast<const unsigned char*>(packed.data()) + at, prefix_size);
    if (length > packed.size() - at - prefix_size) return false;
    item = packed.substr(at + prefix_size, static_cast<size_t>(length));
    at += prefix_size + static_cast<size_t>(length);
    return true;
}

}  // namespace rs
