// SPDX-License-Identifier: Apache-2.0
#include "rl_msg.hpp"

// One frame is a type byte followed by that type's fields, every integer
// big-endian. A stamp is ms u64, counter u32, node u16. An item is a u32 length
// followed by that many bytes. The fields of each type, in order:
//
//   hello            proto u16, node u16, generation u64, wall_ms u64, tolerance_s u32,
//                    chunk_bytes u32, flags u8, member count u16, members u16 each, stores u16
//   refuse, bye, rehandshake, rehandshake_ack    code u8
//                    (bye 1 to 3, rehandshake 1 to 2, rehandshake_ack 0 to 1)
//   ping, pong       wall_ms u64
//   view             count u16, then node u16 and flags u8 each
//   key_offer, key_ack    pin, 48 bytes
//   store_hello      store u16, round u32, name length u8, name, shape 7 x u64, state u8,
//                    flags u8, records u64
//   store_refuse, store_state    store u16, code u8
//   xbegin, xfail    store u16, round u32, code u8
//   xchunk           store u16, round u32, count u32, items
//   xend             store u16, round u32, items sent u64, flags u8
//   propose          store u16, id, kind u8, one item
//   verdict, outcome store u16, id, code u8
//   commit           store u16, id, voter count u8, voters u16 each
//   abort, done, query    store u16, id
//   write            store u16, count u16, items
//   touches          store u16, count u32, items
namespace rl {
namespace {

constexpr size_t max_voters = max_members - 1;
constexpr size_t max_view = max_members;
constexpr uint32_t min_chunk = 1024;
constexpr size_t item_prefix = 4;

void put(std::string& out, uint64_t v, int width) {
    for (int i = width - 1; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put_stamp(std::string& out, const rs::Stamp& s) {
    put(out, s.ms, 8);
    put(out, s.counter, 4);
    put(out, s.node, 2);
}

// The items given one by one, then the ones that already carry their length.
void put_items(std::string& out, const Msg& m) {
    for (const std::string& item : m.items) {
        put(out, item.size(), 4);
        out.append(item);
    }
    out.append(m.packed);
}

uint64_t item_count(const Msg& m) { return m.items.size() + m.packed_count; }

// Reads fields from the front of a frame. A read past the end returns zeros
// and leaves the reader failed for good, so a caller may read a run of fields
// and test once; anything sized by a field is tested before it is used.
class Reader {
public:
    Reader(const unsigned char* data, size_t length) : at_(data), left_(length) {}

    bool ok() const { return ok_; }
    size_t left() const { return left_; }
    void fail() {
        ok_ = false;
        left_ = 0;
    }

    // The next `size` bytes, or null when fewer are left.
    const unsigned char* raw(size_t size) {
        if (!ok_ || size > left_) {
            fail();
            return nullptr;
        }
        const unsigned char* p = at_;
        at_ += size;
        left_ -= size;
        return p;
    }

    uint64_t get(int width) {
        const unsigned char* p = raw(static_cast<size_t>(width));
        if (!p) return 0;
        uint64_t v = 0;
        for (int i = 0; i < width; ++i) v = (v << 8) | p[i];
        return v;
    }
    uint8_t u8() { return static_cast<uint8_t>(get(1)); }
    uint16_t u16() { return static_cast<uint16_t>(get(2)); }
    uint32_t u32() { return static_cast<uint32_t>(get(4)); }
    uint64_t u64() { return get(8); }

    rs::Stamp stamp() {
        rs::Stamp s;
        s.ms = u64();
        s.counter = u32();
        s.node = u16();
        return s;
    }

    // A value that must lie in [low, high].
    uint8_t ranged(uint8_t low, uint8_t high) {
        const uint8_t v = u8();
        if (v < low || v > high) fail();
        return v;
    }

    // A flags byte in which only the bits of `allowed` may be set.
    uint8_t flags(uint8_t allowed) {
        const uint8_t v = u8();
        if (v & static_cast<uint8_t>(~allowed)) fail();
        return v;
    }

    // The readers of lists below check everything and keep what they read only
    // when given somewhere to put it; with a null `out` they take no memory.

    // `count` node numbers, each greater than the one before it.
    void ascending(size_t count, size_t limit, std::vector<uint16_t>* out) {
        if (!ok_ || count > limit || count > left_ / 2) return fail();
        if (out) out->reserve(count);
        uint16_t last = 0;
        for (size_t i = 0; i < count; ++i) {
            const uint16_t v = u16();
            if (i > 0 && v <= last) return fail();
            last = v;
            if (out) out->push_back(v);
        }
    }

    // `count` pairs of a node number and its flags.
    void view(size_t count, std::vector<std::pair<uint16_t, uint8_t>>* out) {
        if (!ok_ || count > max_view || count > left_ / 3) return fail();
        if (out) out->reserve(count);
        for (size_t i = 0; i < count; ++i) {
            const uint16_t node = u16();
            const uint8_t bits = flags(0x07);
            if (out) out->emplace_back(node, bits);
        }
    }

    // A name: its length, then that many bytes.
    void name(std::string* out) {
        const size_t size = u8();
        if (!ok_ || size == 0 || size > max_name) return fail();
        const unsigned char* p = raw(size);
        if (p && out) out->assign(reinterpret_cast<const char*>(p), size);
    }

    // One item: its length, then its bytes, kept as they are.
    void item(std::vector<std::string>* out) {
        const uint32_t size = u32();
        if (!ok_ || size < min_item || size > left_) return fail();
        const unsigned char* p = raw(size);
        if (out) out->emplace_back(reinterpret_cast<const char*>(p), size);
    }

    // `count` items. The count is held against the most the bytes left could
    // hold before room is made for that many.
    void items(uint64_t count, std::vector<std::string>* out) {
        if (!ok_ || count > left_ / (item_prefix + min_item)) return fail();
        if (out) out->reserve(static_cast<size_t>(count));
        for (uint64_t i = 0; i < count && ok_; ++i) item(out);
    }

private:
    const unsigned char* at_;
    size_t left_;
    bool ok_ = true;
};

bool known(uint8_t type) {
    return (type >= 64 && type <= 73) || (type >= 80 && type <= 86) || (type >= 90 && type <= 98);
}

// The fields of a message that live in the message itself. Reading into this
// takes nothing from the heap.
struct Plain {
    uint8_t type = 0;
    uint16_t store = 0;
    rs::Stamp id;
    uint8_t code = 0;
    uint8_t flags = 0;
    uint16_t node = 0, proto = 0, stores = 0;
    uint64_t generation = 0, wall_ms = 0;
    uint32_t tolerance_s = 0, chunk_bytes = 0;
    uint32_t round = 0;
    uint64_t count = 0;
    std::array<uint64_t, 7> shape{};
    std::array<unsigned char, 48> pin{};
};

// Reads one whole frame and says whether it is a message. The plain fields go
// to `m`. The lists, the name and the items go to `keep` when there is one;
// without one the frame is only checked and no memory is taken.
bool parse(const unsigned char* data, size_t length, Plain& m, Msg* keep) {
    Reader r(data, length);
    m.type = r.u8();
    if (!known(m.type)) return false;
    if (m.type >= static_cast<uint8_t>(Type::store_hello)) m.store = r.u16();
    switch (static_cast<Type>(m.type)) {
        case Type::hello: {
            m.proto = r.u16();
            m.node = r.u16();
            m.generation = r.u64();
            m.wall_ms = r.u64();
            m.tolerance_s = r.u32();
            m.chunk_bytes = r.u32();
            m.flags = r.flags(0x03);
            const size_t members = r.u16();
            r.ascending(members, max_members, keep ? &keep->members : nullptr);
            m.stores = r.u16();
            if (m.proto == 0 || m.chunk_bytes < min_chunk || m.stores > max_stores) r.fail();
            break;
        }
        case Type::refuse:
            m.code = r.u8();
            break;
        case Type::bye:
            m.code = r.ranged(1, 3);
            break;
        case Type::rehandshake:
            m.code = r.ranged(1, 2);
            break;
        case Type::rehandshake_ack:
            m.code = r.ranged(0, 1);
            break;
        case Type::ping:
        case Type::pong:
            m.wall_ms = r.u64();
            break;
        case Type::view: {
            const size_t count = r.u16();
            r.view(count, keep ? &keep->view : nullptr);
            break;
        }
        case Type::key_offer:
        case Type::key_ack: {
            const unsigned char* pin = r.raw(m.pin.size());
            if (pin)
                for (size_t i = 0; i < m.pin.size(); ++i) m.pin[i] = pin[i];
            break;
        }
        case Type::store_hello:
            m.round = r.u32();
            r.name(keep ? &keep->name : nullptr);
            for (uint64_t& word : m.shape) word = r.u64();
            m.code = r.ranged(0, 3);
            m.flags = r.flags(0x3f);
            m.count = r.u64();
            break;
        case Type::store_refuse:
            m.code = r.ranged(1, 8);
            break;
        case Type::store_state:
            m.code = r.ranged(0, 3);
            break;
        case Type::xbegin:
            m.round = r.u32();
            m.code = r.ranged(1, 3);
            break;
        case Type::xfail:
            m.round = r.u32();
            m.code = r.ranged(1, 1);
            break;
        case Type::xchunk:
            m.round = r.u32();
            r.items(r.u32(), keep ? &keep->items : nullptr);
            break;
        case Type::xend:
            m.round = r.u32();
            m.count = r.u64();
            m.flags = r.flags(0x01);
            break;
        case Type::propose:
            m.id = r.stamp();
            m.code = r.ranged(1, 4);
            r.item(keep ? &keep->items : nullptr);
            break;
        case Type::verdict:
            m.id = r.stamp();
            m.code = r.ranged(0, 8);
            break;
        case Type::outcome:
            m.id = r.stamp();
            m.code = r.ranged(1, 3);
            break;
        case Type::commit: {
            m.id = r.stamp();
            const size_t voters = r.u8();
            r.ascending(voters, max_voters, keep ? &keep->members : nullptr);
            break;
        }
        case Type::abort:
        case Type::done:
        case Type::query:
            m.id = r.stamp();
            break;
        case Type::write:
            r.items(r.u16(), keep ? &keep->items : nullptr);
            break;
        case Type::touches:
            r.items(r.u32(), keep ? &keep->items : nullptr);
            break;
    }
    return r.ok() && r.left() == 0;
}

}  // namespace

void encode(const Msg& m, std::string& out) {
    put(out, static_cast<uint8_t>(m.type), 1);
    if (static_cast<uint8_t>(m.type) >= static_cast<uint8_t>(Type::store_hello)) put(out, m.store, 2);
    switch (m.type) {
        case Type::hello:
            put(out, m.proto, 2);
            put(out, m.node, 2);
            put(out, m.generation, 8);
            put(out, m.wall_ms, 8);
            put(out, m.tolerance_s, 4);
            put(out, m.chunk_bytes, 4);
            put(out, m.flags, 1);
            put(out, m.members.size(), 2);
            for (uint16_t member : m.members) put(out, member, 2);
            put(out, m.stores, 2);
            break;
        case Type::refuse:
        case Type::bye:
        case Type::rehandshake:
        case Type::rehandshake_ack:
            put(out, m.code, 1);
            break;
        case Type::ping:
        case Type::pong:
            put(out, m.wall_ms, 8);
            break;
        case Type::view:
            put(out, m.view.size(), 2);
            for (const auto& entry : m.view) {
                put(out, entry.first, 2);
                put(out, entry.second, 1);
            }
            break;
        case Type::key_offer:
        case Type::key_ack:
            out.append(reinterpret_cast<const char*>(m.pin.data()), m.pin.size());
            break;
        case Type::store_hello:
            put(out, m.round, 4);
            put(out, m.name.size(), 1);
            out.append(m.name);
            for (uint64_t word : m.shape) put(out, word, 8);
            put(out, m.code, 1);
            put(out, m.flags, 1);
            put(out, m.count, 8);
            break;
        case Type::store_refuse:
        case Type::store_state:
            put(out, m.code, 1);
            break;
        case Type::xbegin:
        case Type::xfail:
            put(out, m.round, 4);
            put(out, m.code, 1);
            break;
        case Type::xchunk:
            put(out, m.round, 4);
            put(out, item_count(m), 4);
            put_items(out, m);
            break;
        case Type::xend:
            put(out, m.round, 4);
            put(out, m.count, 8);
            put(out, m.flags, 1);
            break;
        case Type::propose:
            put_stamp(out, m.id);
            put(out, m.code, 1);
            put_items(out, m);
            break;
        case Type::verdict:
        case Type::outcome:
            put_stamp(out, m.id);
            put(out, m.code, 1);
            break;
        case Type::commit:
            put_stamp(out, m.id);
            put(out, m.members.size(), 1);
            for (uint16_t voter : m.members) put(out, voter, 2);
            break;
        case Type::abort:
        case Type::done:
        case Type::query:
            put_stamp(out, m.id);
            break;
        case Type::write:
            put(out, item_count(m), 2);
            put_items(out, m);
            break;
        case Type::touches:
            put(out, item_count(m), 4);
            put_items(out, m);
            break;
    }
}

bool decode(const unsigned char* data, size_t length, size_t frame_limit, Msg& out) {
    if (!data || length == 0 || length > frame_limit) return false;
    // The frame is checked from end to end before anything is kept, so one
    // that is refused has taken no memory at all.
    Plain plain;
    if (!parse(data, length, plain, nullptr)) return false;
    Msg m;
    if (!parse(data, length, plain, &m)) return false;
    m.type = static_cast<Type>(plain.type);
    m.store = plain.store;
    m.id = plain.id;
    m.code = plain.code;
    m.flags = plain.flags;
    m.node = plain.node;
    m.proto = plain.proto;
    m.stores = plain.stores;
    m.generation = plain.generation;
    m.wall_ms = plain.wall_ms;
    m.tolerance_s = plain.tolerance_s;
    m.chunk_bytes = plain.chunk_bytes;
    m.round = plain.round;
    m.count = plain.count;
    m.shape = plain.shape;
    m.pin = plain.pin;
    out = std::move(m);
    return true;
}

}  // namespace rl
