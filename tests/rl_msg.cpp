// SPDX-License-Identifier: Apache-2.0
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <new>
#include <string>
#include <vector>

#include "rl_msg.hpp"
#include "rs_check.hpp"

// Every byte this program asks of the heap is counted, so a test can say how
// much one call took.
static size_t heap_asked = 0;
// Reached through pointers the compiler cannot see through: once it inlines
// one of a replaced pair and not the other, it reports the two as mismatched.
static void* (*volatile heap_take)(size_t) = std::malloc;
static void (*volatile heap_give)(void*) = std::free;

void* operator new(size_t size) {
    heap_asked += size;
    if (void* p = heap_take(size ? size : 1)) return p;
    throw std::bad_alloc();
}
void* operator new[](size_t size) { return operator new(size); }
void operator delete(void* p) noexcept { heap_give(p); }
void operator delete(void* p, size_t) noexcept { heap_give(p); }
void operator delete[](void* p) noexcept { heap_give(p); }
void operator delete[](void* p, size_t) noexcept { heap_give(p); }

namespace {

using rl::Type;

const size_t big = 1 << 20;

const unsigned char* bytes(const std::string& s) {
    return reinterpret_cast<const unsigned char*>(s.data());
}

std::string be(uint64_t v, int width) {
    std::string out;
    for (int i = width - 1; i >= 0; --i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    return out;
}
std::string be16(uint16_t v) { return be(v, 2); }
std::string be32(uint32_t v) { return be(v, 4); }

const Type all_types[] = {
    Type::hello,       Type::refuse,       Type::ping,        Type::pong,   Type::view,
    Type::bye,         Type::rehandshake,  Type::rehandshake_ack, Type::key_offer, Type::key_ack,
    Type::store_hello, Type::store_refuse, Type::store_state, Type::xbegin, Type::xchunk,
    Type::xend,        Type::propose,     Type::verdict, Type::commit,
    Type::abort,       Type::done,         Type::write,       Type::query,  Type::outcome,
    Type::touches};

bool known(int t) {
    for (Type k : all_types)
        if (static_cast<int>(k) == t) return true;
    return false;
}

// Stand-in for an encoded item: the codec carries items without reading them.
std::string blob(size_t size, unsigned char first) {
    std::string out(size, '\0');
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<char>(first + i * 7);
    return out;
}

// A message of the given type with every field that type carries set to a
// distinct value that is not zero.
rl::Msg sample(Type type) {
    rl::Msg m;
    m.type = type;
    if (static_cast<int>(type) >= 80) m.store = 0x0203;
    const rs::Stamp id{0x1112131415161718ull, 0x191a1b1cu, 0x1d1e};
    const std::vector<std::string> two = {blob(70, 3), blob(300, 5)};
    switch (type) {
        case Type::hello:
            m.proto = rl::protocol;
            m.node = 0x2122;
            m.generation = 0x3132333435363738ull;
            m.wall_ms = 0x4142434445464748ull;
            m.tolerance_s = 0x51525354u;
            m.chunk_bytes = 0x61626364u;
            m.flags = 3;
            m.members = {0x0102, 0x2122, 0x7172};
            m.stores = 0x0100;
            break;
        case Type::refuse: m.code = 4; break;
        case Type::ping: m.wall_ms = 0x4142434445464748ull; break;
        case Type::pong: m.wall_ms = 0x4847464544434241ull; break;
        case Type::view: m.view = {{0x0102, 1}, {0x0304, 6}, {0x0506, 7}}; break;
        case Type::bye: m.code = 2; break;
        case Type::rehandshake: m.code = 2; break;
        case Type::rehandshake_ack: m.code = 1; break;
        case Type::key_offer:
        case Type::key_ack:
            for (size_t i = 0; i < m.pin.size(); ++i)
                m.pin[i] = static_cast<unsigned char>((type == Type::key_offer ? 0x80 : 0x40) + i);
            break;
        case Type::store_hello:
            m.round = 0x81828384u;
            m.name = "sample-store";
            for (size_t i = 0; i < m.shape.size(); ++i) m.shape[i] = 0x9192939495969798ull + i * 0x0101;
            m.code = 2;
            m.flags = 0x03;
            m.count = 0xa1a2a3a4a5a6a7a8ull;
            break;
        case Type::store_refuse: m.code = 8; break;
        case Type::store_state: m.code = 3; break;
        case Type::xbegin:
            m.round = 0x81828384u;
            m.code = 3;
            break;
        case Type::xchunk:
            m.round = 0x81828384u;
            m.items = two;
            break;
        case Type::xend:
            m.round = 0x81828384u;
            m.count = 0xa1a2a3a4a5a6a7a8ull;
            break;
        case Type::propose:
            m.id = id;
            m.code = 4;
            m.items = {blob(70, 3)};  // a proposal carries exactly one item
            break;
        case Type::verdict:
            m.id = id;
            m.code = 8;
            break;
        case Type::commit:
            m.id = id;
            m.members = {0x0102, 0x2122, 0x7172};
            break;
        case Type::abort:
        case Type::done:
        case Type::query: m.id = id; break;
        case Type::outcome:
            m.id = id;
            m.code = 3;
            break;
        case Type::write:
        case Type::touches: m.items = two; break;
    }
    return m;
}

bool same(const rl::Msg& x, const rl::Msg& y) {
    return x.type == y.type && x.store == y.store && x.id == y.id && x.code == y.code &&
           x.flags == y.flags && x.node == y.node && x.proto == y.proto && x.stores == y.stores &&
           x.generation == y.generation && x.wall_ms == y.wall_ms &&
           x.tolerance_s == y.tolerance_s && x.chunk_bytes == y.chunk_bytes &&
           x.round == y.round && x.count == y.count && x.members == y.members &&
           x.view == y.view && x.name == y.name && x.shape == y.shape && x.pin == y.pin &&
           x.items == y.items && x.packed == y.packed && x.packed_count == y.packed_count;
}

// The start of a frame that names a store and a round.
std::string header(Type type, uint16_t store, uint32_t round) {
    return std::string(1, static_cast<char>(type)) + be16(store) + be32(round);
}

// A hello frame written out by hand, so the member list can be anything.
std::string hello_with_members(const std::vector<uint16_t>& members) {
    std::string out(1, static_cast<char>(Type::hello));
    out += be16(rl::protocol) + be16(7) + be(9, 8) + be(1700000000000ull, 8) + be32(5) + be32(4096);
    out += '\0';
    out += be16(static_cast<uint16_t>(members.size()));
    for (uint16_t m : members) out += be16(m);
    out += be16(1);
    return out;
}
std::string hello_with_members(size_t count) {
    std::vector<uint16_t> members;
    for (size_t i = 0; i < count; ++i) members.push_back(static_cast<uint16_t>(i + 1));
    return hello_with_members(members);
}

// rl::decode, with one rule held on every call any test makes through it: a
// frame that is refused has asked nothing of the heap.
bool checked(const unsigned char* data, size_t length, size_t limit, rl::Msg& out) {
    const size_t before = heap_asked;
    const bool taken = rl::decode(data, length, limit, out);
    CHECK(taken || heap_asked == before);
    return taken;
}

bool decodes(const std::string& frame) {
    rl::Msg out;
    return checked(bytes(frame), frame.size(), big, out);
}

// Whether the message, encoded as it stands, is taken back and comes back equal.
bool accepted(const rl::Msg& m) {
    std::string buf;
    rl::encode(m, buf);
    rl::Msg out;
    return checked(bytes(buf), buf.size(), big, out) && same(out, m);
}
bool refused(const rl::Msg& m) {
    std::string buf;
    rl::encode(m, buf);
    return !decodes(buf);
}

std::vector<uint16_t> ascending(size_t count) {
    std::vector<uint16_t> out;
    for (size_t i = 0; i < count; ++i) out.push_back(static_cast<uint16_t>(10 + 3 * i));
    return out;
}

void every_type() {
    for (int t = 0; t < 256; ++t) {
        rl::Msg m;
        if (!known(t)) {
            unsigned char b = static_cast<unsigned char>(t);
            CHECK(!checked(&b, 1, 1 << 20, m));
            // An unknown type is refused whatever follows it, not only for being short.
            std::string longer(40, '\0');
            longer[0] = static_cast<char>(t);
            CHECK(!decodes(longer));
            continue;
        }
        std::string buf;
        rl::encode(sample(static_cast<Type>(t)), buf);
        rl::Msg out;
        CHECK(checked(bytes(buf), buf.size(), 1 << 20, out) && same(out, sample(static_cast<Type>(t))));
        for (size_t n = 0; n < buf.size(); ++n) CHECK(!checked(bytes(buf), n, 1 << 20, out));  // every truncation
        std::string more = buf + '\0';
        CHECK(!checked(bytes(more), more.size(), 1 << 20, out));   // trailing byte
        CHECK(!checked(bytes(buf), buf.size(), buf.size() - 1, out));  // over the frame limit
        CHECK(checked(bytes(buf), buf.size(), buf.size(), out));       // exactly at the limit
        // encode appends: what was in the buffer stays in front of the frame
        std::string kept = "ab";
        rl::encode(sample(static_cast<Type>(t)), kept);
        CHECK(kept == "ab" + buf);
    }
}

void exact_layout() {
    // exact layout of one message, so the encoding is fixed and byte-order independent
    rl::Msg v;
    v.type = Type::verdict;
    v.store = 0x0102;
    v.id = {0x0a0b0c0d0e0f1011ull, 0x12131415u, 0x1617};
    v.code = 5;
    std::string vb;
    rl::encode(v, vb);
    CHECK(vb == std::string("\x5b\x01\x02\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x05", 18));

    // The hand-written hello and the encoder agree on every field's place and width.
    rl::Msg h;
    h.type = Type::hello;
    h.proto = rl::protocol;
    h.node = 7;
    h.generation = 9;
    h.wall_ms = 1700000000000ull;
    h.tolerance_s = 5;
    h.chunk_bytes = 4096;
    h.members = {3, 7};
    h.stores = 1;
    std::string hb;
    rl::encode(h, hb);
    CHECK(hb == hello_with_members({3, 7}));
    CHECK(hb.size() == 1 + 2 + 2 + 8 + 8 + 4 + 4 + 1 + 2 + 2 * 2 + 2);

    // An item is four bytes of length and then its bytes; the count is not part of an item.
    rl::Msg x;
    x.type = Type::xchunk;
    x.store = 2;
    x.round = 3;
    x.items = {blob(65, 1)};
    std::string xb;
    rl::encode(x, xb);
    CHECK(xb == header(Type::xchunk, 2, 3) + be32(1) + be32(65) + blob(65, 1));
    rl::Msg w;
    w.type = Type::write;
    w.store = 2;
    w.items = {blob(65, 1)};
    std::string wb;
    rl::encode(w, wb);
    CHECK(wb == std::string(1, static_cast<char>(Type::write)) + be16(2) + be16(1) + be32(65) + blob(65, 1));
}

void hostile_counts() {
    // hostile counts: no allocation sized by the peer
    std::string x = header(Type::xchunk, /*store*/ 0, /*round*/ 1) + be32(0xFFFFFFFFu);
    rl::Msg out;
    CHECK(!checked(bytes(x), x.size(), 1 << 20, out));
    std::string h = hello_with_members(65);
    CHECK(!checked(bytes(h), h.size(), 1 << 20, out));
    std::string d = hello_with_members({3, 3});
    CHECK(!checked(bytes(d), d.size(), 1 << 20, out));
    // the same frames within the limits are taken, so it is the count that refused them
    CHECK(decodes(hello_with_members(64)));
    CHECK(decodes(hello_with_members({3, 4})));
    CHECK(!decodes(hello_with_members({4, 3})));
    CHECK(decodes(hello_with_members(0)));

    // a count that the bytes present could not hold, though each item it does hold is sound
    const std::string item = be32(65) + blob(65, 1);
    const std::string head = header(Type::xchunk, 0, 1);
    CHECK(decodes(head + be32(0)));
    CHECK(decodes(head + be32(1) + item));
    CHECK(decodes(head + be32(2) + item + item));
    CHECK(!decodes(head + be32(2) + item));
    CHECK(!decodes(head + be32(3) + item + item));
    CHECK(!decodes(head + be32(1) + item + item));  // more bytes than the count accounts for
    CHECK(!decodes(head + be32(0) + item));
    // an item length past the end, and one that wraps a 32-bit sum
    CHECK(!decodes(head + be32(1) + be32(66) + blob(65, 1)));
    CHECK(!decodes(head + be32(1) + be32(0xFFFFFFFFu) + blob(65, 1)));
    CHECK(!decodes(head + be32(1) + be32(0xFFFFFFFCu) + blob(65, 1)));
    // an item shorter than any encoding can be
    CHECK(!decodes(head + be32(1) + be32(64) + blob(64, 1)));
    CHECK(!decodes(head + be32(1) + be32(0)));

    const std::string whead = std::string(1, static_cast<char>(Type::write)) + be16(0);
    CHECK(decodes(whead + be16(1) + item));
    CHECK(!decodes(whead + be16(0xFFFF)));
    CHECK(!decodes(whead + be16(2) + item));
    const std::string thead = std::string(1, static_cast<char>(Type::touches)) + be16(0);
    CHECK(decodes(thead + be32(1) + item));
    CHECK(!decodes(thead + be32(0xFFFFFFFFu)));
    CHECK(!decodes(thead + be32(2) + item));

    // a view or a voter list longer than the bytes that follow
    CHECK(!decodes(std::string(1, static_cast<char>(Type::view)) + be16(64)));
    CHECK(!decodes(std::string(1, static_cast<char>(Type::view)) + be16(0xFFFF)));
    const std::string chead = std::string(1, static_cast<char>(Type::commit)) + be16(0) + std::string(14, '\1');
    CHECK(decodes(chead + std::string(1, '\0')));
    CHECK(!decodes(chead + std::string(1, '\x3f')));
    CHECK(!decodes(chead + std::string(1, '\xff')));

    // a failed decode leaves the caller's message as it was
    rl::Msg kept = sample(Type::verdict);
    CHECK(!checked(bytes(x), x.size(), big, kept) && same(kept, sample(Type::verdict)));
    CHECK(!checked(nullptr, 0, big, kept) && same(kept, sample(Type::verdict)));
    // and a good one replaces every field of it, leaving nothing of the earlier message
    std::string p;
    rl::encode(sample(Type::ping), p);
    rl::Msg reused = sample(Type::xchunk);
    CHECK(checked(bytes(p), p.size(), big, reused) && same(reused, sample(Type::ping)));
}

void ranges() {
    rl::Msg m = sample(Type::hello);
    m.proto = 0;
    CHECK(refused(m));
    m = sample(Type::hello);
    m.proto = 2;  // the codec carries the number; whether it is spoken is the engine's question
    CHECK(accepted(m));
    m = sample(Type::hello);
    m.chunk_bytes = 1023;
    CHECK(refused(m));
    m.chunk_bytes = 1024;
    CHECK(accepted(m));
    m = sample(Type::hello);
    m.stores = 257;
    CHECK(refused(m));
    m.stores = 256;
    CHECK(accepted(m));
    m.stores = 0;
    CHECK(accepted(m));
    m = sample(Type::hello);
    for (int bit = 2; bit < 8; ++bit) {
        m.flags = static_cast<uint8_t>(1u << bit);
        CHECK(refused(m));
    }
    m.flags = 0;
    CHECK(accepted(m));
    m = sample(Type::hello);
    m.members = ascending(64);
    CHECK(accepted(m));
    m.members = ascending(65);
    CHECK(refused(m));
    m.members = {5, 4};
    CHECK(refused(m));
    m.members = {5, 5};
    CHECK(refused(m));
    m.members = {5, 6, 6};
    CHECK(refused(m));

    m = sample(Type::commit);
    m.members = ascending(63);
    CHECK(accepted(m));
    m.members = ascending(64);
    CHECK(refused(m));
    m.members = {};
    CHECK(accepted(m));
    m.members = {9, 9};
    CHECK(refused(m));
    m.members = {9, 8};
    CHECK(refused(m));

    m = sample(Type::view);
    m.view.clear();
    CHECK(accepted(m));
    for (uint16_t i = 0; i < 64; ++i) m.view.push_back({static_cast<uint16_t>(i + 1), static_cast<uint8_t>(i % 8)});
    CHECK(accepted(m));
    m.view.push_back({65, 1});
    CHECK(refused(m));
    for (int bit = 3; bit < 8; ++bit) {
        m = sample(Type::view);
        m.view[1].second = static_cast<uint8_t>(1u << bit);
        CHECK(refused(m));
    }

    m = sample(Type::store_hello);
    m.name.clear();
    CHECK(refused(m));
    m.name = std::string(64, 'n');
    CHECK(accepted(m));
    m.name = std::string(65, 'n');
    CHECK(refused(m));
    m.name = std::string("a\0b", 3);  // a name is bytes
    CHECK(accepted(m));
    m = sample(Type::store_hello);
    m.code = 4;
    CHECK(refused(m));
    for (uint8_t state = 0; state <= 3; ++state) {
        m.code = state;
        CHECK(accepted(m));
    }
    m = sample(Type::store_hello);
    for (int bit = 2; bit < 8; ++bit) {   // seeded and fresh are the only two flags
        m.flags = static_cast<uint8_t>(1u << bit);
        CHECK(refused(m));
    }
    m.flags = 0x04;
    CHECK(refused(m));
    for (uint8_t flags = 0; flags <= 3; ++flags) {
        m.flags = flags;
        CHECK(accepted(m));
    }

    m = sample(Type::store_refuse);
    m.code = 0;
    CHECK(refused(m));
    m.code = 9;
    CHECK(refused(m));
    for (uint8_t reason = 1; reason <= 8; ++reason) {
        m.code = reason;
        CHECK(accepted(m));
    }

    m = sample(Type::store_state);
    m.code = 4;
    CHECK(refused(m));
    m.code = 0;
    CHECK(accepted(m));

    m = sample(Type::xbegin);
    m.code = 0;
    CHECK(refused(m));
    m.code = 4;
    CHECK(refused(m));
    for (uint8_t mode = 1; mode <= 3; ++mode) {
        m.code = mode;
        CHECK(accepted(m));
    }

    m = sample(Type::xend);   // no flags: one byte more than its fields does not decode
    std::string end_bytes;
    rl::encode(m, end_bytes);
    CHECK(end_bytes == header(Type::xend, 0x0203, 0x81828384u) + be(0xa1a2a3a4a5a6a7a8ull, 8));
    CHECK(decodes(end_bytes));
    for (unsigned extra : {0u, 1u, 0x80u}) CHECK(!decodes(end_bytes + static_cast<char>(extra)));

    m = sample(Type::propose);
    m.code = 0;
    CHECK(refused(m));
    m.code = 5;
    CHECK(refused(m));
    for (uint8_t kind = 1; kind <= 4; ++kind) {
        m.code = kind;
        CHECK(accepted(m));
    }
    m = sample(Type::propose);
    m.items.clear();
    CHECK(refused(m));
    m.items = {blob(70, 1), blob(70, 2)};
    CHECK(refused(m));
    m.items = {blob(64, 1)};
    CHECK(refused(m));
    m.items = {blob(65, 1)};
    CHECK(accepted(m));

    m = sample(Type::verdict);
    m.code = 9;
    CHECK(refused(m));
    for (uint8_t code = 0; code <= 8; ++code) {
        m.code = code;
        CHECK(accepted(m));
    }

    m = sample(Type::outcome);
    m.code = 0;
    CHECK(refused(m));
    m.code = 4;
    CHECK(refused(m));
    for (uint8_t code = 1; code <= 3; ++code) {
        m.code = code;
        CHECK(accepted(m));
    }

    m = sample(Type::rehandshake_ack);
    m.code = 2;
    CHECK(refused(m));
    m.code = 0;
    CHECK(accepted(m));

    m = sample(Type::bye);
    for (uint8_t reason : {0, 4, 9, 255}) {
        m.code = reason;
        CHECK(refused(m));
    }
    for (uint8_t reason = 1; reason <= 3; ++reason) {
        m.code = reason;
        CHECK(accepted(m));
    }

    m = sample(Type::rehandshake);
    for (uint8_t reason : {0, 3, 7, 255}) {
        m.code = reason;
        CHECK(refused(m));
    }
    for (uint8_t reason = 1; reason <= 2; ++reason) {
        m.code = reason;
        CHECK(accepted(m));
    }

    // the same two as bytes on the wire: the reason is the last byte of each
    CHECK(decodes(std::string("\x45\x03", 2)) && !decodes(std::string("\x45\x09", 2)));
    CHECK(decodes(std::string("\x46\x01", 2)) && !decodes(std::string("\x46\x00", 2)));
    // type 86, once xfail, is no type any more
    CHECK(!decodes(std::string("\x56\x00\x00\x00\x00\x00\x01\x01", 8)));

    // Left to the receiver, which answers each by rule: any reason of a refusal,
    // and the node number 0 wherever a node number stands.
    m = sample(Type::refuse);
    for (uint8_t reason : {0, 1, 5, 6, 255}) {
        m.code = reason;
        CHECK(accepted(m));
    }
    m = sample(Type::hello);
    m.node = 0;
    CHECK(accepted(m));
    m.members = {0, 1, 2};
    CHECK(accepted(m));
    m = sample(Type::commit);
    m.members = {0, 4};
    CHECK(accepted(m));
    m = sample(Type::view);
    m.view = {{0, 1}};
    CHECK(accepted(m));

    for (Type type : {Type::xchunk, Type::write, Type::touches}) {
        m = sample(type);
        m.items = {blob(70, 1), blob(64, 2)};
        CHECK(refused(m));
        m.items = {blob(65, 1), blob(65, 2), blob(1000, 3)};
        CHECK(accepted(m));
        m.items.clear();
        CHECK(accepted(m));
    }
}

void packed_items() {
    // items handed over already length-prefixed encode to the same bytes as items given one by one
    rl::Msg one = sample(Type::xchunk), two = one;
    two.items.clear();
    for (auto& i : one.items) {
        two.packed += be32(static_cast<uint32_t>(i.size())) + i;
        ++two.packed_count;
    }
    std::string b1, b2;
    rl::encode(one, b1);
    rl::encode(two, b2);
    CHECK(b1 == b2);

    // both at once: the packed ones follow the others and the count covers all of them
    rl::Msg mixed = sample(Type::touches);
    mixed.items = {one.items[0]};
    mixed.packed = be32(static_cast<uint32_t>(one.items[1].size())) + one.items[1];
    mixed.packed_count = 1;
    std::string b3, b4;
    rl::encode(mixed, b3);
    rl::encode(sample(Type::touches), b4);
    CHECK(b3 == b4);
    rl::Msg out;
    CHECK(checked(bytes(b3), b3.size(), big, out));
    CHECK(out.items == one.items && out.packed.empty() && out.packed_count == 0);
}

// What one decode of the frame asks of the heap, and whether it took the frame.
size_t asked_by_decode(const std::string& frame, bool& taken) {
    rl::Msg out;
    const size_t before = heap_asked;
    taken = rl::decode(bytes(frame), frame.size(), frame.size(), out);
    return heap_asked - before;
}
// The most that holding one item may take beside the item's own bytes: the
// string object, and what a library adds to a string's storage (a terminator,
// rounding up, a record for checked iterators).
const size_t holder = sizeof(std::string) + 32;
// What a library may add to the lists, the name and the message itself.
const size_t slack = 512;
// A frame that carries, or claims and has room for, `items` items. Refused, it
// takes nothing. Accepted, its bytes are copied at most once and nothing is
// taken beside them but one holder per item, and the whole is under twice the
// frame.
bool within(const std::string& frame, size_t items, bool expect_taken) {
    bool taken = false;
    const size_t asked = asked_by_decode(frame, taken);
    if (taken != expect_taken) return false;
    if (!taken) return asked == 0;
    return asked <= frame.size() + items * holder + slack && asked <= 2 * frame.size() + slack;
}
// A frame refused without a byte asked of the heap.
bool refused_free(const std::string& frame) {
    bool taken = true;
    const size_t asked = asked_by_decode(frame, taken);
    return !taken && asked == 0;
}

std::string items_of(size_t count, size_t size) {
    std::string out;
    for (size_t i = 0; i < count; ++i) out += be32(static_cast<uint32_t>(size)) + blob(size, static_cast<unsigned char>(i));
    return out;
}

void memory() {
    {   // the counter sees what a string takes
        const size_t before = heap_asked;
        std::string s(1000, 'x');
        CHECK(heap_asked - before >= s.size());
    }

    // Every kind of message, whole and cut short at every length.
    for (Type type : all_types) {
        const size_t items = sample(type).items.size();
        std::string buf;
        rl::encode(sample(type), buf);
        CHECK(within(buf, items, true));
        for (size_t n = 1; n < buf.size(); ++n) CHECK(within(buf.substr(0, n), items, false));
    }

    // Items of the smallest size cost the most beside their bytes: many of them,
    // in each message that carries a list of items.
    const size_t many = 2000;
    const std::string small = items_of(many, rl::min_item);
    const std::string xhead = header(Type::xchunk, 0, 1);
    const std::string thead = std::string(1, static_cast<char>(Type::touches)) + be16(0);
    const std::string whead = std::string(1, static_cast<char>(Type::write)) + be16(0);
    CHECK(within(xhead + be32(many) + small, many, true));
    CHECK(within(thead + be32(many) + small, many, true));
    CHECK(within(whead + be16(many) + small, many, true));
    // A fault found only at the last item, or after it: the frame is refused
    // and the sound items in front of the fault were not kept on the way.
    std::string bad_last = xhead + be32(many) + small;
    bad_last.resize(bad_last.size() - 1);
    CHECK(refused_free(bad_last));
    std::string short_last = xhead + be32(many) + items_of(many - 1, rl::min_item) + be32(64) + blob(69, 1);
    CHECK(refused_free(short_last));
    CHECK(refused_free(xhead + be32(many) + small + '\0'));
    CHECK(refused_free(thead + be32(many) + small + '\0'));
    CHECK(refused_free(whead + be16(many) + small + '\0'));
    CHECK(refused_free(xhead + be32(1) + items_of(1, 300000) + '\0'));
    CHECK(refused_free(xhead + be32(2) + items_of(1, 300000) + be32(64) + blob(64, 1)));
    {   // a proposal of an unknown kind, and one followed by a second item
        rl::Msg bad = sample(Type::propose);
        bad.items = {blob(300000, 9)};
        bad.code = 5;
        std::string frame;
        rl::encode(bad, frame);
        CHECK(refused_free(frame));
        bad.code = 1;
        bad.items.push_back(blob(70, 1));
        frame.clear();
        rl::encode(bad, frame);
        CHECK(refused_free(frame));
    }
    {   // lists that are sound until their last entry, and a name with a fault after it
        std::vector<uint16_t> members = ascending(64);
        members[63] = members[62];
        CHECK(refused_free(hello_with_members(members)));
        std::string stores = hello_with_members(64);
        stores[stores.size() - 2] = '\x01';
        stores[stores.size() - 1] = '\x01';
        CHECK(refused_free(stores));
        rl::Msg bad = sample(Type::commit);
        bad.members = ascending(63);
        bad.members[62] = bad.members[61];
        std::string frame;
        rl::encode(bad, frame);
        CHECK(refused_free(frame));
        bad = sample(Type::view);
        bad.view.clear();
        for (uint16_t i = 0; i < 64; ++i) bad.view.push_back({static_cast<uint16_t>(i + 1), 1});
        bad.view[63].second = 8;
        frame.clear();
        rl::encode(bad, frame);
        CHECK(refused_free(frame));
        bad = sample(Type::store_hello);
        bad.name = std::string(64, 'n');
        bad.code = 4;
        frame.clear();
        rl::encode(bad, frame);
        CHECK(refused_free(frame));
    }
    // The reverse holds too: an accepted frame of items does take memory, so
    // the zero above is a measurement and not a blind counter.
    {
        bool taken = false;
        CHECK(asked_by_decode(xhead + be32(many) + small, taken) >= many * rl::min_item && taken);
    }
    // large items are copied once: beside their bytes there is one holder each
    CHECK(within(xhead + be32(1) + items_of(1, 300000), 1, true));
    CHECK(within(thead + be32(3) + items_of(3, 100000), 3, true));
    CHECK(within(whead + be16(3) + items_of(3, 100000), 3, true));
    rl::Msg large = sample(Type::propose);
    large.items = {blob(300000, 9)};
    std::string proposal;
    rl::encode(large, proposal);
    CHECK(within(proposal, 1, true));
    // a spread of sizes
    for (uint64_t seed = 1; seed <= 50; ++seed) {
        Generator g(seed);
        const size_t count = g.below(200);
        std::string frame = thead + be32(static_cast<uint32_t>(count));
        for (size_t i = 0; i < count; ++i) frame += items_of(1, rl::min_item + g.below(400));
        CHECK(within(frame, count, true));
    }

    // A count the bytes cannot hold is refused before room is made for it,
    // however long the frame is.
    CHECK(refused_free(xhead + be32(many + 1) + small));
    CHECK(refused_free(xhead + be32(0xFFFFFFFFu) + small));
    CHECK(refused_free(thead + be32(many + 1) + small));
    CHECK(refused_free(whead + be16(many + 1) + small));
    CHECK(refused_free(whead + be16(0xFFFF) + small));
    CHECK(refused_free(std::string(1, static_cast<char>(Type::view)) + be16(65) + std::string(65 * 3, '\1')));
    CHECK(refused_free(std::string(1, static_cast<char>(Type::view)) + be16(64) + std::string(64 * 3 - 1, '\1')));
    CHECK(refused_free(hello_with_members(65)));
    const std::string chead = std::string(1, static_cast<char>(Type::commit)) + be16(0) + std::string(14, '\1');
    CHECK(refused_free(chead + std::string(1, '\x40') + std::string(128, '\1')));
    CHECK(refused_free(chead + std::string(1, '\x3f') + std::string(125, '\1')));
    // over the frame limit: nothing is read at all
    const std::string full = xhead + be32(many) + small;
    rl::Msg out;
    const size_t before = heap_asked;
    CHECK(!checked(bytes(full), full.size(), full.size() - 1, out));
    CHECK(heap_asked == before);

    // The lists that are not items, at their longest: no holders, so the frame's
    // length and the fixed part cover them.
    rl::Msg m = sample(Type::view);
    m.view.clear();
    for (uint16_t i = 0; i < 64; ++i) m.view.push_back({static_cast<uint16_t>(i + 1), 1});
    std::string buf;
    rl::encode(m, buf);
    CHECK(within(buf, 0, true));
    CHECK(within(hello_with_members(64), 0, true));
    m = sample(Type::commit);
    m.members = ascending(63);
    buf.clear();
    rl::encode(m, buf);
    CHECK(within(buf, 0, true));
    m = sample(Type::store_hello);
    m.name = std::string(64, 'n');
    buf.clear();
    rl::encode(m, buf);
    CHECK(within(buf, 0, true));
}

void flipped_bits() {
    const size_t types = sizeof(all_types) / sizeof(all_types[0]);
    for (uint64_t seed = 1; seed <= 200; ++seed) {
        Generator g(seed);
        std::string buf;
        rl::encode(sample(all_types[g.below(types)]), buf);
        const size_t bit = g.below(buf.size() * 8);
        buf[bit / 8] = static_cast<char>(buf[bit / 8] ^ (1u << (bit % 8)));
        rl::Msg out;
        if (!checked(bytes(buf), buf.size(), big, out)) continue;
        std::string again;
        rl::encode(out, again);
        CHECK(again == buf);
    }
}

}  // namespace

int main() {
    every_type();
    exact_layout();
    hostile_counts();
    ranges();
    packed_items();
    memory();
    flipped_bits();
    return 0;
}
