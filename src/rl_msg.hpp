// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "rs_types.hpp"

namespace rl {

// The first byte of every frame.
enum class Type : uint8_t {
    hello = 64, refuse, ping, pong, view, bye, rehandshake, rehandshake_ack, key_offer, key_ack,
    store_hello = 80, store_refuse, store_state, xbegin, xchunk, xend, xfail,
    propose = 90, verdict, commit, abort, done, write, query, outcome, touches };

constexpr uint16_t protocol = 1;
// min_item is the shortest encoding an item can have; an item on the wire is
// four bytes of length followed by that encoding.
constexpr size_t max_members = 64, max_stores = 256, max_name = 64, min_item = 65;

// One message. A field is meaningful only for the types named beside it.
struct Msg {
    Type type{};
    uint16_t store = 0;                     // every type from 80 up
    rs::Stamp id;                           // propose, verdict, commit, abort, done, query, outcome
    uint8_t code = 0;                       // reason, answer, state, mode, kind, verdict code or outcome code
    uint8_t flags = 0;                      // hello, store_hello, xend
    uint16_t node = 0, proto = 0, stores = 0;   // hello
    uint64_t generation = 0, wall_ms = 0;   // hello; wall_ms also ping and pong
    uint32_t tolerance_s = 0, chunk_bytes = 0;  // hello
    uint32_t round = 0;                     // store_hello, xbegin, xchunk, xend, xfail
    uint64_t count = 0;                     // store_hello: records; xend: items sent
    std::vector<uint16_t> members;          // hello: the member list; commit: the voters
    std::vector<std::pair<uint16_t, uint8_t>> view;
    std::string name;                       // store_hello
    std::array<uint64_t, 7> shape{};        // store_hello
    std::array<unsigned char, 48> pin{};    // key_offer, key_ack
    std::vector<std::string> items;         // each one rs::encode output, still encoded, without its length
    std::string packed;                     // encode only: items already length-prefixed, as export_some
    uint32_t packed_count = 0;              //   returns them; written after `items` and counted with them
};

// Appends the bytes of one frame. Writes only the fields its type carries and
// takes every count from the containers. Does not check ranges or limits: the
// caller builds messages that are valid.
void encode(const Msg&, std::string& out);

// Reads one whole frame. False, with `out` untouched, when the frame is empty,
// longer than `frame_limit`, of an unknown type, cut short, followed by extra
// bytes, or holds a count, length, code or flag outside what its type allows.
// Never reads past `length`, and sizes nothing from a count before checking
// that the frame is long enough to hold that many. Items are returned still
// encoded in `items`; `packed` is left empty.
//
// A code is held to the values its type defines, with two exceptions that are
// left to the receiver because it answers them by rule rather than by dropping
// the frame: the reason of `refuse`, and node numbers (the `node` and members
// of `hello`, the voters of `commit`, the nodes of `view`), where 0 decodes
// although no node has that number.
//
// Memory: the decoded message is separate from the frame it was read from, so
// a caller that bounds its memory counts both. What decode allocates is the
// content it copies out of the frame, each byte once and never more than
// `length` bytes in all, and the objects that hold it: one string per item and
// one list entry per member, voter or view entry. Only those holders can take
// the total past `length`: a message without items stays within `length` plus
// decode_fixed bytes, and one with items adds one string object for each. An
// item is at least 4 + min_item bytes of the frame, so the whole stays under
// 2 * `length` plus decode_fixed bytes whether the frame is accepted or not. A
// frame refused for a count it is too short for, or one over its limit, costs
// decode_fixed at most.
constexpr size_t decode_fixed = 512;
bool decode(const unsigned char* data, size_t length, size_t frame_limit, Msg& out);

}  // namespace rl
