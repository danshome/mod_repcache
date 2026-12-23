// SPDX-License-Identifier: Apache-2.0
// What the owner uses of rl::Node. Compiled against the stand-in and against
// the real class, so the two cannot drift apart.
#include <rl_node.hpp>

#include <type_traits>

#include "rs_check.hpp"

using rl::Node;
template <class A, class B> constexpr bool same = std::is_same_v<A, B>;
static_assert(same<decltype(&Node::validate), rl::Cause (*)(const rl::NodeConfig&)>);
static_assert(std::is_constructible_v<Node, rl::NodeConfig, rl::Sink&>);
static_assert(same<decltype(&Node::start), void (Node::*)()> && same<decltype(&Node::stop), void (Node::*)()>);
static_assert(same<decltype(&Node::stores), size_t (Node::*)() const>);
static_assert(same<decltype(&Node::store_index), int (Node::*)(std::string_view) const>);
static_assert(same<decltype(&Node::state), rl::State (Node::*)(unsigned) const>);
static_assert(same<decltype(&Node::state_word), const std::atomic<uint8_t>* (Node::*)(unsigned) const>);
static_assert(same<decltype(&Node::read), rl::Read (Node::*)(unsigned, std::string_view, std::string_view) const>);
static_assert(same<decltype(&Node::submit), void (Node::*)(unsigned, rs::Op, rl::Done)>);
static_assert(same<decltype(&Node::touch), rl::Result (Node::*)(unsigned, std::string_view, int64_t)>);
static_assert(same<decltype(&Node::serve_alone), void (Node::*)()>);
static_assert(same<decltype(&Node::report), rl::Report (Node::*)() const>);
static_assert(same<decltype(&rl::Sink::line), void (rl::Sink::*)(const char*, uint16_t, unsigned, const rl::Counter*, size_t)>);
static_assert(same<decltype(rl::NodeConfig::spec), rl::NodeSpec> && same<decltype(rl::NodeConfig::peers), std::vector<rl::PeerSpec>> &&
              same<decltype(rl::NodeConfig::rotate_after_s), uint64_t> && same<decltype(rl::PeerSpec::enrollment), std::string>);
static_assert(same<decltype(rl::StoreReport::classes), std::vector<rs::ClassUsage>> && same<decltype(rl::StoreReport::link), rl::LinkUsage> &&
              same<decltype(rl::StoreReport::records), uint64_t> && same<decltype(rl::PeerReport::last_down), rl::Cause>);
static_assert(static_cast<int>(rl::State::failed) == 0 && static_cast<int>(rl::State::joining) == 1 &&
              static_cast<int>(rl::State::serving) == 2 && static_cast<int>(rl::State::frozen) == 3 &&
              static_cast<int>(rl::State::draining) == 4, "the page holds these numbers");

int main() {
    struct Lines : rl::Sink {
        unsigned states = 0;
        void line(const char* label, uint16_t, unsigned store, const rl::Counter* f, size_t n) override {
            if (std::string_view(label) != "state") return;
            ++states;
            CHECK(store == 0 && n >= 3 && std::string_view(f[0].name) == "state" && std::string_view(f[1].name) == "cause" &&
                  std::string_view(f[2].name) == "records");
        }
    } lines;
    rl::NodeConfig c;   // one member and no peers
    c.spec.node = 1;
    c.spec.generation = 7;
    c.spec.members = {1};
    c.spec.stores.resize(1);
    c.spec.stores[0].name = "s";                       // sound but for its settings: it must exist, in Failed
    Node node(c, lines);
    CHECK(node.stores() == 1 && node.store_index("s") == 0 && node.store_index("t") == -1);
    CHECK(node.state(0) == rl::State::failed && node.state_word(0)->load() == 0 && lines.states == 1);
    node.start();
    CHECK(node.read(0, "c", "k").result == rl::Result::unavailable && node.report().stores.at(0).state == rl::State::failed);
    node.stop();
    return 0;
}
