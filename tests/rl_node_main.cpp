// SPDX-License-Identifier: Apache-2.0
// rl_node: one store link node per process, for the end-to-end tests in
// tests/stores.py. Built with the tests and never installed.
//
//   rl_node enroll <dir-a> <ip:port-a> <dir-b> <ip:port-b> [--dial <ip:port>]
//       Writes two matching enrollment directories, a listening and b
//       dialling a, or the --dial address when given.
//   rl_node run <config-file> [--wall-offset-ms N]
//       Runs one node, reading commands from standard input.
//
// The config file has one item per line:
//   node N | members N [N] | setting available|strict | peer N <enrollment-dir>
//   store <name> <binding> <budget> <max_value> <tombstone_seconds> <max_lifetime>
//         <clock_tolerance> <sweep_grace> <link_allowance>
//   deletions <dir> <max_bytes> | timing <field> <ms> | chunk_bytes <bytes> | rotate_after <seconds>
//
// Commands, one per line, context, key and value in hex ("-" for empty); ttl
// in seconds from now. Each prints one reply line, except quit:
//   create <store> <ctx> <key> <value> <ttl>             ok <version> | <result>
//   update <store> <ctx> <key> <value> <ttl> <expected>  ok <version> | <result>
//   remove <store> <ctx> <key>                           <result>
//   remove_context <store> <ctx>                         <result>
//   touch <store> <ctx> <ttl>                            <result>
//   read <store> <ctx> <key>                             ok <version> <expires> <value> | <result>
//   state <store>                                        <state> <cause>
//   alone                                                ok
//   report                                               name=value ... per store and per peer, " ; " between
//   fill <store> <ctx> <count> <value-bytes> <ttl>       <result>=<count> ...: creates keys k0, k1, ...
//   bench <store> <count> <value-bytes>                  p50_us= p99_us= p999_us= errors=
//   stop                                                 the planned leave; prints ok and exits 0
//   quit                                                 exits at once, without the leave, as a crash does
// Sink lines go to standard error: event=<label> peer=<n> store=<n> name=value ...
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "peer_enroll.hpp"
#include "rl_node.hpp"
#include "rl_test_access.hpp"

namespace {

const char* state_name(rl::State s) {
    switch (s) {
    case rl::State::failed: return "failed";
    case rl::State::joining: return "joining";
    case rl::State::serving: return "serving";
    case rl::State::frozen: return "frozen";
    }
    return "unknown";
}

const char* result_name(rl::Result r) {
    switch (r) {
    case rl::Result::ok: return "ok";
    case rl::Result::missing: return "missing";
    case rl::Result::exists: return "exists";
    case rl::Result::conflict: return "conflict";
    case rl::Result::no_room: return "no_room";
    case rl::Result::too_large: return "too_large";
    case rl::Result::invalid: return "invalid";
    case rl::Result::unavailable: return "unavailable";
    }
    return "unknown";
}

struct ErrSink : rl::Sink {
    std::mutex mutex;
    void line(const char* label, uint16_t peer, unsigned store, const rl::Counter* fields, size_t count) override {
        std::ostringstream out;
        out << "event=" << label << " peer=" << peer << " store=" << store;
        for (size_t i = 0; i < count; ++i) {
            const std::string name = fields[i].name;
            out << ' ' << name << '=';
            if (name == "cause") out << rl::name(static_cast<rl::Cause>(fields[i].value));
            else if (name == "state") out << state_name(static_cast<rl::State>(fields[i].value));
            else out << fields[i].value;
        }
        out << '\n';
        std::lock_guard<std::mutex> lock(mutex);
        std::fputs(out.str().c_str(), stderr);
        std::fflush(stderr);
    }
};

bool unhex(const std::string& text, std::string& out) {
    out.clear();
    if (text == "-") return true;
    if (text.size() % 2) return false;
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < text.size(); i += 2) {
        const int hi = digit(text[i]), lo = digit(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<char>(hi * 16 + lo));
    }
    return true;
}
std::string to_hex(const std::string& bytes) {
    if (bytes.empty()) return "-";
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : bytes) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

uint64_t number(const std::string& text) {
    size_t used = 0;
    const unsigned long long v = std::stoull(text, &used);
    if (used != text.size()) throw std::invalid_argument("number");
    return v;
}

bool set_timing(rl::Timing& t, const std::string& field, uint32_t ms) {
    const std::map<std::string, uint32_t rl::Timing::*> fields = {
        {"peer_wait", &rl::Timing::peer_wait}, {"startup_wait", &rl::Timing::startup_wait},
        {"backoff_min", &rl::Timing::backoff_min}, {"backoff_max", &rl::Timing::backoff_max},
        {"send_interval", &rl::Timing::send_interval}, {"keepalive", &rl::Timing::keepalive},
        {"refresh", &rl::Timing::refresh}, {"refresh_stagger", &rl::Timing::refresh_stagger},
        {"resume_wait", &rl::Timing::resume_wait}, {"exchange_stall", &rl::Timing::exchange_stall},
        {"sweep", &rl::Timing::sweep}, {"leave", &rl::Timing::leave}, {"accept_rest", &rl::Timing::accept_rest},
        {"error_pause", &rl::Timing::error_pause}, {"poll_max", &rl::Timing::poll_max}};
    auto it = fields.find(field);
    if (it == fields.end()) return false;
    t.*(it->second) = ms;
    return true;
}

// Reads the config file into c; false, naming the line, when it does not parse.
bool load(const std::string& file, rl::NodeConfig& c) {
    std::ifstream in(file);
    if (!in) {
        std::fprintf(stderr, "config: cannot read\n");
        return false;
    }
    std::string text;
    unsigned line_no = 0;
    while (std::getline(in, text)) {
        ++line_no;
        std::istringstream line(text);
        std::vector<std::string> w;
        for (std::string word; line >> word;) w.push_back(word);
        if (w.empty() || w[0][0] == '#') continue;
        try {
            const std::string& k = w[0];
            if (k == "node" && w.size() == 2) {
                c.spec.node = static_cast<uint16_t>(number(w[1]));
            } else if (k == "members" && w.size() >= 2) {
                for (size_t i = 1; i < w.size(); ++i) c.spec.members.push_back(static_cast<uint16_t>(number(w[i])));
            } else if (k == "setting" && w.size() == 2 && (w[1] == "available" || w[1] == "strict")) {
                c.spec.strict = w[1] == "strict";
            } else if (k == "peer" && w.size() == 3) {
                c.peers.push_back({static_cast<uint16_t>(number(w[1])), w[2]});
            } else if (k == "store" && w.size() == 10) {
                rl::StoreSpec s;
                s.name = w[1];
                s.config.binding = w[2];
                s.config.budget = number(w[3]);
                s.config.max_value = static_cast<uint32_t>(number(w[4]));
                s.config.tombstone_seconds = static_cast<int64_t>(number(w[5]));
                s.config.max_lifetime = static_cast<uint32_t>(number(w[6]));
                s.config.clock_tolerance = static_cast<int64_t>(number(w[7]));
                s.config.sweep_grace = static_cast<uint32_t>(number(w[8]));
                s.link_allowance = number(w[9]);
                c.spec.stores.push_back(std::move(s));
            } else if (k == "deletions" && w.size() == 3) {
                c.deletion_dir = w[1];
                c.deletion_max_bytes = number(w[2]);
            } else if (k == "timing" && w.size() == 3) {
                if (!set_timing(c.spec.timing, w[1], static_cast<uint32_t>(number(w[2])))) throw std::invalid_argument("timing");
            } else if (k == "chunk_bytes" && w.size() == 2) {
                c.spec.chunk_bytes = static_cast<uint32_t>(number(w[1]));
            } else if (k == "rotate_after" && w.size() == 2) {
                c.rotate_after_s = number(w[1]);
            } else {
                throw std::invalid_argument("item");
            }
        } catch (const std::exception&) {
            std::fprintf(stderr, "config: line %u does not parse\n", line_no);
            return false;
        }
    }
    return true;
}

uint64_t wall_s(int64_t offset_ms) {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return static_cast<uint64_t>((ms + offset_ms) / 1000);
}

std::string written(const rl::Written& w) {
    if (w.result != rl::Result::ok) return result_name(w.result);
    return "ok " + std::to_string(w.version);
}

std::string report_line(const rl::Report& r) {
    std::ostringstream out;
    const char* between = "";
    for (const rl::StoreReport& s : r.stores) {
        out << between << "store=" << s.name << " state=" << state_name(s.state) << " reason=" << rl::name(s.reason)
            << " records=" << s.records << " used=" << s.usage.used << " limit=" << s.usage.limit
            << " refused=" << s.usage.refused << " link_allowance=" << s.link.allowance
            << " link_fixed=" << s.link.fixed << " link_used=" << s.link.used << " link_peak=" << s.link.peak
            << " damaged_dropped=" << s.damaged_dropped << " no_room_dropped=" << s.no_room_dropped
            << " deletes_kept=" << s.deletes_kept << " deletes_unsaved=" << s.deletes_unsaved
            << " deletes_acked=" << s.deletes_acked << " torn=" << s.torn << " drops_failed=" << s.drops_failed;
        between = " ; ";
    }
    for (const rl::PeerReport& p : r.peers) {
        out << between << "peer=" << p.node << " linked=" << p.linked << " left=" << p.left
            << " last_down=" << rl::name(p.last_down) << " links=" << p.links << " losses=" << p.losses;
        between = " ; ";
    }
    return out.str();
}

// One command; the reply, or empty to exit at once.
std::string run_command(rl::Node& node, const std::vector<std::string>& w, int64_t offset_ms) {
    if (w.empty()) return "error";
    const std::string& k = w[0];
    auto store_of = [&](const std::string& name) {
        const int i = node.store_index(name);
        if (i < 0) throw std::invalid_argument("store");
        return static_cast<unsigned>(i);
    };
    auto expiry = [&](const std::string& ttl) { return static_cast<int64_t>(wall_s(offset_ms) + number(ttl)); };
    if ((k == "create" && w.size() == 6) || (k == "update" && w.size() == 7)) {
        rs::Op op;
        op.kind = k == "create" ? rs::Op::create : rs::Op::update;
        if (!unhex(w[2], op.context) || !unhex(w[3], op.key) || !unhex(w[4], op.value)) return "error";
        op.expires = expiry(w[5]);
        if (k == "update") op.expected_version = static_cast<int32_t>(number(w[6]));
        return written(node.write(store_of(w[1]), std::move(op)));
    }
    if (k == "remove" && w.size() == 4) {
        rs::Op op;
        op.kind = rs::Op::remove;
        if (!unhex(w[2], op.context) || !unhex(w[3], op.key)) return "error";
        return result_name(node.write(store_of(w[1]), std::move(op)).result);
    }
    if (k == "remove_context" && w.size() == 3) {
        rs::Op op;
        op.kind = rs::Op::remove_context;
        if (!unhex(w[2], op.context)) return "error";
        return result_name(node.write(store_of(w[1]), std::move(op)).result);
    }
    if (k == "touch" && w.size() == 4) {
        std::string context;
        if (!unhex(w[2], context)) return "error";
        return result_name(node.touch(store_of(w[1]), context, expiry(w[3])));
    }
    if (k == "read" && w.size() == 4) {
        std::string context, key;
        if (!unhex(w[2], context) || !unhex(w[3], key)) return "error";
        const rl::Read r = node.read(store_of(w[1]), context, key);
        if (r.result != rl::Result::ok) return result_name(r.result);
        return "ok " + std::to_string(r.version) + " " + std::to_string(r.expires) + " " + to_hex(r.value);
    }
    if (k == "state" && w.size() == 2) {
        const unsigned s = store_of(w[1]);
        const rl::Report r = node.report();   // state and reason taken together
        return std::string(state_name(r.stores[s].state)) + " " + rl::name(r.stores[s].reason);
    }
    if (k == "alone" && w.size() == 1) {
        node.serve_alone();
        return "ok";
    }
    if (k == "report" && w.size() == 1) return report_line(node.report());
    if (k == "fill" && w.size() == 6) {
        const unsigned s = store_of(w[1]);
        std::string context;
        if (!unhex(w[2], context)) return "error";
        const uint64_t count = number(w[3]), bytes = number(w[4]);
        std::map<std::string, uint64_t> results;
        results["ok"] = 0;
        for (uint64_t i = 0; i < count; ++i) {
            rs::Op op;
            op.kind = rs::Op::create;
            op.context = context;
            op.key = "k" + std::to_string(i);
            op.value.assign(static_cast<size_t>(bytes), static_cast<char>('a' + i % 26));
            op.expires = expiry(w[5]);
            ++results[result_name(node.write(s, std::move(op)).result)];
        }
        std::string out;
        for (const auto& [name, n] : results) out += (out.empty() ? "" : " ") + name + "=" + std::to_string(n);
        return out;
    }
    if (k == "bench" && w.size() == 4) {
        const unsigned s = store_of(w[1]);
        const uint64_t count = number(w[2]), bytes = number(w[3]);
        if (count == 0) return "error";
        const std::string run = std::to_string(wall_s(0));
        std::vector<uint64_t> us;
        uint64_t errors = 0;
        for (uint64_t i = 0; i < count; ++i) {
            rs::Op op;
            op.kind = rs::Op::create;
            op.context = "bench";
            op.key = "b" + run + "-" + std::to_string(i);
            op.value.assign(static_cast<size_t>(bytes), 'b');
            op.expires = expiry("600");
            const auto t0 = std::chrono::steady_clock::now();
            const rl::Written r = node.write(s, std::move(op));
            const auto t1 = std::chrono::steady_clock::now();
            us.push_back(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));
            if (r.result != rl::Result::ok) ++errors;
        }
        std::sort(us.begin(), us.end());
        auto at = [&](double q) { return us[std::min(us.size() - 1, static_cast<size_t>(q * us.size()))]; };
        return "p50_us=" + std::to_string(at(0.5)) + " p99_us=" + std::to_string(at(0.99)) +
               " p999_us=" + std::to_string(at(0.999)) + " errors=" + std::to_string(errors);
    }
    return "error";
}

int run(const std::string& file, int64_t offset_ms) {
    rl::NodeConfig c;
    if (!load(file, c)) return 2;
    const peer::Id random = peer::random_id();
    uint64_t generation = 0;
    for (int i = 0; i < 8; ++i) generation = (generation << 8) | random[static_cast<size_t>(i)];
    c.spec.generation = generation | 1;   // never 0
    ErrSink sink;
    std::unique_ptr<rl::Node> node;
    try {
        node = rl::TestAccess::node(c, sink, offset_ms);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 2;
    }
    node->start();
    std::string text;
    while (std::getline(std::cin, text)) {
        std::istringstream line(text);
        std::vector<std::string> w;
        for (std::string word; line >> word;) w.push_back(word);
        if (!w.empty() && w[0] == "quit") {
            std::fflush(stdout);
            std::fflush(stderr);
            std::_Exit(0);
        }
        if (!w.empty() && w[0] == "stop") {
            node->stop();
            std::cout << "ok" << std::endl;
            std::fflush(stderr);
            std::_Exit(0);
        }
        std::string reply;
        try {
            reply = run_command(*node, w, offset_ms);
        } catch (const std::exception&) {
            reply = "error";
        }
        std::cout << reply << std::endl;
    }
    // End of input: as a crash, with no leave.
    std::fflush(stderr);
    std::_Exit(0);
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    try {
        if (args.size() >= 5 && args[0] == "enroll") {
            std::string dial;
            if (args.size() == 7 && args[5] == "--dial") dial = args[6];
            else if (args.size() != 5) return 2;
            make_pair(args[1], args[2], args[3], args[4], dial);
            std::cout << "ok" << std::endl;
            return 0;
        }
        if (args.size() >= 2 && args[0] == "run") {
            int64_t offset = 0;
            if (args.size() == 4 && args[2] == "--wall-offset-ms") offset = std::stoll(args[3]);
            else if (args.size() != 2) return 2;
            return run(args[1], offset);
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    std::fprintf(stderr, "usage: rl_node enroll <dir-a> <ip:port-a> <dir-b> <ip:port-b> [--dial <ip:port>]\n"
                         "       rl_node run <config-file> [--wall-offset-ms N]\n");
    return 2;
}
