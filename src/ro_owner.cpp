// SPDX-License-Identifier: Apache-2.0
#include "ro_owner.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <system_error>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif

namespace ro {
std::unique_ptr<Channel> make_channel(const HostConfig&) { return nullptr; }

namespace {
// More than any command waits. A time further ahead is of another clock, and
// says nothing.
constexpr uint64_t longest_wait_ms = 10000;
bool decimal(const std::string& s, uint64_t& out) {
    if (s.empty() || s.size() > 19 || s.find_first_not_of("0123456789") != std::string::npos) return false;
    out = std::stoull(s);
    return true;
}
bool passed(uint64_t until) {
    const uint64_t now = mono_ms();
    return now >= until || until - now > longest_wait_ms;
}
}  // namespace

std::string answer(const std::string& line, const std::string& caller, bool allowed, const Control& c, const std::function<bool()>& there) {
    const size_t gap = line.find(' ');
    const std::string request = line.substr(0, gap);
    const bool alone = request == "serve-alone", timed = gap != std::string::npos;
    uint64_t until = 0;
    const bool known = (alone || request == "report") && (!timed || decimal(line.substr(gap + 1), until));
    c.used(known ? request : "unknown", caller, allowed);
    if (!allowed) return "refused\nend\n";
    if (!known) return "unknown request\nend\n";
    if (alone && c.settle) c.settle();
    if ((there && !there()) || (timed && passed(until))) {
        if (c.expired) c.expired(request, caller);
        return {};
    }
    return (alone ? c.serve_alone() : c.report()) + "end\n";
}

namespace {
uint64_t fresh_generation() {
    std::random_device source;
    uint64_t v = 0;
    while (!v) v = uint64_t{source()} << 32 | source();
    return v;
}
// One value of a log line, whatever the text holds.
std::string one_word(std::string text) {
    if (text.size() > 80) text.resize(80);
    std::replace_if(text.begin(), text.end(), [](unsigned char c) { return c < 33 || c > 126; }, '_');
    return text;
}
// The labels whose store number means a store. Every other line carries 0
// there because it is about a link or the whole node.
bool names_a_store(std::string_view label) {
    for (const char* l : {"state", "store_refused", "exchange_begin", "exchange_end", "exchange_failed", "copy_discarded",
                          "started_empty", "recovered", "swept", "committed", "aborted", "in_doubt", "resolved", "touch_resync"})
        if (label == l) return true;
    return false;
}

class Host : public rl::Sink {
public:
    Host(const HostConfig& c, Page& p, Log& l) : config_(c), page_(p), log_(l) {}

    // Called by the node, some of it from inside its constructor and with its
    // lock held. So it takes only its own lock and never calls a node member
    // other than state(), which is one atomic load.
    void line(const char* label, uint16_t peer, unsigned store, const rl::Counter* f, size_t count) override {
        const bool state = std::string_view(label) == "state";
        std::ostringstream out;
        uint64_t cause = 0, to = 0, records = 0;
        out << "event=" << label;
        if (peer) out << " peer=" << peer;
        if (store < config_.node.spec.stores.size() && names_a_store(label)) out << " store=" << config_.node.spec.stores[store].name;
        for (size_t i = 0; i < count; ++i) {
            const std::string_view name = f[i].name;
            const bool why = name == "cause" || name == "reason";
            if (why) cause = f[i].value;
            if (name == "state") to = f[i].value;
            if (name == "records") records = f[i].value;
            out << ' ' << name << '=';
            if (state && name == "state") out << state_name(static_cast<rl::State>(f[i].value));
            else if (why) out << cause_name(static_cast<rl::Cause>(f[i].value));
            else out << f[i].value;
        }
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (counters_.size() < 4096 || counters_.count({label, cause})) ++counters_[{label, cause}];
            if (state && store < page_.stores) {
                Slot& s = page_.slot[store];
                s.cause.store(static_cast<uint8_t>(cause));
                s.records.store(records);
                publish(store, static_cast<uint8_t>(node_ ? static_cast<uint64_t>(node_->state(store)) : to));
            }
        }
        log_.line(out.str());
    }
    // Once for each drain whose limit has passed, so the log says when the
    // gate of a draining store closed. From the owner's main loop.
    void drains_passed(uint64_t now) {
        std::vector<std::string> lines;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            const uint64_t limit = page_.drain_ms.load();
            for (unsigned i = 0; i < page_.stores && i < config_.node.spec.stores.size(); ++i) {
                const uint64_t since = page_.slot[i].drain_since.load();
                if (page_.slot[i].state.load() != static_cast<uint8_t>(rl::State::draining) || !since || passed_[i] == since ||
                    now < since || now - since < limit)
                    continue;
                passed_[i] = since;
                lines.push_back("event=drain_passed store=" + config_.node.spec.stores[i].name + " drain_ms=" + std::to_string(limit));
            }
        }
        for (const auto& l : lines) log_.line(l);
    }
    // The node whose states are copied. Null while one is made and before one
    // is destroyed, when a line's own state is all there is.
    void hosts(rl::Node* node) {
        std::lock_guard<std::mutex> guard(mutex_);
        node_ = node;
    }
    // Copies every state again. The state is loaded under this class's lock,
    // which a line about a state also takes, and the node stores its word
    // before it writes that line; so whichever of the two comes last leaves
    // the newer state in the page.
    void refresh() {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!node_) return;
        for (unsigned i = 0; i < page_.stores; ++i) publish(i, static_cast<uint8_t>(node_->state(i)));
    }
    void all_failed() {
        std::lock_guard<std::mutex> guard(mutex_);
        for (unsigned i = 0; i < page_.stores; ++i) {
            publish(i, static_cast<uint8_t>(rl::State::failed));
            page_.slot[i].cause.store(static_cast<uint8_t>(rl::Cause::config));
            page_.slot[i].records.store(0);
        }
    }
    std::string counters() {
        std::lock_guard<std::mutex> guard(mutex_);
        std::ostringstream out;
        for (const auto& c : counters_)
            out << "counter event=" << c.first.first << " cause=" << cause_name(static_cast<rl::Cause>(c.first.second))
                << " value=" << c.second << '\n';
        return out.str();
    }

private:
    // With the lock held. A store that begins to drain gets its start before
    // its state, so a worker that sees the state finds the start, and it
    // keeps that start however often the state is copied again. The start is
    // read only with that state, so it is left as it is when the store stops
    // draining: cleared, a worker that had just read the old state would
    // find no start and refuse a request in between.
    void publish(unsigned i, uint8_t to) {
        Slot& s = page_.slot[i];
        const auto draining = static_cast<uint8_t>(rl::State::draining);
        if (to == draining && (s.state.load() != draining || !s.drain_since.load()))
            s.drain_since.store(mono_ms(), std::memory_order_release);
        s.state.store(to, std::memory_order_release);
    }
    const HostConfig& config_;
    Page& page_;
    Log& log_;
    std::mutex mutex_;
    rl::Node* node_ = nullptr;
    std::map<std::pair<std::string, uint64_t>, uint64_t> counters_;
    uint64_t passed_[max_stores] = {};   // the start of the last drain whose end was logged
};

std::string describe(const rl::Report& r, const Page& page) {
    std::ostringstream out;
    for (size_t i = 0; i < r.stores.size(); ++i) {
        const auto& s = r.stores[i];
        out << "store name=" << s.name << " state=" << state_name(s.state) << " cause=" << cause_name(s.reason)
            << " records=" << s.records << " attached=" << (i < page.stores ? page.slot[i].attached.load() : 0);
        if (s.state == rl::State::draining) {   // how long its gate stays open; 0 once it has closed
            const uint64_t since = i < page.stores ? page.slot[i].drain_since.load() : 0, now = mono_ms();
            const uint64_t limit = page.drain_ms.load(), gone = now > since ? now - since : 0;
            out << " drain_left_ms=" << (since && gone < limit ? limit - gone : 0);
        }
        out << " corrupt=" << s.corrupt << " merge_refused=" << s.merge_refused << " merge_invalid=" << s.merge_invalid
            << " commits=" << s.commits << " aborts=" << s.aborts << " in_doubt=" << s.in_doubt
            << " link_allowance=" << s.link.allowance << " link_fixed=" << s.link.fixed << " link_used=" << s.link.used
            << " link_peak=" << s.link.peak << " link_refused=" << s.link.refused << '\n';
        for (size_t k = 0; k < s.classes.size(); ++k) {
            const auto& c = s.classes[k];
            out << "class store=" << s.name << " index=" << k << " used=" << c.used << " limit=" << c.limit
                << " records=" << c.records << " tombstones=" << c.tombstones << " refused=" << c.refused
                << " held=" << c.held << '\n';
        }
    }
    for (const auto& p : r.peers)
        out << "peer node=" << p.node << " linked=" << p.linked << " left=" << p.left
            << " cause=" << cause_name(p.last_down) << " links=" << p.links << " losses=" << p.losses << '\n';
    return out.str();
}
// Requests that are refused or unknown may come from anybody who can connect,
// so only a few of their lines are logged in one second. The rest is counted,
// and the log's queue keeps its room for what happens to the stores.
class Unwanted {
public:
    bool logged(uint64_t now) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (now - since_ >= 1000) {
            since_ = now;
            lines_ = 0;
        }
        if (lines_ < 4) {
            ++lines_;
            return true;
        }
        ++unlogged_;
        return false;
    }
    // How many were not logged since the last answer; 0 within a second of it
    // unless this is the end.
    uint64_t take(uint64_t now, bool end) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!unlogged_ || (!end && now - taken_ < 1000)) return 0;
        taken_ = now;
        return std::exchange(unlogged_, 0);
    }

private:
    std::mutex mutex_;
    uint64_t since_ = 0, taken_ = 0, unlogged_ = 0;
    unsigned lines_ = 0;
};
struct AtEnd {
    std::function<void()> act;
    ~AtEnd() { act(); }
};
}  // namespace

void run(const HostConfig& config, Page& page, std::unique_ptr<Endpoint> opened, Channel* channel, const Life& life) {
    Log log(config.log, page.log_failures);
    Host host(config, page, log);
    page.pid.store(static_cast<uint32_t>(getpid()));
    page.drain_ms.store(config.drain_ms, std::memory_order_release);   // before any state: the workers judge a drain by it
    log.line("event=owner_start epoch=" + std::to_string(life.epoch) + " stores=" + std::to_string(page.stores) +
             " apart_workers=" + std::to_string(config.apart_workers) +
             " apart_operator=" + std::to_string(config.apart_operator) + " drain_ms=" + std::to_string(config.drain_ms));

    std::mutex node_mutex;                 // guards the pointer; held across the operator's calls
    std::unique_ptr<rl::Node> node;
    std::unique_ptr<Endpoint> endpoint;    // one that serves
    const uint64_t started = mono_ms();
    Unwanted unwanted;
    auto count_unwanted = [&](bool end) {
        if (const uint64_t n = unwanted.take(mono_ms(), end)) log.line("event=operator_unlogged count=" + std::to_string(n));
    };
    const Control control{
        [&] {
            std::lock_guard<std::mutex> guard(node_mutex);
            std::ostringstream out;
            out << "owner pid=" << getpid() << " epoch=" << life.epoch << " uptime_s=" << (mono_ms() - started) / 1000
                << " config_differs=" << unsigned(page.differs.load()) << " log_failures=" << page.log_failures.load()
                << " apart_workers=" << config.apart_workers << " apart_operator=" << config.apart_operator
                << " drain_ms=" << page.drain_ms.load() << '\n';
            if (node) return out.str() + describe(node->report(), page) + host.counters();
            for (const auto& s : config.node.spec.stores)
                out << "store name=" << s.name << " state=failed cause=config records=0\n";
            return out.str();
        },
        [&] {
            std::lock_guard<std::mutex> guard(node_mutex);
            if (!node) return std::string("unavailable\n");
            node->serve_alone();
            return std::string("ok\n");
        },
        [&](const std::string& request, const std::string& caller, bool allowed) {
            if ((!allowed || request == "unknown") && !unwanted.logged(mono_ms())) return;
            log.line("event=operator request=" + request + " caller=" + one_word(caller) + " allowed=" + std::to_string(allowed),
                     request != "serve-alone");
        },
        [&](const std::string& request, const std::string& caller) {
            log.line("event=operator_expired request=" + request + " caller=" + one_word(caller), request != "serve-alone");
        },
        [&] {   // report takes the lock that serve_alone needs, so a long wait for it is over before the caller is looked at
            std::lock_guard<std::mutex> guard(node_mutex);
            if (node) (void)node->report();
        }};
    // The one way out, also for an exception. The endpoint's thread uses what
    // is declared above, so it ends first, before the node is stopped.
    const AtEnd way_out{[&] {
        if (endpoint) endpoint->stop();
        count_unwanted(true);
        if (channel) channel->stop();
        if (node) node->stop();
        host.refresh();
        host.hosts(nullptr);
        page.beat_ms.store(0, std::memory_order_release);
        log.line("event=owner_leave epoch=" + std::to_string(life.epoch));
    }};
    // One that cannot serve is as good as none and does not end the owner.
    auto take = [&](std::unique_ptr<Endpoint> offered) {
        if (!offered) return false;
        try {
            offered->serve(control);
        } catch (...) {
            offered->stop();
            return false;
        }
        endpoint = std::move(offered);
        return true;
    };
#ifdef _WIN32
    // The operator command does not send anything to a pipe of that name that
    // a process of another account serves.
    if (!take(std::move(opened))) log.line("event=endpoint_failed operator_command=refuses_pipe_of_other_account");
#else
    if (!take(std::move(opened))) log.line("event=endpoint_failed");
#endif
    uint64_t asked = mono_ms();
    auto try_endpoint = [&] {
        if (endpoint || !life.reopen || mono_ms() - asked < 5000) return;
        asked = mono_ms();
        std::unique_ptr<Endpoint> offered;
        try { offered = life.reopen(); } catch (...) { return; }
        if (take(std::move(offered))) log.line("event=endpoint_open");
    };

    std::string last;
    unsigned wait_ms = 1000, turn = 0;
    for (bool leaving = false; !leaving;) {
        try_endpoint();
        count_unwanted(false);
        if (!node) {
            std::unique_ptr<rl::Node> made;
            std::string why;
            try {
                rl::NodeConfig c = config.node;
                c.spec.generation = fresh_generation();
                made = std::make_unique<rl::Node>(std::move(c), host);
                host.hosts(made.get());
                made->start();
                std::lock_guard<std::mutex> guard(node_mutex);
                node = std::move(made);
            } catch (const std::system_error&) {   // its text can hold a path
                why = "system";
            } catch (const std::exception& e) {
                why = one_word(e.what());
            } catch (...) {
                why = "internal";
            }
            if (!node) {   // enrollment or bind: Failed, said once for each reason, and tried again
                host.hosts(nullptr);
                made.reset();
                host.all_failed();
                if (why != last) log.line("event=start_failed reason=" + why);
                last = why;
                page.beat_ms.store(mono_ms(), std::memory_order_release);
                for (unsigned waited = 0; waited < wait_ms && !leaving; waited += 250) {
                    leaving = life.leave(250);
                    page.beat_ms.store(mono_ms(), std::memory_order_release);
                    try_endpoint();
                    count_unwanted(false);
                }
                wait_ms = std::min(wait_ms * 2, 30000u);
                continue;
            }
            host.refresh();
            if (channel) channel->serve(*node, page);
        }
        host.refresh();
        host.drains_passed(mono_ms());
        if (turn++ % 4 == 0) {
            // report takes the engine's lock. If something never gives it
            // back, this thread stops here, the beat goes stale and the gate
            // closes.
            const rl::Report r = node->report();
            for (size_t i = 0; i < r.stores.size() && i < page.stores; ++i) page.slot[i].records.store(r.stores[i].records);
        }
        page.beat_ms.store(mono_ms(), std::memory_order_release);
        leaving = life.leave(250);
    }
}
}  // namespace ro
