// SPDX-License-Identifier: Apache-2.0
// The owner's main loop in this process, with a stand-in node and an endpoint
// that the test calls itself. Run under the sanitizers.
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

#include "ro_owner.hpp"
#include "rs_check.hpp"

namespace {
namespace fs = std::filesystem;
struct Seen {
    std::atomic<bool> ready{false}, stopped{false};
    std::atomic<unsigned> reports{0};
    ro::Control control;
};
// Asks for a report without a pause until it is stopped, so a run that took
// away what the Control uses too early is seen by the sanitizers.
struct Bell : ro::Endpoint {
    explicit Bell(Seen& s) : seen(s) {}
    ~Bell() override { CHECK(seen.stopped); }
    void serve(ro::Control c) override {
        seen.control = c;
        seen.ready = true;
        thread = std::thread([this, c] {
            while (!done) {
                CHECK(ro::answer("report", "uid:0", true, c).find("owner pid=") == 0);
                ++seen.reports;
            }
        });
    }
    void stop() override {
        done = true;
        if (thread.joinable()) thread.join();
        seen.stopped = true;
    }
    Seen& seen;
    std::atomic<bool> done{false};
    std::thread thread;
};
// Opened, but its thread cannot be started.
struct Mute : ro::Endpoint {
    explicit Mute(Seen& s) : seen(s) {}
    void serve(ro::Control) override { throw std::runtime_error("no thread"); }
    void stop() override { seen.stopped = true; }
    Seen& seen;
};
// Asks nothing by itself; the test uses the Control.
struct Idle : ro::Endpoint {
    explicit Idle(Seen& s) : seen(s) {}
    void serve(ro::Control c) override { seen.control = c; seen.ready = true; }
    void stop() override { seen.stopped = true; }
    Seen& seen;
};
// Uses the node from its own thread until it is stopped, and is stopped after
// the endpoint and before the node.
struct Line : ro::Channel {
    explicit Line(Seen& s) : endpoint(s) {}
    void bind() override {}
    void serve(rl::Node& n, ro::Page& page) override {
        node = &n;
        page.slot[0].attached = 1;
        thread = std::thread([this] {
            while (!done) reads += node->read(0, "c", "k").result == rl::Result::missing;
        });
    }
    void stop() override {
        CHECK(endpoint.stopped && node && node->state(0) == rl::State::serving);
        done = true;
        thread.join();
        stopped = true;
    }
    Seen& endpoint;
    rl::Node* node = nullptr;
    std::atomic<unsigned> reads{0};
    std::atomic<bool> done{false};
    bool stopped = false;
    std::thread thread;
};
template <class F> bool wait_for(F f, int ms = 5000) {
    for (int i = 0; i < ms / 5; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
}
std::string all(const fs::path& dir) {
    std::ostringstream out;
    for (const auto& e : fs::directory_iterator(dir))
        if (e.is_regular_file()) out << std::ifstream(e.path()).rdbuf();
    return out.str();
}
size_t count(const std::string& in, const std::string& what) {
    size_t n = 0;
    for (size_t at = in.find(what); at != std::string::npos; at = in.find(what, at + 1)) ++n;
    return n;
}
uint64_t lost(const std::string& in) {
    uint64_t n = 0;
    for (size_t at = in.find(" lost="); at != std::string::npos; at = in.find(" lost=", at + 1))
        n += std::strtoull(in.c_str() + at + 6, nullptr, 10);
    return n;
}
ro::HostConfig config(const fs::path& dir, const std::string& enrollment) {
    ro::Builder b;
    CHECK(b.node("RepCacheNode", {"1"}).empty() && b.node("RepCacheNodeLog", {(dir / "store").string()}).empty());
    if (!enrollment.empty()) CHECK(b.node("RepCacheNodePeer", {"2", enrollment}).empty());
    CHECK(b.begin_store("s").empty() && b.store("RepCacheStoreBinding", {"b"}).empty());
    CHECK(b.store("RepCacheStoreClass", {"only", "1M", "4096"}).empty() && b.end_store().empty() && b.finish().empty());
    return b.config;
}
}  // namespace

int main() {
    const fs::path dir = fs::temp_directory_path() / ("ro_run_" + std::to_string(ro::mono_ms()));
    fs::create_directory(dir);
    auto life_of = [](uint32_t epoch, std::atomic<bool>& stop) {
        ro::Life life;
        life.epoch = epoch;
        life.leave = [&stop](unsigned ms) { return wait_for([&] { return stop.load(); }, static_cast<int>(ms)); };
        return life;
    };
    {   // joining, then serving by the operator, then the planned leave
        const fs::path own = dir / "first";
        fs::create_directory(own);
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 1);
        const ro::Need s = ro::need(&page, "s", false);
        std::atomic<bool> stop{false};
        Seen bell;
        const ro::Life life = life_of(1, stop);
        std::thread owner([&] { ro::run(c, page, std::make_unique<Bell>(bell), nullptr, life); });
        CHECK(wait_for([&] { return bell.ready && page.slot[0].state.load() == 1; }));
        CHECK(!ro::admits(&page, s, ro::mono_ms()));
        CHECK(ro::answer("serve-alone", "uid:9", false, bell.control) == "refused\nend\n");
        CHECK(page.slot[0].state.load() == 1);
        CHECK(ro::answer("other", "uid:0", true, bell.control) == "unknown request\nend\n");
        CHECK(wait_for([&] { return ro::answer("serve-alone", "uid:0", true, bell.control) == "ok\nend\n"; }));
        CHECK(wait_for([&] { return ro::admits(&page, s, ro::mono_ms()); }));
        const uint64_t beat = page.beat_ms.load();
        CHECK(wait_for([&] { return page.beat_ms.load() > beat; }));
        const std::string report = ro::answer("report", "uid:0", true, bell.control);
        CHECK(report.find("store name=s state=serving cause=by_operator records=0 attached=0") != std::string::npos);
        CHECK(report.find("class store=s index=0 used=0 limit=1048576") != std::string::npos);
        CHECK(report.find("counter event=state cause=by_operator value=1") != std::string::npos);
        stop = true;
        owner.join();
        CHECK(bell.stopped && bell.reports > 0);
        CHECK(!ro::admits(&page, s, ro::mono_ms()) && page.beat_ms.load() == 0 && page.slot[0].state.load() == 3);
        const std::string log = all(own);
        CHECK(count(log, "event=owner_start epoch=1 stores=1 apart_workers=0 apart_operator=0") == 1);
        CHECK(count(log, "event=state store=s state=serving cause=by_operator records=0") == 1);
        CHECK(count(log, "event=owner_leave epoch=1") == 1 && count(log, "endpoint_failed") == 0);
    }
    {   // every request is noted before anything else is done about it
        std::string steps;
        ro::Control c;
        c.report = [&] { steps += "report "; return std::string("r\n"); };
        c.serve_alone = [&] { steps += "alone "; return std::string("ok\n"); };
        c.used = [&](const std::string& request, const std::string&, bool allowed) { steps += request + (allowed ? "+ " : "- "); };
        c.expired = [&](const std::string& request, const std::string&) { steps += request + "! "; };
        c.settle = [&] { steps += "settle "; };
        const auto asked = [&](const std::string& line, bool allowed, const std::function<bool()>& there = {}) {
            steps.clear();
            return ro::answer(line, "uid:0", allowed, c, there);
        };
        const std::string soon = std::to_string(ro::mono_ms() + 9000), past = std::to_string(ro::mono_ms());
        CHECK(asked("report", true) == "r\nend\n" && steps == "report+ report ");
        CHECK(asked("report " + soon, true) == "r\nend\n" && steps == "report+ report ");
        CHECK(asked("serve-alone", true) == "ok\nend\n" && steps == "serve-alone+ settle alone ");
        CHECK(asked("serve-alone " + soon, true, [] { return true; }) == "ok\nend\n" && steps == "serve-alone+ settle alone ");
        for (const std::string& line : {std::string("report"), std::string("serve-alone"), "serve-alone " + soon, "serve-alone " + past})
            CHECK(asked(line, false) == "refused\nend\n" && steps == line.substr(0, line.find(' ')) + "- ");
        CHECK(asked("stop", false) == "refused\nend\n" && steps == "unknown- ");
        for (const std::string& line : std::vector<std::string>{"stop", "", "serve-alone ", "serve-alone x", "serve-alone  " + soon,
                                                                "serve-alone " + soon + " ", "serve-alone " + soon + " 1", "serve-alone -1",
                                                                "serve-alone +1", "serve-alone " + std::string(20, '9'), "stop " + soon})
            CHECK(asked(line, true) == "unknown request\nend\n" && steps == "unknown+ ");
        // One whose time has passed, or that nobody waits for any more, is not
        // carried out. The look comes last, after any wait for the node.
        for (const std::string& late : {past, std::string("0"), std::to_string(ro::mono_ms() + 60000), std::string(19, '9')}) {
            CHECK(asked("serve-alone " + late, true) == "" && steps == "serve-alone+ settle serve-alone! ");
            CHECK(asked("report " + late, true) == "" && steps == "report+ report! ");
        }
        CHECK(asked("serve-alone " + soon, true, [] { return false; }) == "" && steps == "serve-alone+ settle serve-alone! ");
        CHECK(asked("serve-alone", true, [&] { steps += "look "; return false; }) == "" && steps == "serve-alone+ settle look serve-alone! ");
        c.settle = [&] { while (ro::mono_ms() < std::stoull(past) + 300) std::this_thread::sleep_for(std::chrono::milliseconds(20)); };
        CHECK(asked("serve-alone " + std::to_string(std::stoull(past) + 200), true) == "" && steps == "serve-alone+ serve-alone! ");
    }
    {   // a state is in the page when the node has said it; the main loop has no part in it
        const fs::path own = dir / "at_once";
        fs::create_directory(own);
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 7);
        std::atomic<bool> stop{false}, waits{false};
        Seen idle;
        ro::Life life;
        life.epoch = 7;
        life.leave = [&](unsigned) {
            waits = true;
            while (!stop) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            return true;
        };
        std::thread owner([&] { ro::run(c, page, std::make_unique<Idle>(idle), nullptr, life); });
        CHECK(wait_for([&] { return idle.ready && waits; }));
        CHECK(page.slot[0].state.load() == 1);
        CHECK(ro::answer("serve-alone", "uid:0", true, idle.control) == "ok\nend\n");
        CHECK(page.slot[0].state.load() == 2 && page.slot[0].cause.load() == static_cast<uint8_t>(rl::Cause::by_operator));
        CHECK(ro::answer("serve-alone 1", "uid:0", true, idle.control) == "");
        stop = true;
        owner.join();
        const std::string log = all(own);
        CHECK(count(log, "event=operator request=serve-alone caller=uid:0 allowed=1\n") == 2);
        CHECK(count(log, "event=operator_expired request=serve-alone caller=uid:0\n") == 1);
        CHECK(count(log, "cause=by_operator") == 1);
    }
    {   // a channel ends after the endpoint and before the node
        const fs::path own = dir / "channel";
        fs::create_directory(own);
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 5);
        std::atomic<bool> stop{false};
        Seen bell;
        Line line(bell);
        const ro::Life life = life_of(5, stop);
        std::thread owner([&] { ro::run(c, page, std::make_unique<Bell>(bell), &line, life); });
        CHECK(wait_for([&] { return bell.ready.load(); }));
        CHECK(wait_for([&] { return ro::answer("serve-alone", "uid:0", true, bell.control) == "ok\nend\n"; }));
        CHECK(wait_for([&] { return line.reads > 0; }));
        CHECK(ro::answer("report", "uid:0", true, bell.control).find(" attached=1 ") != std::string::npos);
        stop = true;
        owner.join();
        CHECK(line.stopped && page.slot[0].state.load() == 3);
    }
    {   // an exception out of the loop ends the endpoint before what it uses is gone
        ro::Page page{};
        ro::lay_out(page, {"s"}, 2);
        Seen bell;
        ro::Life life;
        life.epoch = 2;
        life.leave = [&](unsigned) -> bool { throw std::runtime_error("test"); };
        bool thrown = false;
        try { ro::run(config(dir, ""), page, std::make_unique<Bell>(bell), nullptr, life); }
        catch (const std::runtime_error& e) { thrown = std::string(e.what()) == "test"; }
        CHECK(thrown && bell.stopped && page.beat_ms.load() == 0);
    }
    {   // requests that are refused or unknown cannot push a state change out of the log, and all are counted
        const fs::path own = dir / "flood";     // not there yet, so what is logged stays in the queue
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 6);
        std::atomic<bool> stop{false};
        Seen quiet;
        const ro::Life life = life_of(6, stop);
        std::thread owner([&] { ro::run(c, page, std::make_unique<Idle>(quiet), nullptr, life); });
        CHECK(wait_for([&] { return quiet.ready && page.slot[0].state.load() == 1; }));
        for (int i = 0; i < 3000; ++i) {
            CHECK(ro::answer("report", "uid:9", false, quiet.control) == "refused\nend\n");
            CHECK(ro::answer("other", "uid:0", true, quiet.control) == "unknown request\nend\n");
        }
        CHECK(ro::answer("serve-alone", "uid:0", true, quiet.control) == "ok\nend\n");
        fs::create_directory(own);
        CHECK(wait_for([&] { return count(all(own), "event=operator_unlogged count=") > 0; }));
        CHECK(ro::answer("report", "uid:9", false, quiet.control) == "refused\nend\n");
        stop = true;
        owner.join();
        const std::string log = all(own);
        CHECK(count(log, "event=state store=s state=serving cause=by_operator records=0") == 1 && lost(log) == 0);
        CHECK(count(log, "event=operator request=serve-alone caller=uid:0 allowed=1") == 1);
        const size_t written = count(log, " allowed=0\n") + count(log, "request=unknown caller=uid:0 allowed=1\n");
        uint64_t unwritten = 0;
        for (size_t at = log.find("unlogged count="); at != std::string::npos; at = log.find("unlogged count=", at + 1))
            unwritten += std::strtoull(log.c_str() + at + 15, nullptr, 10);
        CHECK(written >= 4 && written < 100 && written + unwritten == 6001);
    }
    {   // nor can requests that are allowed, however many: what happens to the stores and the owner is still logged
        const fs::path own = dir / "busy";      // not there yet, so what is logged stays in the queue
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 8);
        std::atomic<bool> stop{false};
        Seen quiet;
        const ro::Life life = life_of(8, stop);
        std::thread owner([&] { ro::run(c, page, std::make_unique<Idle>(quiet), nullptr, life); });
        CHECK(wait_for([&] { return quiet.ready && page.slot[0].state.load() == 1; }));
        for (int i = 0; i < 3000; ++i) CHECK(ro::answer("report", "uid:0", true, quiet.control).find("owner pid=") == 0);
        CHECK(ro::answer("serve-alone", "uid:0", true, quiet.control) == "ok\nend\n");
        fs::create_directory(own);
        stop = true;
        owner.join();
        const std::string log = all(own);
        CHECK(count(log, "event=state store=s state=serving cause=by_operator records=0") == 1);
        CHECK(count(log, "event=operator request=serve-alone caller=uid:0 allowed=1") == 1);
        CHECK(count(log, "event=owner_leave epoch=8") == 1);
        CHECK(count(log, "request=report") + lost(log) == 3000 && lost(log) > 0);
    }
    {   // an endpoint that opens but cannot serve is as good as none
        const fs::path own = dir / "mute";
        fs::create_directory(own);
        const auto c = config(own, "");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 4);
        std::atomic<bool> stop{false};
        Seen mute;
        const ro::Life life = life_of(4, stop);
        std::thread owner([&] { ro::run(c, page, std::make_unique<Mute>(mute), nullptr, life); });
        CHECK(wait_for([&] { return page.slot[0].state.load() == 1 && page.beat_ms.load() != 0; }));
        stop = true;
        owner.join();
        CHECK(mute.stopped && count(all(own), "event=endpoint_failed") == 1);
    }
    {   // a node that cannot start: failed, said once, and the owner stays; an endpoint that opens later
        const fs::path own = dir / "third";
        fs::create_directory(own);
        const auto c = config(own, "unusable");
        ro::Page page{};
        ro::lay_out(page, {"s"}, 3);
        std::atomic<bool> stop{false};
        Seen bell;
        ro::Life life = life_of(3, stop);
        std::atomic<int> tries{0};
        life.reopen = [&]() -> std::unique_ptr<ro::Endpoint> {
            if (!tries++) throw std::runtime_error("endpoint path is taken");
            return std::make_unique<Bell>(bell);
        };
        std::thread owner([&] { ro::run(c, page, nullptr, nullptr, life); });
        CHECK(wait_for([&] { return page.slot[0].cause.load() == static_cast<uint8_t>(rl::Cause::config); }));
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        const uint64_t beat = page.beat_ms.load();
        CHECK(page.slot[0].state.load() == 0 && beat != 0 && !bell.ready);
        CHECK(wait_for([&] { return page.beat_ms.load() > beat; }));
        CHECK(wait_for([&] { return bell.ready.load(); }, 15000) && tries == 2);
        const std::string report = ro::answer("report", "uid:0", true, bell.control);
        CHECK(report.find("\nstore name=s state=failed cause=config records=0\nend\n") != std::string::npos);
        CHECK(ro::answer("serve-alone", "uid:0", true, bell.control) == "unavailable\nend\n");
        stop = true;
        owner.join();
        const std::string log = all(own);
        CHECK(count(log, "event=start_failed reason=unsafe_enrollment_path") == 1);
        CHECK(count(log, "event=endpoint_failed") == 1 && count(log, "event=endpoint_open") == 1 && bell.stopped);
    }
    {   // a log that cannot be written is counted, what fits in the queue is kept and written later
        std::atomic<uint32_t> failures{0};
        const fs::path later = dir / "later";
        ro::Log log((later / "store").string(), failures);
        for (int i = 0; i < 2000; ++i) log.line("event=x n=" + std::to_string(i));
        CHECK(wait_for([&] { return failures.load() > 0; }));
        fs::create_directory(later);
        CHECK(wait_for([&] { return count(all(later), "event=x n=0\n") == 1; }));
        log.line("event=after");
        CHECK(wait_for([&] { return count(all(later), "event=after") == 1; }));
        const std::string text = all(later);
        const size_t kept = count(text, "event=x");
        CHECK(kept >= 1024 && kept <= 2000 && (kept == 2000 || count(text, " lost=") >= 1));
    }
    {   // no line goes missing without being counted, also when a line that carried a count is itself given up
        std::atomic<uint32_t> failures{0};
        const fs::path later = dir / "counted";
        ro::Log log((later / "store").string(), failures);
        uint64_t written = 0;
        while (failures.load() < 4) log.line("event=x n=" + std::to_string(written++));
        fs::create_directory(later);
        CHECK(wait_for([&] { return count(all(later), "event=x n=0\n") == 1; }));
        log.line("event=after");
        CHECK(wait_for([&] { return count(all(later), "event=after") == 1 && all(later).back() == '\n'; }));
        const std::string text = all(later);
        CHECK(count(text, "event=x") + lost(text) == written);
    }
    {   // the end of a log does not wait for a disk that refuses it
        std::atomic<uint32_t> failures{0};
        const uint64_t before = ro::mono_ms();
        {
            ro::Log log((dir / "never" / "store").string(), failures);
            log.line("event=x");
        }
        CHECK(failures.load() > 0 && ro::mono_ms() - before < 3000);
    }
    CHECK(std::string(ro::cause_name(rl::Cause::shape_tolerance)) == "shape_tolerance");
    CHECK(std::string(ro::cause_name(rl::Cause::by_operator)) == "by_operator" && std::string(ro::cause_name(rl::Cause::pin)) == "pin");
    CHECK(std::string(ro::cause_name(static_cast<rl::Cause>(200))) == "unknown" && std::string(ro::state_name(rl::State::frozen)) == "frozen");
    fs::remove_all(dir);
    return 0;
}
