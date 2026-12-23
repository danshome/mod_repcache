// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "ro_config.hpp"
#include "ro_log.hpp"
#include "ro_page.hpp"

namespace ro {
// What clients will attach through. There is none yet: make_channel gives
// null. bind is called before the owner gives up its first account, the rest
// after. The number of attached clients is kept in Page::slot[i].attached.
struct Channel {
    virtual ~Channel() = default;
    virtual void bind() = 0;
    virtual void serve(rl::Node&, Page&) = 0;    // starts its own threads and returns
    // Every caller is answered "unavailable" and its threads are joined. Also
    // called when serve never was, because the node did not start.
    virtual void stop() = 0;
};
std::unique_ptr<Channel> make_channel(const HostConfig&);

// What the operator command reaches. Its calls may take the engine's lock, so
// they are made on the endpoint's thread and never on the owner's main one.
struct Control {
    std::function<std::string()> report;
    std::function<std::string()> serve_alone;
    std::function<void(const std::string& request, const std::string& caller, bool allowed)> used;
    // Of an allowed request that was dropped. Empty: nobody is told.
    std::function<void(const std::string& request, const std::string& caller)> expired = {};
    // Waits until the node can take an instruction at once. Empty: no wait.
    std::function<void()> settle = {};
};
// The answer to one line, "<request>" or "<request> <until>". until is the
// mono_ms() at which the caller stops waiting, and there says whether it still
// waits (empty: it does). Both are asked last, right before the request is
// carried out. One whose caller gave up is not carried out, and the result is
// empty: a caller that reports a failure may have something else done instead.
std::string answer(const std::string& line, const std::string& caller, bool allowed, const Control&,
                   const std::function<bool()>& there = {});
struct Endpoint {
    virtual ~Endpoint() = default;
    virtual void serve(Control) = 0;             // starts its own thread and returns
    // Cuts off a caller in progress and joins the thread; the Control is not
    // used after it. Also called when serve threw.
    virtual void stop() = 0;
};
// Opens the local endpoint for the operator account only. Throws
// std::runtime_error with a fixed text when it cannot.
std::unique_ptr<Endpoint> open_endpoint(const HostConfig&);
#ifdef _WIN32
// Whether the process at the server end of this pipe handle runs as the
// system account, as the account whose SID is given, or as an elevated
// administrator. Anything that cannot be found out counts as no.
bool served_by_trusted(void* pipe, const void* account);
#else
// An owner that gave up root cannot open the endpoint any more. The server's
// parent then opens it and sends it over a stream socket pair. Neither waits.
// The descriptor to close once endpoint_taken says so; -1 when it was not
// sent. Throws as open_endpoint.
int give_endpoint(const HostConfig&, int to);
bool endpoint_taken(int to);                                    // whether the other side received something since the last call
std::unique_ptr<Endpoint> take_endpoint(const HostConfig&, int from);   // null when there is none or not the configured one
#endif

struct Life {
    std::function<bool(unsigned ms)> leave;      // waits up to ms; true once the owner has to go
    uint32_t epoch = 0;
    std::function<std::unique_ptr<Endpoint>()> reopen;   // tried every 5 s while there is no endpoint; empty: never. May throw
};
// Runs the node until leave says so. Returns after the planned leave. A null
// endpoint is one that could not be opened: the node runs without it.
void run(const HostConfig&, Page&, std::unique_ptr<Endpoint>, Channel*, const Life&);
}  // namespace ro
