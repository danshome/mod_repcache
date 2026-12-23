# Replicated stores

**No released build has these directives yet.** They are built only with a test stand-in for the store
node (`-DREPCACHE_STAND_IN=ON`), which keeps local stores and has no peers. Such a build is for tests and
the packager refuses it. On Linux and macOS `bash ci/unix.sh hosting` builds it and runs its tests, and
`bash ci/unix.sh` without an argument runs them after those of the module. On Windows
`./ci/windows.ps1 -Hosting` does.

## What a store is

A store is a named set of records that each server holds a full copy of. One process per Apache parent,
the *owner*, holds every store of the server and outlives workers and graceful reloads. Workers never
talk to it: they read a small shared page that says which stores serve, and a host that requires a store
answers 503 until the store serves. The first release supports exactly two servers.

Every required directive, and the owner's own account, for one of two servers:

```apache
RepCacheNode 1
RepCacheNodePeer 2 "conf/peer-2"
RepCacheNodeLog "logs/store"
RepCacheNodeUser repcache-store

<RepCacheStore sessions>
    RepCacheStoreBinding example-v1
    RepCacheStoreClass small 64M 4K
</RepCacheStore>

<VirtualHost *:443>
    ServerName www.example.com
    RepCacheRequire sessions
</VirtualHost>
```

`RepCacheNodeUser` is for Unix, in a server that is started as root: without it the owner runs as `User`,
with a warning. The other server has `RepCacheNode 2` and `RepCacheNodePeer 1` with its own enrollment
directory. Relative paths are taken from `ServerRoot`.

## Directives

All of them belong to the main server, except `RepCacheRequire` and `RepCacheHealthPath`, which belong to a
server or a virtual host. A virtual host requires the main server's stores and its own, and has the main
server's health paths and its own.

| Directive | Meaning | Default |
| --- | --- | --- |
| `RepCacheNode <1-65535>` | This node's number | required |
| `RepCacheNodePeer <number> <directory>` | The other server and its enrollment directory. This release takes it only once: the configuration test refuses a second one, because it supports exactly two servers | none |
| `RepCacheNodeSetting available\|strict` | `available`: a server that is left alone keeps serving. `strict`: it stops. `strict` needs a peer | `available` |
| `RepCacheNodeTiming <field> <ms>` | One time bound of the peer link, by its name: `peer_wait`, `startup_wait`, `backoff_min`, `backoff_max`, `touch_batch`, `keepalive`, `refresh`, `refresh_stagger`, `resume_wait`, `exchange_stall`, `busy_retry` or `sweep`; or `drain`, the drain limit, which the owner keeps. See below | the link's own; `drain` 60000 |
| `RepCacheNodeChunk <bytes>` | Size of a link frame, 1024 to 64M | 64K |
| `RepCacheNodeRotate <seconds>` | Age of a link key before it is replaced, 3600 or more | 60 days |
| `RepCacheNodeLog <prefix>` | The owner's log, `<prefix>_YYYYMMDD.log` | required |
| `RepCacheNodeEndpoint <path or pipe>` | Where the operator command connects. On Unix a socket path of at most 100 bytes; on Windows `\\.\pipe\<name>`, at most 200 bytes | `repcache-store.sock` in the runtime directory; `\\.\pipe\repcache-store` |
| `RepCacheNodeUser <account>` | Unix only. The owner's account: a name, or `#` and the number of an existing account. Never root | `User` |
| `RepCacheNodeOperator <account>` | Unix only. The one account that may use the operator command, written the same way. May be root | the account that starts Apache |
| `RepCacheNodeHelper <path>` | Windows only. The program that runs the owner | `repcache-pair.exe` beside `httpd.exe` |
| `<RepCacheStore name>` | One store. A name is 1 to 64 of `A-Za-z0-9_.-`; a node holds at most 256 stores | |
| `RepCacheRequire <store> [client]` | 503 unless the store serves, or drains within its drain limit, and, with `client`, a client is attached. Repeatable | none |
| `RepCacheHealthPath <path>` | A path that the load balancer checks: 503 unless every store the host requires serves fully. Only in a host that requires a store. Repeatable, at most 16 in a host with the main server's. See [Health path and draining](#health-path-and-draining) | none |

Inside `<RepCacheStore>`:

| Directive | Meaning | Default |
| --- | --- | --- |
| `RepCacheStoreBinding <text>` | The identity a client must present, 1 to 255 bytes | required |
| `RepCacheStoreClass <name> <budget> <largest value>` | A class of records, its memory budget and its largest value. At least one | required |
| `RepCacheStoreContext <exact name> <class>` | The class of one context | |
| `RepCacheStoreDefault <class>` | The class of every other context | the first class |
| `RepCacheStoreLimits <context bytes> <key bytes>` | The largest context and key, each 1 to 65535 | 255 and 1024 |
| `RepCacheStoreLifetime <seconds>` | How far ahead an expiry may lie | 86400 |
| `RepCacheStoreRetention <seconds>` | How long a delete is remembered | lifetime + tolerance + 2 x grace + 1 |
| `RepCacheStoreTolerance <seconds>` | How far the clocks of the servers may differ. Not 0 with a peer | 5 |
| `RepCacheStoreGrace <seconds>` | How long an expired record is held before it is removed. Retention must be more than twice this | 60 |
| `RepCacheStoreLinkAllowance <bytes>` | Memory for the store's links, beside its class budgets | the larger of 1M and an eighth of the budgets |

Sizes take a `K`, `M` or `G` suffix.

**Time bounds.** `peer_wait` is at most 1200 ms, because Apache gives a process it started 3 seconds to
end and a planned leave takes up to twice `peer_wait`. `resume_wait` must be less than 6 x `peer_wait`.
With the default `resume_wait` of 3000 ms, a `peer_wait` of 500 ms or less therefore needs a lower
`resume_wait` too, or the configuration test refuses it. `drain` is 1 to 3600000 ms; it is not a bound of
the link but of the gate, and is kept by the owner.

**Two kinds of mistake.** A mistake that cannot be a store or a node at all stops the configuration test
(`httpd -t`): bad syntax, a missing required directive, a duplicate, a second `RepCacheNodePeer`, a
reference to a class or store that is not defined, or an owner account that is not allowed. Settings that
can be read but that a store refuses, such as no class or a retention that is too short, leave that store
existing in the *failed* state: Apache starts, the error log says `store <name> will be failed: <reason>`,
and hosts that require the store answer 503.

## Process life

**Restarts differ.** On Linux and macOS a hard restart (`apachectl restart`, `SIGHUP`) ends the owner and
starts an empty one, and only a graceful reload keeps the copy. On Windows every restart is graceful, so
`httpd -k restart` keeps the copy too; only a stop and a start empty it.

| Event | Linux and macOS | Windows |
| --- | --- | --- |
| `httpd -t`, the first configuration pass, `-k` control commands | Nothing starts | Nothing starts |
| Start | The owner starts at the end of the start | Same |
| A worker ends or crashes | The copy is kept | Same |
| Graceful reload | The copy is kept | Same |
| Hard restart | The owner leaves; a new, empty one starts | The copy is kept |
| Stop, `graceful-stop` | A planned leave, then an end by force if it is late | Same |
| The owner dies | 503 at once or within 2 s; a new owner after 0, 1, 2, 4, 8, 16, then 30 s | Same |
| The owner hangs | 503 within about 3 s; the owner is ended and replaced after 40 to 50 s, then as above | Same |
| The owner cannot be started | 503; tried again about every 10 s | 503; tried again every 30 s |
| The operator endpoint cannot be opened | The stores run without the operator command, and it is tried again; see below | Same |
| The parent is killed | The owner sees it within about 100 ms and makes a planned leave | Same |
| `-X` (one process) | The owner runs, not supervised | The owner runs and is replaced if it dies |

The pause before a new owner grows with each owner that dies early. It starts again after an owner that
ran 60 s. A replaced owner starts empty and takes its copy from the peer. On Windows the parent itself
waits out the last pause before it starts an executable that cannot have waited: one of another version,
one the system cannot run, or one that ended within 1 s of its start three times in a row.

On Linux, a module file that was replaced on disk needs a full stop and start of Apache, not a reload or
a restart.

`ChrootDir` is not applied to the owner. It runs with the server's file system view, under its own
account.

## The gate

`RepCacheRequire` is checked before any other module sees the request. It reads the shared page and
nothing else: no lock, no file and no call to the owner, so a worker never waits for it. Without a page,
with a heartbeat older than 2 s, with an unknown store or an unknown state it answers
`503 store not ready`. A store that drains is admitted until its drain limit, except on a health path: see
[Health path and draining](#health-path-and-draining). A host without `RepCacheRequire` is not touched.

Known limits:

- A request that was admitted goes on, also when the store stops serving meanwhile.
- A request whose `Host` names no virtual host is judged by the requirements of the host Apache gives it,
  usually the first one of its address.
- Requests that the gate refuses never reach rule engines or other modules, so they are absent from
  their logs. Apache's access log has them.
- `client` cannot be met yet: there is no client channel, so a host with `RepCacheRequire <store> client`
  answers 503.
- A machine that stalls for more than 2 s answers 503 for that time.

## Health path and draining

A store *drains* on a node that may still read it but no longer write it: of two servers, the one that is
not the writer, while it cannot follow the writer. Such a node should get no new clients, but the clients
it already has may finish what they do. That is what the health path and the drain limit are for.

```apache
RepCacheNodeTiming drain 60000

<VirtualHost *:443>
    ServerName www.example.com
    RepCacheRequire sessions
    RepCacheHealthPath /health.html
</VirtualHost>
```

**The health path.** A request for a path given with `RepCacheHealthPath` answers `503 store not ready`
unless every store the host requires serves fully, with a live owner. A store that drains, joins, is
frozen or has failed closes it at once. Otherwise the request goes on like any other and reaches the page
behind it, which may be a page of a backend. The check is made where the gate is made, so a refused
request never reaches the backend. Point the load balancer's health check at this path, and set the load
balancer so that a node that fails the check gets no new clients but keeps those it has. Make the drain
limit longer than the time the load balancer takes to notice, plus the time clients need to finish.

- `RepCacheHealthPath` needs a host that requires a store. The configuration test refuses it in a host, or
  in the main server, without `RepCacheRequire`, because nothing would ever close it there.
- The load balancer's check must send the name of that host, in the `Host` header and, over TLS, as the
  server name. Apache gives an HTTP/1.0 request without a `Host` header, or a request with a name that no
  host has, to the first virtual host of the address, and there the path is an ordinary page that may
  answer 200. It answers an HTTP/1.1 request without a `Host` header with 400.
- It is matched against the path of the request as it was received, except that Apache has already made
  leading slashes one and, on Windows, turned `\` into `/`: exactly, by case, and before Apache decodes it
  or takes out `.` and `..` segments. A query is not part of the path. `/Health.html`, `/%68ealth.html` or
  `/x/../health.html` is another path, and an ordinary gated page. Name the path that the load balancer
  asks for, exactly as it sends it, not one that a redirect or rewrite leads to.
- A path is 1 to 1024 bytes and begins with `/`. It has only ASCII letters, digits and
  `/-._~!$&'()*+,;=:@`, no `.` or `..` segment, and no empty segment except at the end: `/a/` is taken,
  `//a` and `/a//b` are not. The configuration test refuses any other path, on every platform: a client, a
  proxy or Apache may change it on the way, and then it would be judged as an ordinary page.
- A host may have up to 16, counting those of the main server.

**Draining.** Only the store node puts a store into draining; neither Apache nor the owner does. Nothing in
this repository does so yet except the test stand-in, so the 503 of a draining node cannot be seen on real
servers until there is replication.

While a store drains, the other gated requests of the hosts that require it keep working
until the drain limit, `RepCacheNodeTiming drain`, has passed since the store began to drain. After that
they answer 503 too. The owner writes the moment the store began to drain into the shared page, so every
worker closes at the same moment, also the workers that a graceful reload starts. The limit is the one the
running owner was started with: like the other store settings, a new value takes effect at a full restart.
A store that serves again opens every path, and a later drain has its own limit. A store that joins, is
frozen or has failed answers 503 on every gated path at once.

`report` shows the limit as `drain_ms` on the `owner` line, and a draining store as `state=draining` with
`drain_left_ms`, the time until its gated requests answer 503; 0 once they do. The owner's log has the
`state` line when the store begins to drain, and `event=drain_passed store=<name> drain_ms=<limit>` once
the limit has passed.

**Checking it.** On each node, ask for the health URL from the node itself, so that the load balancer is
not in between, with the name of the host that has the directive:

```sh
curl -s -o /dev/null -w '%{http_code}\n' --resolve www.example.com:443:127.0.0.1 https://www.example.com/health.html
```

In place of `127.0.0.1` use an address that the virtual host listens on. On Windows use `curl.exe` and
`-o NUL`.

The node that serves fully answers 200. On the node that is not the writer, while it drains, the same
command answers 503, `report` there shows the store `draining`, and an ordinary page of the host still
answers 200 until `drain_left_ms` reaches 0. If the health URL answers 200 on a node whose store drains,
the path or the host name is not the one with `RepCacheHealthPath`.

## Accounts and directories

On Unix the owner runs under `RepCacheNodeUser`, or under `User` when it is not given. It is never root and
never in group 0: an account whose primary group or any supplementary group is 0 is refused by the
configuration test. A server that is not started as root runs the owner under its own account, and then
`RepCacheNodeUser` and `RepCacheNodeOperator` may only name that account.

The owner's account needs to write the log directory and to read and write its enrollment directory.
Nothing else needs to reach them. After a change of `RepCacheNodeUser`, give the existing logs and
enrollment directories to the new account before the server starts again.

Separate accounts are what keeps a worker that was taken over away from the stores. When the owner and the
request workers share an account, such a worker can disturb the owner. When the operator and the workers
share one, such a worker can use the operator command. The error log warns of both at each start with new
settings.

The operator's socket is made with mode 0600 and given to the operator's account, and the owner checks the
account of each caller. Its directory must belong to root or to the account that starts Apache, and must
not be writable by its group or by others, or no endpoint is opened. Only those accounts may be able to
write that directory.

The accounts are part of the store settings. A graceful reload does not change them, so an operator
account that was taken away keeps its access until a full restart. The error log says so.

On Windows the owner runs under the server's account, and `RepCacheNodeUser` and `RepCacheNodeOperator`
are refused. The operator command is open to elevated administrators and to the system account. The
error log warns of this at each start with new settings.

## When the endpoint is taken

If something else holds the endpoint's name, such as a file, a socket that answers or a pipe of another
program, the stores run without the operator command. The error log says
`repcache: store owner: endpoint path is taken`, or another reason, and whether it is tried again. The
owner's log has `event=endpoint_failed`, and `event=endpoint_open` once it has one. A socket file that
nobody listens on any more is removed and replaced.

On Windows that line reads `event=endpoint_failed operator_command=refuses_pipe_of_other_account`. Before
it sends anything, the operator command looks at the process that serves the pipe. Unless that process
runs as the system account, as the command's own account or as an elevated administrator, the command
sends nothing, says that the pipe is served by another account, and ends with 3.

An owner tries again every 5 s, except on Unix in a server that is started as root: there the owner has
given up root and cannot open the endpoint itself, so the parent opens it for the owner at its next look,
about every 10 s. With `-X` that server has no such look, and the endpoint waits for a restart.

While an old server is still ending, its owner can answer on a shared endpoint path. The `pid` in the
`owner` line of `report` tells which owner answered.

## Logs

The owner writes its own log, `<prefix>_YYYYMMDD.log` by UTC day. It opens the file for each batch of
lines and closes it again, so the file can be rotated, moved or deleted at any time. Lines carry fixed
labels, store names, counts, timings, states and reason codes only, never a context, key, value or path:

```text
2026-01-01T00:00:00Z pid=4242 event=owner_start epoch=1 stores=1 apart_workers=1 apart_operator=1 drain_ms=60000
2026-01-01T00:00:01Z pid=4242 event=state store=sessions state=serving cause=merged records=0
```

The owner's own events are `owner_start`, `owner_leave`, `start_failed` (with `reason`),
`endpoint_failed`, `endpoint_open`, `drain_passed` (the drain limit of a store has passed),
`operator` (each request, its caller and whether it was allowed),
`operator_expired` (a request whose caller had stopped waiting, not carried out) and `operator_unlogged`
(refused or unknown requests that were only counted). The node adds its own: `state`, the link's events
and the store's. Lines wait in a bounded queue and are never waited for. When some are lost, because the
queue was full or the file could not be written, the next line that is written carries `lost=<n>`. A log
that cannot be written is reported in Apache's error log.

States: `failed`, `joining`, `serving`, `frozen`, `draining`. `serving` opens the gate and the health path;
`draining` opens the gate until the drain limit and never the health path.

Causes: `none`, `start`, `config`, `link_allowance`, `merged`, `quorum`, `alone`, `by_operator`,
`peer_lost`, `no_majority`, `partial_link`, `relinked`, `stale_copy`, `unsynced`, `leave` for changes of
state; `lost`, `closed`, `planned`, `version`, `node`, `members`, `clock`, `setting`, `pin`,
`hello_timeout`, `peer_wait`, `proposal_timeout`, `outcome_timeout`, `exchange_stalled`, `keepalive`,
`bad_frame`, `bad_item`, `corrupt_item`, `resume_failed`, `rotation_conflict`, `queue_full` for a link
that went down or was refused; `absent` and `shape_binding`, `shape_classes`, `shape_contexts`,
`shape_limits`, `shape_retention`, `shape_lifetime`, `shape_tolerance` for a store the peer refused.

Apache's error log has the parent's side: `store owner <pid> started, epoch <n>, delay <ms> ms`, `ended
with status`, `ended unseen`, `shows no life, ending it`, `cannot be started`, and a changed configuration.

## The operator command

```sh
repcache-pair --store ENDPOINT report
repcache-pair --store ENDPOINT serve-alone
```

`report` prints one `owner` line (`pid`, `epoch`, `uptime_s`, `config_differs`, `log_failures`, the two
`apart_` flags and `drain_ms`), then a `store` line for each store (with `drain_left_ms` while it drains),
a `class` line for each class, a `peer` line for each peer and `counter` lines for the events.
`serve-alone` tells the stores of this node to serve without the peer.

| Exit code | Meaning |
| --- | --- |
| 0 | Done |
| 2 | Wrong arguments |
| 3 | The owner cannot be reached with this account, or its answer did not arrive whole. On Windows also: the pipe is served by another account, and nothing was sent |
| 4 | Refused: this account may not use the command, or the request is unknown |
| 5 | No node to instruct, because the owner could not start one |

**Exit code 3 from `serve-alone` means the outcome is unknown:** the stores may or may not have been told.
Run `report` before any other node is told to serve alone.

Do not use `serve-alone` while the peer still serves and clients can reach it. Both servers would then
serve apart and take writes that the other does not have. Use it only when the peer is known to be down or
cut off from the clients.

## Changing settings and members

The settings of the stores and the node, accounts included, are compared at each graceful reload. If they
changed, the running owner keeps its settings and its records, the error log says so, and `report` shows
`config_differs=1`. The new settings take effect at a full restart. `RepCacheRequire` is not part of them
and changes at any reload; a host that requires a store only the new settings define answers 503.

Change one node at a time:

1. On the first node, change the settings, check them with `httpd -t`, then stop and start Apache. On
   Linux and macOS `apachectl restart` will do; on Windows stop and start the service.
2. Wait until `report` shows every store `serving` on that node.
3. Then do the same on the other node.

## Memory

Plan for the sum of all class budgets and link allowances, times 1.25, plus a fixed base for the process
itself. Budgets are counted limits, not memory that is claimed at the start.

## Windows

- `repcache-pair.exe` runs the owner, so it is what listens for the peer. Give it, not `httpd.exe`, the
  firewall rule for the peer's port.
- Each Apache service on one machine needs its own `RepCacheNodeEndpoint`.
- The running owner keeps `repcache-pair.exe` in use. Stop the Apache service before that file is replaced.
- `repcache-pair.exe --owner` is started only by the module of the same version. Started by hand it says so
  and ends with 2.
