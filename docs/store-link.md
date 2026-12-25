# The store link

Two servers, as equals, each host the same stores and replicate them to each
other over a second authenticated link. A write takes effect on the server that
receives it and is answered at once; the change goes to the peer in the
background. When the link returns after a break, the two copies are merged by
the stamp of each change. This page describes the settings, what the link
costs, the deletion file, the states and their causes, and what the two-node
settings give up.

The store link is a library, `rl::Node` (`src/rl_node.hpp`). The Apache
module does not use it yet, and no directive sets it: the setting names here
are those of the C++ interface (`NodeConfig`, `NodeSpec`, `Timing`,
`rs::Config`), `serve_alone` is `Node::serve_alone`, and the counters such as
`torn` are fields of `Node::report`.

## Settings

### Members, node number and enrollment

- Each server has a node number from 1 to 65535. The member list names one or
  two node numbers, the server's own included.
- This release replicates between two servers. A member list of three or more
  is refused at start: every store is Failed with cause `too_many_members`.
  The wire format keeps the member list and its limit of 64, so a later
  release can add more without a new format.
- A server whose list holds only itself has no peer: its stores serve at once,
  with cause `alone`, and it keeps no deletion entries.
- A pair is enrolled once, with the pairing tool, which writes one enrollment
  directory for each side. One side of the pair listens and the other dials it.
  The same enrollment must not be used for two pairs. The keys of a pair are
  rotated on their own: once a key is older than the rotation age (60 days by
  default), both sides make new keys, exchange them over the link and use them
  from the next connection on.

### The two-node setting

- **Available** (the default): a server that loses its peer goes on serving
  alone, and the two copies are merged when the link returns.
- **Strict**: a server that loses its peer without a goodbye stops serving
  (Frozen) until the link returns and the copies are merged. Unless the
  operator tells it to serve alone (`serve_alone`), it never serves a copy
  that may be behind.

Both servers of a pair must use the same setting; a difference refuses the
link with cause `setting`.

### Chunk size

`chunk_bytes` (default 65536, at least 1024) bounds the items of one frame
sent during a merge, a background send or a touch batch. Both servers must use
the same value: a difference refuses the link with cause `setting`.

### Time bounds

All in milliseconds. None may be 0.

| Setting | Default | What it bounds |
| --- | --- | --- |
| `peer_wait` | 800 | How long a hello is waited for, and how long a closing connection may take to send what was queued for it |
| `startup_wait` | 30000 | How long an Available server that has never had an answer from its peer (its hello accepted, or a refusal) waits before it serves alone. A store that has never served and whose peer is lost, without a refusal, before its merge completes waits this long again from the loss, then serves with what it has taken; after a clock drop or a stall while the peer's pings or pongs still came (below) it waits the longer of this and `backoff_max`. A store that has served before does not start a new wait |
| `backoff_min` | 200 | The base of the wait before a new connection attempt: each wait is a random point between half the base and the base, and the base doubles after each attempt that fails, up to `backoff_max` |
| `backoff_max` | 5000 | The longest wait between attempts |
| `send_interval` | 100 | The longest a write or a touch waits before it goes to the peer |
| `keepalive` | 5000 | A link with nothing to send sends a ping after this long; one that receives nothing for twice this long is dropped |
| `refresh` | 86400000 | How often the lower node closes and remakes its link as planned |
| `refresh_stagger` | 60000 | How long a planned refresh waits again after the peer said "not now" or did not answer |
| `resume_wait` | 3000 | How long the link may take to come back after a planned refresh before that counts as a loss |
| `exchange_stall` | 10000 | How long a merge may go without progress before its link is dropped |
| `sweep` | 1000 | How often each store sweeps out what has expired |
| `leave` | 10000 | The longest a planned stop waits for the peer to acknowledge its goodbye; the stop then closes the transport, which takes up to twice `peer_wait` more |
| `accept_rest` | 100 | How long the listener rests after an accept failed for want of a resource of this process, such as file descriptors |
| `error_pause` | 50 | How long the transport pauses after an error of this process, such as a failed poll, before it goes on |
| `poll_max` | 1000 | The longest one wait of the transport for socket events lasts, whatever the next deadline |
| `rotation_retry` | 5000 | How long after a key rotation step that failed (staging, offering, promoting or retiring a key, as on a full disk) the step is tried again on the same connection; each failure writes a `rotation_failed` line with the system's error code where the failing call gives one (0 otherwise). While a key a failed stage left cannot be removed, no new key is made, and each attempt also writes `key_remove_failed`. A rotation that has stopped for the peer (its record could not be read back) is not tried again; a conflict drops the link instead, and the offer is made again on the next connection |

Two bounds follow from `peer_wait` and are not set on their own:

| Bound | Value | What it bounds |
| --- | --- | --- |
| TLS handshake | 4 x `peer_wait` (3200 with the defaults) | How long a connection, from the connect or accept to the end of the TLS handshake, may take before it is given up as `timeout` |
| Re-handshake answer | 2 x `peer_wait` (1600 with the defaults) | How long a node that asked for a planned re-handshake waits for the peer's answer before it gives up and asks again after `refresh_stagger` |

One relation must hold for each store, or the store is Failed with cause
`config`:

    500 * tombstone_seconds > exchange_stall + resume_wait + 2 * keepalive + send_interval

No change may be delivered later than half the tombstone retention after its
sender last held it, and the right-hand side is the longest a change can wait
before it is sent or before its link is dropped. With the defaults the right
side is 23100 ms, so `tombstone_seconds` must be at least 47.

A service manager that limits how long a stop may take must allow longer than
`leave` plus twice `peer_wait`, or the goodbye may be cut short.

## The link allowance

Each store may use memory for its links beside its budget: its link
allowance. The default, when it is set to 0, is the larger of 1 MiB and one
eighth of the store's budget.

Part of the allowance is set aside for the connection itself:

    fixed = (members - 1) * (4 * L + 69632)

where `L` is the link's frame limit: the largest, over the stores the server
hosts, of `max(chunk_bytes, item_max) + 64`, and at least 1024, with
`item_max = 65 + max_context + max_key + max_value`.

For two members with the defaults (`chunk_bytes` 65536, `max_context` 255,
`max_key` 1024) and a `max_value` of 4096, which has no default:
`item_max` is 5440, `L` is 65600, and
`fixed` is 4 * 65600 + 69632 = 332032 bytes, about 324 KiB.

What is left is charged for the writes waiting to be answered, the frames
queued for the peer and not yet taken by the transport, the open batch of
changes, and the touches not yet sent. A local write that does not fit is
answered `no_room`. A change waiting for the peer that does not fit is not
dropped: the batch is given up and a new merge with the peer carries it.

A store is Failed with cause `link_allowance` unless
`fixed + 2 * item_max` fits in its allowance.

## The deletion file

A remove or a context remove on a server with a peer is written to the
store's deletion file and flushed to the disk before it is applied and
answered. The entry is kept until the peer is known to hold the delete, and is
then dropped. This is what keeps a deleted record from coming back from the
peer after this server is lost or restarted.

- **What it holds.** One file per store, named `<hex of the store name>.del`,
  in the deletion directory: the tombstones of the deletes not yet
  acknowledged. A tombstone holds the record's context and key, so the file
  holds keys. It never holds a value.
- **Access.** The file is created for its owner alone (mode 0600 on Unix; on
  Windows it takes the ACL of its directory, which should allow the service's
  account alone). The directory must allow a file to be created and removed:
  this is checked at every start.
- **One server per directory.** A server locks its deletion directory, with
  the file `deletions.lock` in it, before it reads any deletion file there,
  and holds the lock until the server object is destroyed. A second server
  started on the same directory while the first one lives fails to start
  before it touches a file, so it cannot cut off the first one's
  half-written entry. A directory that cannot be locked for any other reason
  leaves every store Failed with cause `deletion_file`.
- **Life.** The file exists only while it holds an entry: the first delete
  creates it and the last acknowledgement removes it. A remove of a key that
  does not exist writes nothing.
- **Size bound.** The file is bounded (16 MiB by default, `deletion_max_bytes`;
  with a peer it must take at least one entry, 85 bytes, or the configuration
  is refused with cause `config`). A delete that would pass the bound, or that
  cannot be written for any other reason, is refused `no_room` and counted
  (`deletes_unsaved` in the report), and the record stays readable. Entries
  are acknowledged as soon as the link carries them, so the bound is reached
  only while the peer is out of reach for a long time under many deletes.
- **What is logged.** Every failure of the file writes a `deletion_file` line
  with a reason code and the system's error number of the call that failed
  (`DeletionFile::Problem` in `src/rl_dfile.hpp` lists the codes): at start, for
  a delete that could not be written, and for acknowledged entries that could
  not be dropped (`drops_failed` in the report; they go with a later drop).
- **A torn last entry.** A last entry cut short, with fewer bytes than its
  length says, is an append that a crash interrupted before the delete was
  answered. It is cut off at start, counted (`torn` in the report) and logged
  (a `deletion_torn` line), and is not damage.
- **A damaged file.** A file whose header is wrong, whose complete entry fails
  its check, whose last entry's length disagrees with the entry, or that
  cannot be read, leaves its store Failed with cause `deletion_file`, serving
  nothing and making no link for that store: merged, the peer would bring
  back what was deleted. A file written under another binding fails its check
  too: restore the binding before you consider removing the file. The store
  stays Failed across restarts until an operator removes the file, accepting
  that those deletes are lost. A store whose deletion directory does not
  allow files to be made is Failed with the same cause.
- **A setting or clock change.** A sound file whose entry the new store cannot
  take back is not reported as damaged. When a setting changed between
  restarts so that the store no longer takes the entry (a smaller budget,
  `tombstone_seconds`, `max_context`, `max_key` or `max_lifetime`), the store
  is Failed with cause `deletion_setting`; when the clock stepped back so that
  an entry's stamp is further ahead of it than `clock_tolerance`, with cause
  `clock`. Either writes a `kept_refused` line with the entry's id, and no
  entry is dropped. Restore the setting or the clock and restart; do not
  remove the file, which would discard the deletes it holds.
- **A write that cannot be undone.** On Unix the directory is synced after
  the file is created, rewritten or removed; on Windows the writes and renames
  are written through and need no such sync. When a delete cannot be written,
  or the new file's directory sync fails, what was written is taken away
  again, so that a refused delete never stays in the file. When that fails
  too, the file may hold a refused delete, and the store becomes Failed with
  cause `deletion_file` while the server runs: it serves and links nothing
  until the process restarts. Its link to the peer closes as a loss, which
  the peer handles as any loss in its setting, and the next link leaves the
  store out. Check the disk, then restart. If the file still holds the
  refused delete, it takes effect at that start; it was the client's own
  delete, so applying it late is the safe side.
- **A directory sync that fails after a rewrite or a removal.** The rewrite
  or removal stands: at worst a crash brings back entries that were already
  acknowledged, which are dropped again later. The directory is then owed
  that flush. The next delete makes it first, and while it fails every delete
  is refused `no_room`, counted and logged, so that no delete is answered
  before the file that holds it is named on the disk. On Windows the debt
  comes from a rewrite whose own flush failed, and the next delete pays it by
  flushing the file itself.
- **What that failure costs the other stores.** The link it closes is the
  link of every store the two servers share, so every other Serving store on
  both servers reports `peer_lost` once. In the strict setting those stores
  are Frozen until the relink and its merge finish. When the failing server
  is the one that dials, it redials at once, without the back-off. When it
  listens, its peer redials after its back-off, as after any closed link:
  `backoff_min` when the link had lasted `backoff_max` or longer, a later
  step up to `backoff_max` otherwise. A failure during a planned re-handshake
  whose connection is still open waits for the back-off. The delete that
  tripped the failure is answered `no_room`, and every later read, write and
  touch of the failed store answers `unavailable`.
- **The peer's copy of that store.** The peer loses the link too, as any
  loss: in the strict setting its copy of the store is Frozen, and in the
  Available setting it goes on serving alone. When the link returns, a
  Frozen copy becomes Joining; the failed server sends no store hello for the
  store, so the peer finds it `absent` on that link. In the strict setting
  the peer's copy then stays Joining until the failing server is restarted
  with a sound file or the operator uses `serve_alone` on the peer.

## States and causes

A store is in one of four states:

| State | Meaning |
| --- | --- |
| Failed | The store cannot run: it serves nothing and links nothing. It needs a fixed configuration and a restart. |
| Joining | The store is waiting for its peer or merging with it. Reads, writes and touches answer `unavailable`. |
| Serving | The store answers reads, writes and touches. |
| Frozen | Strict setting only: the peer was lost without a goodbye. Reads, writes and touches answer `unavailable` until the link returns and the copies are merged. |

A refusal is an answer, so it never lets a store serve alone. That includes `pin`: any process at the
peer's address that presents a certificate other than the enrolled one keeps an Available store that has
never served Joining, with reason `pin`, until a hello from the real peer is accepted. If the peer cannot
come back, the operator's `serve_alone` is the way out.

In the Available setting, two drops this server makes after the peer's hello show the peer was there,
but not that it stays: a drop because the peer's clock reads ahead in a ping, a pong or an item (reason
`clock`), and a merge that stalls (`exchange_stall`) when the peer sent a ping or a pong within the last
`keepalive` (reason `exchange_stalled`). After either, a store that has never served and was merging
waits the longer of `startup_wait` and `backoff_max` from the drop, long enough for a live peer to
redial at this server's longest back-off (give both servers the same `backoff_max`). If the peer gives
no answer by then, neither a hello accepted nor a refusal, the store serves alone with what it has
taken, as after a plain loss. A refused redial is an answer: when the clocks are still apart, for
example, the next hello is refused for `clock`, and the store stays Joining with that reason until a
hello is accepted or the operator uses `serve_alone`. A merge that stalls with no recent ping or pong
is a plain loss, since the peer may have vanished without closing; other frames of the peer do not
count, and a side pings only after it has sent nothing for `keepalive`, so a stall on a busy link can
count as a plain loss too. A Strict store stays Joining after any of these.

Why a store is in its state:

| Cause | Meaning |
| --- | --- |
| `start` | Joining at start |
| `config` | Failed: the store's settings, the timing relation or the node's configuration is invalid |
| `too_many_members` | Failed: the member list names more than two servers |
| `link_allowance` | Failed: the link allowance is too small for the link's fixed part and two items |
| `deletion_file` | Failed: the deletion file cannot be read or fails its check, the directory does not allow files or cannot be locked, or a write to the file could not be undone |
| `deletion_setting` | Failed: a kept delete no longer fits the store's settings, which changed since it was written |
| `clock` | Failed: a kept delete is stamped further ahead of this server's clock than `clock_tolerance`, as after the clock stepped back. On a link, the cause below |
| `merged` | Serving: a merge with a serving peer finished |
| `both_joining` | Serving: a merge finished with a peer that was joining too |
| `alone` | Serving without a peer: the server is its own only member, or it had no answer from its peer within `startup_wait` (Available), counted again, for a store that never served, from a plain loss of the peer during its merge, or the longer of `startup_wait` and `backoff_max` from a clock drop or a stall while the peer's pings or pongs still came |
| `by_operator` | Serving: the operator told the server to serve alone |
| `peer_lost` | Frozen: the peer was lost without a goodbye (Strict) |
| `relinked` | Joining: the link to the peer was accepted again, and a merge decides how the store rejoins |
| `stale_copy` | Joining: after a split longer than half the tombstone retention, this server gives up its copy and takes the peer's |

Why a link went down or was refused, or why one store was refused on it:

| Cause | Meaning |
| --- | --- |
| `lost`, `closed` | The connection broke, or the peer closed it |
| `planned` | A planned refresh or key rotation closed it; it is remade at once and is not a loss |
| `version`, `node`, `members` | The peer speaks another protocol version, is not the node the connection was made for, or has a member list that differs by more than one number |
| `clock` | The clocks of the two servers are further apart than the smaller tolerance: a hello or a ping says so, or an item is stamped that far ahead. An item keeps its stamp, so the link can be dropped again after the peer's clock is corrected, until local time is within the tolerance of that stamp |
| `setting` | The two servers use a different two-node setting or chunk size |
| `pin` | The peer's key is not the enrolled one |
| `hello_timeout` | The peer's hello did not arrive within `peer_wait` |
| `exchange_stalled` | A merge made no progress within `exchange_stall` |
| `keepalive` | Nothing arrived from the peer for twice `keepalive` |
| `bad_frame`, `bad_item` | The peer sent a frame or an item that breaks the protocol, or a goodbye that says it met a protocol error |
| `resume_failed` | The link did not come back within `resume_wait` after a planned refresh |
| `rotation_conflict` | A key offer or answer did not fit what this side holds |
| `queue_full` | A store hello could not be queued within the link allowance |
| `absent` | The peer does not host the store |
| `shape_binding`, `shape_budget`, `shape_value`, `shape_limits`, `shape_retention`, `shape_lifetime`, `shape_tolerance` | The peer describes the store differently: binding, budget, `max_value`, `max_context` or `max_key`, `tombstone_seconds` or `sweep_grace`, `max_lifetime`, or `clock_tolerance`. The two servers do not exchange that store on that link: a Joining store stays Joining, a Serving one goes on serving; the other stores are not affected |

`none` means no cause applies.

Each end of a link is logged as a `link_down` line with its cause and
`loss=1` when it was an unexplained loss (no goodbye, not planned, and this
server not leaving), else `loss=0`; `losses` in the report counts the first
kind, whatever the cause, including this server's own drop for a clock that
reads ahead or a stalled merge. A `net_error` line names what failed in this
process with a `reason` (`Net::error_*` in `src/rl_net.hpp`: a wake signal, a
turn of the transport loop, an accept, a join of the transport thread, a stop
called on the transport thread, or a stop that threw) and the system `error`
code when one is known; the last two before the process ends are `join` and
`on_thread`. The transport's own `disconnected` line gives a `reason` for the end of
a connection (`Net::end_*` in `src/rl_net.hpp`: TLS, framing, socket, a key
rotation step that could not be saved, the identity, or another error of the
process) and, for a TLS error, the OpenSSL error code. A key rotation step
that fails writes `rotation_failed`; when its record cannot be read back
either, rotation stops for that peer until the restart, and the keys in use
stay as they are.

## What the Available setting costs

- **Copies differ during a split.** While the servers cannot reach each other,
  each serves its own copy and the changes made on one are not seen on the
  other until the link returns.
- **A long split gives up one side's writes.** After a split longer than half
  the tombstone retention the two copies are not merged item by item: the
  higher-numbered server gives up the creates and updates it made alone and
  takes the other's copy. It keeps its deletes: the tombstones still in force
  are kept in memory when its copy is given up, and sent to the other server,
  so nothing it deleted returns.
- **A crash loses what was not yet sent.** Creates and updates are sent to the
  peer in the background, within `send_interval`; those not yet sent when a
  server crashes are lost with it. Deletes are not: they are in the deletion
  file before they are answered.
- **Session affinity is required.** Every change of one context must be made
  on one server. A change made on the other server during a split is not
  supported: the merge keeps the change with the later stamp, which may not be
  the one a client expects.

## Taking a copy

A server that takes a copy from its peer, after a long split or when it starts
empty, receives the whole store once. On a large store this costs the transfer
of every record over the link, and the store is Joining until it is done.
