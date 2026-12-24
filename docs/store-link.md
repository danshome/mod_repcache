# The store link

Two servers, as equals, each host the same stores and replicate them to each
other over a second authenticated link. A write takes effect on the server that
receives it and is answered at once; the change goes to the peer in the
background. When the link returns after a break, the two copies are merged by
the stamp of each change. This page describes the settings, what the link
costs, the deletion file, the states and their causes, and what the two-node
settings give up.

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
  (Frozen) until the link returns and the copies are merged. It never serves
  a copy that may be behind.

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
| `startup_wait` | 30000 | How long an Available server that has never had an answer from its peer (its hello accepted, or a refusal) waits before it serves alone. A store that has never served and whose peer is lost, without a refusal, before its merge completes waits this long again from the loss, then serves with what it has taken; a store that already serves does not hold it back |
| `backoff_min` | 200 | The first wait before a new connection attempt |
| `backoff_max` | 5000 | The longest wait between attempts |
| `send_interval` | 100 | The longest a write or a touch waits before it goes to the peer |
| `keepalive` | 5000 | A link with nothing to send sends a ping after this long; one that receives nothing for twice this long is dropped |
| `refresh` | 86400000 | How often the lower node closes and remakes its link as planned |
| `refresh_stagger` | 60000 | How long a planned refresh waits again after the peer said "not now" or did not answer |
| `resume_wait` | 3000 | How long the link may take to come back after a planned refresh before that counts as a loss |
| `exchange_stall` | 10000 | How long a merge may go without progress before its link is dropped |
| `sweep` | 1000 | How often each store sweeps out what has expired |
| `leave` | 10000 | The longest a planned stop waits for the peer to acknowledge its goodbye |
| `accept_rest` | 100 | How long the listener rests after an accept failed for want of a resource of this process, such as file descriptors |
| `error_pause` | 50 | How long the transport pauses after an error of this process, such as a failed poll, before it goes on |
| `poll_max` | 1000 | The longest one wait of the transport for socket events lasts, whatever the next deadline |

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
`leave`, or the goodbye may be cut short.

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
`max_key` 1024, `max_value` 4096): `item_max` is 5440, `L` is 65600, and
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

- **What it holds.** One file per store, named after the store, in the
  deletion directory: the tombstones of the deletes not yet acknowledged. A
  tombstone holds the record's context and key, so the file holds keys. It
  never holds a value.
- **Access.** The file is created for its owner alone (mode 0600 on Unix; on
  Windows it takes the ACL of its directory, which should allow the service's
  account alone). The directory must allow a file to be created and removed:
  this is checked at every start.
- **Life.** The file exists only while it holds an entry: the first delete
  creates it and the last acknowledgement removes it. A remove of a key that
  does not exist writes nothing.
- **Size bound.** The file is bounded (16 MiB by default). A delete that would
  pass the bound, or that cannot be written for any other reason, is refused
  `no_room`, and the record stays readable. Entries are acknowledged as soon
  as the link carries them, so the bound is reached only while the peer is out
  of reach for a long time under many deletes.
- **A torn last entry.** A last entry cut short, with fewer bytes than its
  length says, is an append that a crash interrupted before the delete was
  answered. It is cut off at start and counted (`torn` in the report), and is
  not damage.
- **A damaged file.** A file whose header is wrong, whose complete entry fails
  its check, or that cannot be read, leaves its store Failed with cause
  `deletion_file`, serving nothing and making no link for that store: merged,
  the peer would bring back what was deleted. The store stays Failed across
  restarts until an operator removes the file, accepting that those deletes
  are lost. A store whose deletion directory does not allow files to be made
  is Failed with the same cause.
- **A write that cannot be undone.** On Unix the directory is synced after
  the file is created, rewritten or removed. When a delete cannot be written,
  or the new file's directory sync fails, what was written is taken away
  again, so that a refused delete never stays in the file. When that fails
  too, the file may hold a refused delete, and the store becomes Failed with
  cause `deletion_file` while the server runs: it serves and links nothing
  until the process restarts. Its link to the peer closes as a loss, which
  the peer handles as any loss in its setting, and the next link leaves the
  store out. Check the disk, then restart. If the file still holds the
  refused delete, it takes effect at that start; it was the client's own
  delete, so applying it late is the safe side. A sync that fails after a
  rewrite or a removal is not an error: at worst a crash brings back entries
  that were already acknowledged.
- **What that failure costs the other stores.** The link it closes is the
  link of every store the two servers share, so every other Serving store on
  both servers reports `peer_lost` once. In the strict setting those stores
  are Frozen until the relink and its merge finish. When the failing server
  is the one that dials, it redials at once, without the back-off. When it
  listens, its peer redials after its back-off, as after any closed link:
  `backoff_min` when the link had lasted `backoff_max` or longer, a later
  step up to `backoff_max` otherwise. A failure during a planned re-handshake whose
  connection is still open waits for the back-off. The delete that tripped
  the failure is answered `no_room`, and every later read, write and touch of
  the failed store answers `unavailable`.
- **A setting or clock change.** A store can also be Failed with cause
  `deletion_file` when a kept entry cannot be put back into the new store
  because a setting changed between restarts: a smaller budget,
  `tombstone_seconds` or `max_key`, or a clock stepped back by more than
  `clock_tolerance`. Restore the setting or the clock and restart before you
  consider removing the file: removing it discards the deletes it holds.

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

Why a store is in its state:

| Cause | Meaning |
| --- | --- |
| `start` | Joining at start |
| `config` | Failed: the store's settings, the timing relation or the node's configuration is invalid |
| `too_many_members` | Failed: the member list names more than two servers |
| `link_allowance` | Failed: the link allowance is too small for the link's fixed part and two items |
| `deletion_file` | Failed: the deletion file cannot be read, a kept entry cannot be put back, the directory does not allow files, or a write to the file could not be undone |
| `merged` | Serving: a merge with a serving peer finished |
| `both_joining` | Serving: a merge finished with a peer that was joining too |
| `alone` | Serving without a peer: the server is its own only member, or it had no answer from its peer within `startup_wait` (Available), counted again, for a store that never served, from a plain loss of the peer during its merge |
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
| `clock` | The clocks of the two servers are further apart than the smaller tolerance |
| `setting` | The two servers use a different two-node setting or chunk size |
| `pin` | The peer's key is not the enrolled one |
| `hello_timeout` | The peer's hello did not arrive within `peer_wait` |
| `exchange_stalled` | A merge made no progress within `exchange_stall` |
| `keepalive` | Nothing arrived from the peer for twice `keepalive` |
| `bad_frame`, `bad_item` | The peer sent a frame or an item that breaks the protocol |
| `resume_failed` | The link did not come back within `resume_wait` after a planned refresh |
| `rotation_conflict` | A key offer or answer did not fit what this side holds |
| `queue_full` | A store hello could not be queued within the link allowance |
| `absent` | The peer does not host the store |
| `shape_binding`, `shape_budget`, `shape_value`, `shape_limits`, `shape_retention`, `shape_lifetime`, `shape_tolerance` | The peer describes the store differently: binding, budget, `max_value`, `max_context` or `max_key`, `tombstone_seconds` or `sweep_grace`, `max_lifetime`, or `clock_tolerance`. The store stays Joining on that link; the other stores are not affected |

`none` means no cause applies.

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
