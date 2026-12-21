# Plan 02: exchange rules for two servers (round 1)

The first release supports exactly two servers, each with a full copy. Three or more are refused.
This text replaces the exchange amendment and the simpler set of 2026-12-21 for that release.
Status: rules tested in a small model (section 8), not built, not reviewed.

## 1. The idea, and what it takes from the shipped map

The shipped map already does most of this: one primary orders the changes of both servers, a
returning server takes a complete snapshot before it is ready, and copies are never merged. Its one
limit is that nothing is answered while the link is down. These rules keep that model and add only
what is needed to keep answering on the survivor.

- **While linked** one server, the *keeper*, orders every write. The other, the *taker*, follows.
- **While apart** each server serves alone and keeps a note of what it removed.
- **On return** the taker sends its copy and notes, the keeper applies them by the merge rule already built, and
  the taker takes the keeper's complete copy, not serving until it has it. A serving keeper never stops.

| Already there | Used for |
| --- | --- |
| `ledger.hpp`, `map_link.inc`: requests to the primary, changes back, answer only after the other has it | writes in step (rule 7) |
| `recovery.inc`: complete snapshot; what it lacks is deleted | the snapshot (rule 4) |
| `rs_*`: `prepare`/`commit`, `merge`, `export_some`, stamps, tombstones, husks, touches, tombstone reserve | all storage; four additions, section 9 |
| `rl_*`: handshake, shape check, chunk streams built one step at a time, link memory, stall rule, startup wait, `Host`/`Event` | the link; decisions in `rl_join.cpp` are replaced |

**Compared with merging both ways** (each side keeps a remove until the peer acknowledges it, both
keep serving). That needs the same notes and acknowledgements, twice, and also: agreement on each write
(votes, locks, "busy", questions about unanswered writes), a refusal protocol when one side has no room,
and an argument that both merges end equal. With a keeper there is one order and one merge, and equality comes
from copying. The price: the taker answers "unavailable" while a split heals, and one extra stream. The keeper
has fewer rules and is chosen for that. The merge approach was compared on paper, not modelled.

## 2. What a store keeps

- Records, tombstones, context tombstones, husks (mark of an expired version) and touches, as built.
- **owed**, one bit on a tombstone, context tombstone or husk: "the peer may still hold what this
  removed". An owed mark is never dropped by time, only by the peer's acknowledgement (rule 5).
- **parted**: this server's clock when it last lost a link on which records had moved. 0 at start.
- **agreed**: the clock up to which both are known to hold the same.
- **whole**: it has served, or finished a take, since it started. **serve_alone**: remembered order.

`shared(record)` means: records have moved on this link, or the record was created at or before `parted`.

## 3. The rules

1. **Choosing.** Each side sends one `store_hello`. The keeper is the one that is Serving; if equal,
   the one with more records; if equal, the lower node number. Both sides compute the same answer. So
   a serving server never stops for one that is not, and an empty restarted one always takes. Safety
   does not depend on this order. From its own hello until the peer's arrives, a store's own writes
   wait (one round trip, bounded by the peer wait). Then the keeper runs them; a taker answers
   "unavailable".
2. **One exchange per link.** Any trouble (cut, silence, no link memory) drops the link; the servers
   reconnect with back-off and start again. There is no second round, so none can be endless.
3. **Patch, taker to keeper.** The taker stops serving and streams its whole copy: marks, touches,
   records. The keeper carries out each mark (it does not store it) and applies records and touches with
   `merge`. A husk removes only an *older* version. A record with no room is refused alone, counted
   and logged. The keeper serves and writes meanwhile. A keeper that was not serving starts at the
   end of the patch.
4. **Snapshot, keeper to taker.** The keeper's `xbegin` also says "your patch is applied": the taker
   drops all its marks. The keeper streams touches and records and, from that `xbegin` on, sends every
   write and touch in order on the same link. The taker overwrites in place, notes what it has seen,
   and at the end drops everything not seen. Then it serves and says so with `store_state`. If room is
   short it drops unseen records first; the budgets are equal, so the keeper's copy always fits.
5. **Forgetting.** Only the peer's own word clears owed marks: the taker's "serving" clears those
   up to the keeper's clock at the end of the snapshot, each later `done` clears those up to its
   stamp. A `done` that arrives before "serving" clears nothing.
6. **Marks made.** A remove of a shared record, or a context remove that covers one, is owed.
   Any other remove leaves the time-limited tombstone as built. A shared record changed after
   `agreed` that then expires leaves an owed husk, so that an older version with a later expiry
   cannot return. Any other expiry leaves nothing, because the peer may have kept the record alive.
   A create over an owed husk turns it into an owed tombstone.
7. **Writes in step.** The taker sends `propose`; the keeper runs it against its copy and sends
   `write` with the proposal's number, which is also the "ok", or `verdict` with the refusal. The
   taker applies, answers its client, and sends `done`. The keeper answers its own client on
   `done`. During the snapshot the keeper answers its own clients at once.
8. **Touches and expiry in step.** A touch is applied at once and sent both ways; the later stamp
   wins. Only the keeper sweeps records, and sends the husks. A taker keeps the touch of an
   empty context for one peer wait past its expiry, since an older create may still be on its way.
9. **Losing the link, Available (default).** A whole store goes on serving at once, even
   in the middle of a take. The keeper's unanswered writes are answered ok; the taker's unanswered
   proposals are run again locally, and one whose `write` was applied is answered ok. A store that is
   not whole serves alone after the startup wait.
10. **Losing the link, Strict.** The store becomes Frozen and unanswered writes get "unavailable".
    Two Frozen or Joining stores exchange by the same rules and then serve.
11. **serve_alone.** With no link it takes effect at once. With a link it is remembered until the link
    is lost, and forgotten when both are in step.

## 4. The cases asked for

| Case | Answer |
| --- | --- |
| Restart of one, or both, at any moment | It is empty, so it takes. Both empty: rule 1 picks one, the exchange is empty, both serve |
| Cut at any frame | Nothing is confirmed that the peer did not confirm. Marks stay owed; next link starts again |
| Writes during a round | Only the keeper runs them, so two servers cannot both answer ok to creating one key while linked |
| Peer configured but never comes | `parted` stays 0, nothing is ever owed, no memory is used for it |
| Memory | An owed mark takes the reserve of the record it removed, inside the class budget. At most one per shared record. Removes always fit. After long splits marks can fill a class; then creates get "no room" until the peer returns |
| Streams | One step at a time as built; safe because later writes follow in order |
| Context removes, sliding expiry | Rules 6 and 8 |

## 5. Findings of the earlier check that need only two servers

| Finding | Answered by |
| --- | --- |
| A sent notice was taken as an acknowledgement | Rule 5: only the peer's own frame, after it holds the copy |
| Endless rounds when a store is full | Rule 2; and a mark needs no room at the keeper, it is only carried out |
| One record that does not fit discarded all that side wrote | Rule 3: that record alone is refused |
| An acknowledged write both held was lost when one restarted | Rule 1: the survivor keeps; nothing marks its copy as lesser |
| Each side removed one record in a long split; one came back | Rule 6: owed marks do not age |
| A partial round, then a touch, kept a removed record alive | Rule 5: the mark outlives the partial round |
| Lazy streams missed a write made behind the cursor | Rule 4: every write is sent from `xbegin` on |
| An older version returned after the newer expired | Rule 6: owed husk |

## 6. Wire fields

The layout stays versioned and with room for more members; no rule works for more than two.

- `hello` (64): unchanged, `proto`, member count and member list. A count other than 2, or a
  different list, is refused with `members`.
- `store_hello` (80): unchanged layout. `state` and `records` decide rule 1. `round` is 1, `flags` is
  0; anything else is refused.
- `xbegin` (83) mode 3 = patch, mode 2 = snapshot. `xchunk` (84), `xend` (85), `store_state` (82).
- `propose` (90), `verdict` (91, refusals only), `write` (95: stamp, proposal number or 0, item),
  `done` (94: stamp), `touches` (98: touches and husks).
- Unused, numbers reserved: 86, 92, 93, 96, 97, `view` (68). `bye` and the re-handshake are unchanged.

A stamp is given to every write and only grows on one keeper, so it serves as the sequence number.

## 7. Why it is right

**Invariant.** For every record a server has removed (or a version it saw expire after changing it),
one of these holds: the peer cannot hold it; or the server still has an owed mark for it; or the
mark is in a patch on this link and the taker still has it; or the peer has confirmed a copy without it.

- *Made:* a remove of a shared record creates the mark in the same step. A record not shared was
  created after the last exchange and never sent, so the peer cannot hold it.
- *Patch:* the taker keeps its marks until the keeper says the patch is applied. A cut before leaves
  the mark; a cut after leaves a keeper without the record.
- *Snapshot:* the taker ends with exactly what was streamed plus the later writes in order. The
  keeper keeps its marks until the taker says it holds that copy.
- *In step:* the keeper alone orders; the link keeps the order; so the copies are equal whenever
  nothing is on its way, and `done` proves the taker has the remove.

**Creates.** Between hello and decision nobody runs a write; after it only the keeper does.
**End.** One link carries one patch and one snapshot of bounded size plus live writes, or is dropped.

## 8. The model

A C++ model, one frame, item and event at a time: 2 contexts of 2 keys, both settings, ample and tight
room, cuts, restarts, clock offsets of up to a second, `serve_alone`. Each run is healed at its end
and checked: equal copies, nothing removed is back, no older version back, acknowledged
writes kept, no double create while linked, no owed mark left, both serve, budget kept.

- Random: 108 million schedules, 411 million rounds, 36 configurations, no report. Exhaustive:
  all sequences of up to 7 steps from three sets of 10 to 13 steps, 603 million, no report. After
  the exhaustive run one check was relaxed for the last exception under "At a heal" below; no rule changed.
- Its reports changed rule 3 (husk against an equal version), 5 (`done` before "serving"), 6 (`agreed`)
  and 8 (touch kept by the taker). Other reports were errors in the checks, corrected there.
- Rules were switched off one at a time and the checks noticed: rule 1 (waiting; Serving first), 3, 4, 5, 6 and the
  keeper alone sweeping. `shared` from the first record moved, and the kept touch, needed a hand-made schedule.
- Not shown necessary: marks before records in the patch (kept because built), and waiting for `done`
  between the end of the snapshot and "serving" (kept for simplicity).
- **Not covered:** bytes and encoding, link memory and pacing, several classes, re-handshake, planned
  leave, a proposal number in `write` (the model sends the `ok` separately), real threads and timing.
  The check for lost writes skips contexts that were touched, since a touch may shorten their life.

## 9. Work by task

The "Exchange amendment (binding)" section at the end of briefs 5 to 9 is dropped, and so are the
interface-change entries that belong to it. The stall rule (entry 90d9299 a) stands.

| Task | Build or change | Drop |
| --- | --- | --- |
| **Store core** (small addition first) | `owed` on marks, kept by `sweep` and `merge`; carry out a mark without storing it; `follow(item)` for the taker with a seen mark, end-of-take and eviction of unseen; `forget(stamp)`; `sweep` takes `parted` and `agreed` and hands out husks; a record ties with a husk in the record's favour | Nothing |
| **4 Join** (built) | Replace the decision with rule 1; patch, snapshot, rule 4 and 5; writes wait at the hello. **Refusal of three or more:** `validate` accepts exactly two members, else `config` with a clear message; `hello` as in section 6 | Flags, rounds beyond 1, horizon and gap checks, forced and discarded copies, provisional copies, `xfail`, lists of who to follow, tolerance for a member list that differs by one, the start-up check on `tombstone_seconds` against the waits |
| **5 Writes** | Rule 7; charge link memory before running a write: in step refuse it with "no room", in a take drop the link | Votes, locks, "busy", commit and abort, questions about unanswered writes, tests with three nodes |
| **6 Touches** | Keep dirty list, batches, husks ahead of a touch; add the keeper's sweep husks and rule 8 | Passing touches on to a third node |
| **7 Loss** | Rules 9 to 11, planned leave as in the brief (a planned leave is not a split; the survivor serves in both settings) | Views, majority, partial link loss, membership change |
| **8 Upkeep** | Re-handshake between two; roles and unacknowledged writes survive it | Staggering across peers |
| **9 Soak** | Available, Strict and long-split configurations with two nodes; add the model's checks as assertions, with splits longer than `tombstone_seconds` and a tight class | Configurations with three nodes |

Design text to change: 4.6 (a taker leaves Serving while a split heals; a write may wait one round
trip at the hello), 4.7 (a Frozen copy may be sent; no majority rules), 4.8 (a taker may drop unseen records), 4.12.

## 10. Exceptions, stated openly
*Lost by a restart*
- A remove known only to a server that restarted before it was exchanged is unknown; the peer's copy stays.
- During a take the keeper's writes are held only by the keeper, in Strict too. If it is lost then,
  so are they. Both servers lost: everything is lost.
- After a take was cut for good, a server serves a mix of its own copy and the part received. Records it
  dropped for room are gone if the keeper is lost too.

*At a heal*
- Two creates of one key made apart were both answered ok; the later one wins, even if it has expired.
- Two updates of one record made apart: the higher version, then the later stamp, wins.
- A record created apart that the peer never saw, and that a context remove at the peer should cover,
  survives if that remove was not owed and is older than `tombstone_seconds`.
- A record that does not fit is lost although it was acknowledged. If it was a newer version of a
  record the keeper holds, the keeper's **older version stays** and is served.

*While linked*
- The taker can read a value that is one trip old.
- In Strict, "unavailable" after a loss means unknown: the peer may have run the write.
- A create and a touch that cross near an expiry may settle for the shorter or the longer life.
- Under heavy load a slow taker may fail to finish a take and try again; the keeper is not slowed for it.
- A clock set back across a restart by more than the time the server was down can repeat stamps. Not handled.

## 11. What an operator notices

- When a split heals, one server answers "unavailable" for that store until its take ends. The log says
  which, why, and how many records were sent, taken, refused for room and dropped.
- Status per store: role, state, owed marks and their bytes, last exchange. Many owed marks, or "no room"
  because of them, mean the peer has been away. Repeated "take restarted" lines mean link or taker is too slow.
- A third member is refused at start with a configuration error.

## 12. Decisions for the project owner

1. A taker stops serving while a split heals. Alternative: it answers reads from its old copy, which may show removed records.
2. The keeper is chosen by Serving, then number of records, then node number.
3. After a take is cut, Available serves the mixed copy. Alternative: a store that is not whole stays unavailable.
4. A newer version refused for room leaves the older one. Alternative: drop the key, so nothing stale is served.
5. The exceptions of section 10, above all the keeper's writes during a take in Strict.
6. The patch is the taker's whole copy. Sending only what changed since `agreed` is a possible later saving.
