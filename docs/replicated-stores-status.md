# Replicated stores: status and where to continue

As of 2026-12-21. This is work in progress on two branches. Nothing here is released, and a normal build
of the module does not contain it.

**Goal.** General-purpose replicated key-value stores beside the existing counters and maps. Each server
holds a full copy, keeps serving when the other is down, and answers 503 on hosts that require a store
until its copy is complete. The first release supports exactly two servers.

## Branches

| Branch | Holds | Last full CI |
| --- | --- | --- |
| `feature/replicated-store` | Store core, peer link engine (incomplete), TLS transport | `721edea`, all jobs passed |
| `feature/apache-hosting` | All of that, plus the store owner process and its Apache side | `c233903`, all jobs passed |

The commits on `feature/apache-hosting` after `c233903` hold this document, the Windows side of the module
and CI lines for it on every platform. None of them has been through CI yet (see "Apache hosting" below).

## What is done

- **Store core** (`src/rs_*`): complete.
- **Peer link** (`src/rl_*`): messages, handshake and link memory are complete. Joining and resync
  (`src/rl_join.cpp`) is built, but its rules lose data after some link losses. **Do not build on it.** It is
  to be replaced by the two-server rules.
- **Transport** (`src/stream.*`, `src/poll.hpp`, `src/socket.cpp`): complete, tested on Linux, Windows and macOS.
- **Store owner process** (`src/ro_*`, `src/mod_stores.*`): complete on Linux with a stand-in for the
  store node. The Windows owner process passes its own tests in CI, outside Apache. In Apache on Windows
  and on macOS it has not run yet. Build it with `-DREPCACHE_STAND_IN=ON`; user documentation is
  [stores.md](stores.md).

## Continue here

### 1. Resync rules for one writer at a time (everything in replication waits for this)

An earlier draft that let both servers write while apart failed its independent checks and is withdrawn.
The rules are being rewritten for this behaviour:

- While linked, both servers serve and one of them orders every write.
- A planned stop or restart first hands the writer role to the other server.
- While the servers are apart, only the writer changes data. The other server drains: its health page
  answers 503 at once, it keeps answering reads, and after a drain limit it answers 503 for everything.
- A returning server always takes a complete copy before it serves. Copies are never merged.

The new rules must pass an independent model check and an attack before any code is built on them.

### 2. Peer link

Replace the join rules, following "Work by task" in the draft. Then: replicated writes, touches, the right
to serve, planned re-handshake, simulation tests, the real network driver, and the store node that joins
all of it.

### 3. Apache hosting

As of 2026-12-22:

- **Windows side of the module** (`src/ro_win.c`, `src/ro_windows.*`): built. It was compiled with MinGW and
  run under Wine as far as Wine allows, never with MSVC or on Windows. A CI job of its own,
  `windows-hosting`, runs `ci/windows.ps1 -Hosting`: the stand-in build and `tests/hosting.py`, every case
  in Release and a chosen set in Debug.
- **More than one peer** is refused by the configuration test, which says that this release supports
  exactly two servers. The settings format keeps its member list for later.
- **Linux and macOS CI:** a job of its own, `unix-hosting`, beside `unix`, runs `ci/unix.sh hosting`: the
  stand-in build, its CTest tests and `tests/hosting.py` on event, worker and prefork (event only on
  macOS). On Linux it then runs the account cases as root and the owner's tests under ASan with UBSan; the
  `thread-sanitizer` job runs them under TSan. Its limit is 45 minutes; in the lab the three passes took
  about 24 minutes. The packager refuses a stand-in build.
- **User documentation:** [stores.md](stores.md), linked from the operating guide.
- **Next:** push for CI, read the first Windows and macOS results, then a review of the whole hosting work.
- **After the peer link:** swap the stand-in for the real node, test two real servers in Apache, packaging.

### 4. Client interface

A local client channel, a documented C library and protocol, and a test client that uses only the public
library. Not planned in detail.

### 5. Release

Review of both branches as a whole, then a release candidate on a new release branch.

## Decisions still open

Whatever the rewritten resync rules leave to the project, once they have passed their checks.

## Decisions made

- Two servers in the first release; three or more are refused with a clear error, and settings and wire format leave room for them.
- No new executables. On Windows the owner runs as `repcache-pair.exe`; elsewhere Apache's parent forks it.
- One writer at a time, as described above. A returning server answers 503 until its copy is complete,
  and a copy that was cut short is never served.
- If the writer is lost without a hand-over, the other server stops serving. It becomes the writer only
  when the operator runs `serve-alone`.
- The module contains nothing specific to any one client.
