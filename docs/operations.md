# Operating a pair

Replicated stores, which no released build has yet, are described in [their own guide](stores.md).

## Runtime diagnostics

After RepCachePeer, optionally configure a local event file prefix and
an administrator-controlled level file outside the document root.

```apache
RepCacheEvents "logs/peer" "conf/peer.level"
```

Use trusted local directories with regular files. Grant the worker write
access to the log directory and read-only access to the level file.
Keep both away from network mounts. The writer appends to
`peer_YYYYMMDD_events.log` by UTC day. Configure retention separately.
Each child writes its PID and cumulative local counters. Shared readiness,
sequence, entries and acknowledgement age use the same mailbox as the
health probe. The link owner reports map occupancy, expiration and
capacity rejections. A standby waiting for ownership can still serve
requests. An offline lookup is unconfirmed. The application decides
whether to use a local fallback.

Replace the file with one lowercase word. No restart is needed.
Missing or invalid settings use info. Error reports failures, warn adds
link interruptions, and info adds transitions and 60-second summaries.
Debug and trace sample every five seconds and every second respectively.
Both revert to info 15 minutes after the file modification time.
Link failures are counted by reason and rate limited per category.
No keys or request values are logged. Inspect the Apache error log for
initialization and event writer failures. Verify live readiness separately.
To roll back to an older binary, remove RepCacheEvents first.

## Before starting Apache

Use one artifact from a successful build on both machines. The Windows
archive targets x64 Apache 2.4 with the corresponding Visual C++ runtime.
The build verifies architecture, high-entropy ASLR, dynamic base, NX and
Control Flow Guard for each runtime binary. The checksum files support
integrity checks. Pin a digest separately from the download.

```powershell
$version = (Get-Content ./VERSION -Raw).Trim()
$zip = Get-Item ".\mod_repcache-$version-win64-VS18.zip"
$expected = Read-Host 'Approved SHA-256 digest'
if ($expected -notmatch '^[0-9A-Fa-f]{64}$' -or
    (Get-FileHash $zip -Algorithm SHA256).Hash -ne $expected) {
    throw 'Archive digest mismatch'
}
Expand-Archive -LiteralPath $zip.FullName -DestinationPath .\staging
```

Follow the [pairing steps](../README.md#windows-quick-start). Confirm the
service can access its own identity and write to its pairing directory.
Use a local fixed disk. Restrict the directory to trusted administrators and
the service identity. On Windows the validated configuration uses an elevated
console for enrollment and LocalSystem for the Apache service. For dedicated
accounts, validate signing, file permissions and renewal under that identity
before admission. Do not grant access to ordinary users.

Both servers need an accurate clock, direct IPv4 connectivity and the
same version of the peer protocol. Use assigned unicast addresses on a
restricted network. Globally assigned addresses are supported. Limit the
port to the configured peer even during enrollment. Avoid subnet broadcast
addresses. The parser rejects 0/8, link-local, multicast and reserved
240/4 addresses, including limited broadcast. Loopback remains available
for local tests. The primary binds only the configured
local address. The replica initiates the connection. The pairing utility uses
the same port as the runtime. Run it before starting paired operation.

## Peer authentication

Use a build of OpenSSL 3.5 or later that supports the full peer profile.
Both endpoints verify the negotiated TLS 1.3 cipher, ML-KEM-1024 group,
mutual ML-DSA-87 signatures and certificate properties before any
application data. Confirm the printed profile during enrollment. A wrong
pin, incompatible profile or missing client certificate stops the link.
The check command verifies local storage. Only a live link verifies the
remote endpoint. Never lower system TLS policy to make enrollment work.

The trust model uses directly paired, self-signed end entities. There is
no external CA, revocation service or claim of CNSA or FIPS validation.
If a key might be compromised, isolate both ends and pair fresh identities
after investigating. Automatic renewal assumes the old keys remain trusted.

Windows seals each signing key using machine-scoped DPAPI. Protect the
directory and backups. Anyone able to read a sealed file and run code on
its host could recover the key. OpenSSL handles the plaintext key in process
memory. Restrict crash dumps and debugging privileges. On Unix the service
account owns the private directory and mode 0600 key files.

## Check a live link without incrementing a counter

The module adds no public URL or headers. On a private administrative path,
set `REPCACHE_PROBE=1` from trusted configuration before the post-read hook.
Keep `REPCACHE_KEY` unset on the probe. For example, the following fragment
records the status in a local Apache log. It assumes a preexisting restricted
path and the standard setenvif and log_config modules.

```apache
SetEnvIf Request_URI "^/internal/cache-health$" REPCACHE_PROBE=1
LogFormat "%t %{REPCACHE_HEALTH}e %{REPCACHE_SEQUENCE}e %{REPCACHE_ENTRIES}e %{REPCACHE_ACK_MS}e" cache_probe
CustomLog "logs/cache-health.log" cache_probe env=REPCACHE_PROBE
```

| Field | Interpretation |
| --- | --- |
| `REPCACHE_HEALTH` | `ready` only after reconciliation and a recent peer exchange |
| `REPCACHE_SEQUENCE` | Last confirmed sequence at this worker |
| `REPCACHE_ENTRIES` | Active observation keys |
| `REPCACHE_ACK_MS` | Milliseconds since the last confirmed exchange |

Look for `ready` on both nodes. When no observations are arriving the
sequence values should converge. A heartbeat older than 500 ms is stale.
A healthy heartbeat alone does not guarantee that an individual observation
succeeded. Check the status on the request itself.

Test the actual path by generating an isolated server-side digest, recording
one observation on the primary and the same digest on the replica. Check
for counts 1 and 2 and a source count of 2. Verify an unrelated route does
not increment anything. Confirm the intended consumer behavior for both
replicated and unavailable results. Avoid logging the digest or returning
internal diagnostics to clients.

When using context comparison, keep the context constant for those two
requests. Verify a context count of 1. Use a separate synthetic context
on the same key and check for a context count of 2 on both peers. Repeated
lookups after that observation must report exactly 3 observations. Test a
new key independently. Treat a missing confirmed record and an unavailable
lookup as separate outcomes. The consumer must explicitly handle each one.

## When a request has no confirmed count

The peer worker batches up to 128 observations from each side. The local
mailbox holds 512 outstanding requests. Each submission has a 250 ms budget,
with possible additional scheduling and lock delay. An unconfirmed result
has no numeric value. The application must choose a safe outcome for that
route. Blind retries can inflate the count.

| `REPCACHE_REASON` | What to check |
| --- | --- |
| `invalid` | Check the digest format, reserved zero context, backend and lookup options |
| `inactive` | Module initialization, pairing directory and service identity |
| `offline` | Peer health, network path, listener, clock difference and enrollment |
| `interrupted` | Link or worker changed while a request was pending |
| `timeout` | Round-trip latency, worker scheduling and peer load |
| `busy` or `full` | Contention or saturation of the local mailbox |
| `capacity` | Active key capacity reached. Existing live rows remain intact. |
| `exhausted` | Local request identifier space exhausted. Drain and investigate. |

Alert on persistent unavailability, rising failure counts, increasing
acknowledgment age or sustained growth toward capacity. Check service logs
for startup errors. The enrollment check is local and cannot establish
that another machine is reachable.

## Restart, key replacement and rollback

1. Drain the node and verify its peer is healthy. Plan for the unavailable
   policy to take effect while one side is offline.
2. Stop Apache on that node. Keep its pairing directory and platform key
   storage intact. Replace all runtime binaries together.
3. Check the local enrollment and Apache configuration, start the service
   and wait for the live health probe to show ready on both peers.
4. Repeat the cross-node test and only then return the node to traffic.
   Repeat for the other member. Do not mix incompatible wire versions.

The rcp2 enrollment format and protocol are incompatible with rcp1.
Drain both members for this transition. Create fresh enrollment in new
directories, switch both configurations, and check the live link before
returning either to traffic. Volatile state cannot cross this upgrade.
Keep the previous binaries, configuration and identity directories separate
for recovery. Same-version rolling restarts recover the surviving state.

On reconnection the primary streams a complete snapshot unless it is cold
and the replica has the surviving copy. A receiver stages the entire image,
validates its epoch, sequence, bounds and timestamps, then replaces the
local copy. Incomplete images never become ready. If both copies are lost
the next pair starts empty. There is no durable transaction log.

Under normal rotation each member generates its own replacement key,
offers its public key digest over the existing authenticated channel and
waits for the partner to persist the pending pin. A fresh handshake proves
possession. Old pins retire on activation and old local keys are removed
after recovery. Refresh and rotation can briefly interrupt confirmation.
If a key is lost or compromised, isolate both members. Use fresh directories,
identities and a new console comparison. Never approve an unexpected key
solely because the network address matches.

For rollback drain first and restore the prior matching module, library,
utility and configuration. Verify local config and the shared count again.
If the earlier build has no compatible protocol, switch to the previously
reviewed local policy on both nodes during a maintenance window. The local
counter store does not import replicated values. Keep identity data out of
installation archives, support bundles and source control.

## Uninstalling

Drain traffic and remove or replace dependent rules on both peers first.
Stop Apache. Remove the RepCache directives, its module and library load
lines, and any probe configuration. Validate the remaining configuration
with `httpd -t`. Once no other process uses these files, remove only the
three installed runtime files listed in the [code signing policy](code-signing.md).
Start Apache and verify the affected routes and the intended fallback policy.

Retire the peer-only network access rule when both nodes are decommissioned.
After the rollback window, have an authorized administrator retire the
dedicated Windows machine keys or Unix key files and the associated private
pairing directories. Confirm ownership before deleting anything. Removing
the module alone leaves the enrollment state in place.
