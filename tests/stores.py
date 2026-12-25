# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests of the store link: two rl_node processes over real TLS on loopback.

Usage: stores.py <path-to-rl_node> [case ...]
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from recovery import FaultLink

STORE = "s"
DELETION_FILE = STORE.encode().hex() + ".del"
# name binding budget max_value tombstone_seconds max_lifetime clock_tolerance sweep_grace link_allowance
STORE_LINE = "store s b1 1048576 4096 120 3600 5 10 0"
# Links that fail fast, so that each case is short; the timing relation of
# the store above still holds (500 * 120 > 10000 + 3000 + 2 * 1000 + 100).
FAST = {"keepalive": 1000, "backoff_min": 100, "backoff_max": 1000}
SEND_INTERVAL_MS = 100   # rl::Timing::send_interval, the default
# long_split: how long its split lasts, in s, from the cut being noticed. More
# than half its tombstone retention (8 s), and short enough that its removes
# (16 s) are still in force when the copy is taken after the heal.
LONG_SPLIT_S = 10


def ensure(check, message):
    if not check:
        raise RuntimeError(message)


class Skipped(Exception):
    """A case that cannot run here; reported as skipped, never as ok."""


def h(text):
    return text.encode().hex() if text else "-"


def wait_for(predicate, seconds, what):
    until = time.monotonic() + seconds
    while True:
        if predicate():
            return
        if time.monotonic() >= until:
            raise RuntimeError("timed out: " + what)
        time.sleep(0.02)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Relay(FaultLink):
    """FaultLink with the relay cut: pause, and close the connection it carries."""

    def __init__(self, destination):
        self.carried = []
        self.carried_lock = threading.Lock()
        super().__init__(destination)

    def relay(self, server, client):
        with self.carried_lock:
            self.carried = [server, client]
        try:
            super().relay(server, client)
        finally:
            with self.carried_lock:
                self.carried = []

    def hold(self):
        """Relay pause: bytes are thrown away without closing, and a new connection is closed at once."""
        self.pause.set()

    def sever(self):
        """Relay cut: pause, and close the connection the relay carries."""
        self.pause.set()
        with self.carried_lock:
            for s in self.carried:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def heal(self):
        self.pause.clear()


class Proc:
    """One rl_node run process: commands on stdin, one reply line each; Sink lines on stderr."""

    def __init__(self, exe, config, args=()):
        self.p = subprocess.Popen([str(exe), "run", str(config), *args], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.lines = []
        self.lock = threading.Lock()
        self.cmd_lock = threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.p.stderr:
            with self.lock:
                self.lines.append(line.rstrip("\n"))

    def cmd(self, line):
        """The reply, or None once the process has ended."""
        with self.cmd_lock:
            if self.p.poll() is not None:
                return None
            try:
                self.p.stdin.write(line + "\n")
                self.p.stdin.flush()
                reply = self.p.stdout.readline()
            except (OSError, ValueError):
                return None
            return reply.rstrip("\n") if reply else None

    def events(self, label):
        out = []
        with self.lock:
            lines = list(self.lines)
        for line in lines:
            if not line.startswith("event=" + label + " "):
                continue
            out.append(dict(part.split("=", 1) for part in line.split()))
        return out

    def all_lines(self):
        with self.lock:
            return list(self.lines)

    def end(self, how):
        if self.p.poll() is None:
            if how == "kill":
                self.p.kill()
            elif how == "quit":
                with self.cmd_lock:
                    try:
                        self.p.stdin.write("quit\n")
                        self.p.stdin.flush()
                    except OSError:
                        pass
        self.p.wait(30)
        self.reader.join(5)
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            try:
                f.close()
            except OSError:
                pass


class Pair:
    """Two nodes, enrolled as a pair, node 1 listening; node 2 dials through a Relay when relay is set."""

    def __init__(self, exe, base, setting="available", timing=None, stores=None, extra=None, relay=True,
                 deletion_max=16 << 20):
        self.exe = exe
        self.root = Path(tempfile.mkdtemp(dir=base)).resolve()
        self.setting = setting
        self.timing = dict(FAST)
        self.timing.update(timing or {})
        self.stores = {1: list(stores or [STORE_LINE]), 2: list(stores or [STORE_LINE])}
        self.extra = {1: [], 2: []}
        for n, lines in (extra or {}).items():
            self.extra[n] = list(lines)
        self.deletion_max = deletion_max
        ports = set()
        while len(ports) < 2:
            ports.add(free_port())
        self.address = {n: "127.0.0.1:%d" % port for n, port in zip((1, 2), sorted(ports))}
        self.link = None
        while relay and not self.link:
            link = Relay(self.address[1])
            if int(link.address.split(":")[1]) in ports:   # took a port meant for a node
                link.close()
            else:
                self.link = link
        self.enrollment = {1: self.root / "e1", 2: self.root / "e2"}
        self.deletions = {1: self.root / "d1", 2: self.root / "d2"}
        for n in (1, 2):
            self.deletions[n].mkdir(mode=0o700)
        self.members = {1: "1 2", 2: "1 2"}
        self.enroll(self.enrollment[1], self.address[1], self.enrollment[2], self.address[2],
                    self.link.address if self.link else None)
        self.procs = {}
        self.finished = {1: [], 2: []}   # the Sink lines of each node's processes that have ended

    def enroll(self, dir_a, address_a, dir_b, address_b, dial=None):
        args = [str(self.exe), "enroll", str(dir_a), address_a, str(dir_b), address_b]
        if dial:
            args += ["--dial", dial]
        done = subprocess.run(args, capture_output=True, text=True, timeout=60)
        ensure(done.returncode == 0 and done.stdout.strip() == "ok", "enroll failed")

    def config(self, n):
        other = 3 - n
        lines = ["node %d" % n, "members " + self.members[n], "setting " + self.setting,
                 "peer %d %s" % (other, self.enrollment[n]),
                 "deletions %s %d" % (self.deletions[n], self.deletion_max)]
        lines += self.stores[n]
        lines += ["timing %s %d" % (k, v) for k, v in self.timing.items()]
        lines += self.extra[n]
        path = self.root / ("node%d.conf" % n)
        path.write_text("\n".join(lines) + "\n")
        return path

    def start(self, n, args=()):
        ensure(n not in self.procs, "node already running")
        self.procs[n] = Proc(self.exe, self.config(n), args)
        return self.procs[n]

    def end(self, n, how="kill"):
        proc = self.procs.pop(n)
        proc.end(how)
        self.finished[n] += proc.all_lines()

    def __getitem__(self, n):
        return self.procs[n]

    def cmd(self, n, line):
        reply = self.procs[n].cmd(line)
        ensure(reply is not None, "node %d ended" % n)
        return reply

    def state(self, n, store=STORE):
        return self.cmd(n, "state " + store)

    def wait_state(self, n, prefix, seconds=20, store=STORE):
        wait_for(lambda: self.state(n, store).startswith(prefix), seconds,
                 "node %d %s %s, is %s" % (n, store, prefix, self.state(n, store)))

    def read(self, n, ctx, key, store=STORE):
        return self.cmd(n, "read %s %s %s" % (store, h(ctx), h(key)))

    def create(self, n, ctx, key, value, ttl=600, store=STORE):
        return self.cmd(n, "create %s %s %s %s %d" % (store, h(ctx), h(key), h(value), ttl))

    def update(self, n, ctx, key, value, ttl=600, store=STORE):
        return self.cmd(n, "update %s %s %s %s %d 0" % (store, h(ctx), h(key), h(value), ttl))

    def remove(self, n, ctx, key, store=STORE):
        return self.cmd(n, "remove %s %s %s" % (store, h(ctx), h(key)))

    def report(self, n):
        parts = {}
        for section in self.cmd(n, "report").split(" ; "):
            fields = dict(part.split("=", 1) for part in section.split())
            parts[("store", fields["store"]) if "store" in fields else ("peer", fields["peer"])] = fields
        return parts

    def records(self, n, store=STORE):
        return int(self.report(n)[("store", store)]["records"])

    def start_both(self, args=None):
        args = args or {}
        self.start(1, args.get(1, ()))
        self.start(2, args.get(2, ()))
        self.wait_state(1, "serving")
        self.wait_state(2, "serving")

    def downs(self, n):
        return len(self.procs[n].events("link_down"))

    def ups(self, n):
        return len(self.procs[n].events("link_up"))

    def wait_linked(self, ups_before, seconds=20):
        """Both nodes have reported a link_up beyond the counts given, and both serve."""
        wait_for(lambda: all(self.ups(n) > ups_before[n] for n in (1, 2)), seconds, "relink")
        self.wait_state(1, "serving")
        self.wait_state(2, "serving")

    def close(self):
        for n in list(self.procs):
            self.end(n)
        if os.environ.get("STORES_DEBUG"):
            for n in (1, 2):
                for line in self.finished[n]:
                    print("node%d: %s" % (n, line), file=sys.stderr)
        if self.link:
            self.link.close()
        shutil.rmtree(self.root, ignore_errors=True)


def same_read(p, ctx, key):
    a, b = p.read(1, ctx, key), p.read(2, ctx, key)
    return a == b and a.startswith("ok ")


def missing_on_both(p, ctx, key):
    return p.read(1, ctx, key) == "missing" and p.read(2, ctx, key) == "missing"


# ----- The cases. Each takes the rl_node path and a base directory.

def replication(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        ensure(p.create(1, "c", "k", "v1") == "ok 1", "create")
        wait_for(lambda: same_read(p, "c", "k"), 5, "create replicated")
        ensure(p.read(2, "c", "k").split()[3] == h("v1"), "value")
        ensure(p.update(2, "c", "k", "v2") == "ok 2", "update")
        wait_for(lambda: p.read(1, "c", "k").startswith("ok 2 ") and same_read(p, "c", "k"), 5, "update replicated")
        ensure(p.remove(1, "c", "k") == "ok", "remove")
        wait_for(lambda: missing_on_both(p, "c", "k"), 5, "remove replicated")
    finally:
        p.close()


def restart(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        ensure(p.cmd(1, "fill s %s 500 64 600" % h("c")) == "ok=500", "fill")
        wait_for(lambda: p.records(2) == 500, 10, "fill replicated")
        p.end(1)
        ensure(p.read(2, "c", "k0").startswith("ok "), "node 2 answers while node 1 is down")
        p.start(1)
        while True:
            r = p.read(1, "c", "k0")
            s = p.state(1)
            if s.startswith("serving"):
                break
            ensure(r == "unavailable", "read before serving: " + r)
        for i in range(500):
            ensure(same_read(p, "c", "k%d" % i), "key %d after restart" % i)
        recovered = p[1].events("recovered")
        ensure(len(recovered) == 1 and recovered[0]["records"] == "500", "recovered event")
    finally:
        p.close()


def background_send(exe, base):
    p = Pair(exe, base, timing={"keepalive": 500, "backoff_max": 400})
    try:
        p.start_both()
        downs = p.downs(2)
        p.link.hold()
        t0 = time.monotonic()
        ensure(p.create(1, "c", "paused", "v") == "ok 1", "create while paused")
        ensure(time.monotonic() - t0 < 0.5, "create waited on the link")
        wait_for(lambda: p.downs(2) > downs, 5, "pause noticed")
        p.link.heal()
        wait_for(lambda: p.read(2, "c", "paused").startswith("ok "), SEND_INTERVAL_MS / 1000 + 1,
                 "write sent after heal")
        # The same key created on both in one instant: both ok, then one value.
        barrier = threading.Barrier(2)

        def create(n):
            barrier.wait()
            return p.create(n, "c", "both", "from%d" % n)

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(create, (1, 2)))
        ensure(results == ["ok 1", "ok 1"], "both creates ok: %s" % results)
        wait_for(lambda: same_read(p, "c", "both"), 5, "one value for both creates")
    finally:
        p.close()


def delete(exe, base):
    # A remove while node 2 is joining from a slow exchange.
    stores = ["store s b1 16777216 4096 120 3600 5 10 0"]
    p = Pair(exe, base, stores=stores, timing={"startup_wait": 1000})
    try:
        p.start(1)
        p.wait_state(1, "serving")
        ensure(p.cmd(1, "fill s %s 20000 16 600" % h("c")) == "ok=20000", "fill 20000")
        p.start(2)
        ensure(p.state(2).startswith("joining"), "node 2 joining")
        ensure(p.remove(1, "c", "k5") == "ok" and p.remove(1, "c", "k19950") == "ok", "removes")
        ensure(p.state(2).startswith("joining"), "node 2 still joining after the removes")
        p.wait_state(2, "serving")
        wait_for(lambda: p.records(2) == 19998, 10, "copy on node 2")
        ensure(p.read(2, "c", "k5") == "missing" and p.read(2, "c", "k19950") == "missing", "removes on node 2")
        ensure(p.read(2, "c", "k6").startswith("ok "), "other keys on node 2")
    finally:
        p.close()

    p = Pair(exe, base, timing={"leave": 2000})
    try:
        p.start_both()
        for key in ("split", "crash", "stop"):
            ensure(p.create(1, "c", key, "v") == "ok 1", "create " + key)
        wait_for(lambda: all(same_read(p, "c", k) for k in ("split", "crash", "stop")), 5, "creates replicated")
        # Split, remove on 2, update on 1, heal.
        ups = {n: p.ups(n) for n in (1, 2)}
        downs = p.downs(2)
        p.link.sever()
        wait_for(lambda: p.downs(2) > downs, 5, "cut noticed")
        ensure(p.remove(2, "c", "split") == "ok", "remove on 2")
        ensure(p.update(1, "c", "split", "w") == "ok 2", "update on 1")
        p.link.heal()
        p.wait_linked(ups)
        wait_for(lambda: missing_on_both(p, "c", "split"), 10, "split remove wins")
        # Linked, paused, remove on 1, crash at once, start, heal.
        p.link.hold()
        ensure(p.remove(1, "c", "crash") == "ok", "remove before crash")
        p.end(1, "quit")
        p.start(1)
        p.link.heal()
        p.wait_state(1, "serving")
        wait_for(lambda: missing_on_both(p, "c", "crash"), 15, "remove survives the crash")
        # The same with a stop whose goodbye is lost.
        losses = len(p[2].events("peer_lost"))
        p.link.hold()
        ensure(p.remove(1, "c", "stop") == "ok", "remove before stop")
        ensure(p.cmd(1, "stop") == "ok", "stop")
        p.end(1)
        wait_for(lambda: len(p[2].events("peer_lost")) > losses, 10, "node 2 logs a loss")
        p.start(1)
        p.link.heal()
        p.wait_state(1, "serving")
        wait_for(lambda: missing_on_both(p, "c", "stop"), 15, "remove survives the lost goodbye")
    finally:
        p.close()


def crash_in_split(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        ensure(p.create(1, "c", "k", "v") == "ok 1", "create")
        for i in range(5):
            ensure(p.create(1, "ctx2", "k%d" % i, "v") == "ok 1", "create in ctx2")
        wait_for(lambda: same_read(p, "c", "k") and same_read(p, "ctx2", "k4"), 5, "creates replicated")
        for op in ("remove", "remove_context"):
            ups = {n: p.ups(n) for n in (1, 2)}
            downs = p.downs(2)
            p.link.sever()
            wait_for(lambda: p.downs(2) > downs, 5, "cut noticed")
            if op == "remove":
                ensure(p.remove(1, "c", "k") == "ok", "remove in the split")
            else:
                ensure(p.cmd(1, "remove_context s %s" % h("ctx2")) == "ok", "remove_context in the split")
            p.end(1, "quit")
            p.start(1)
            p.link.heal()
            p.wait_linked({1: 0, 2: ups[2]})
            if op == "remove":
                wait_for(lambda: missing_on_both(p, "c", "k"), 10, "remove survives a crash in a split")
            else:
                wait_for(lambda: all(missing_on_both(p, "ctx2", "k%d" % i) for i in range(5)), 10,
                         "remove_context survives a crash in a split")
    finally:
        p.close()


def deletion_file(exe, base):
    # The bound holds the header and one record for the first tombstone:
    # 8 + (8 + 4 + 65 + context + key), the tombstone's encoding being 65
    # bytes beside its context and key.
    bound = 8 + 8 + 4 + 65 + len("c") + len("k1")
    p = Pair(exe, base, deletion_max=bound)
    path = p.deletions[1] / DELETION_FILE
    try:
        p.start_both()
        ensure(p.remove(1, "c", "none") == "missing", "remove of a missing key")
        ensure(not path.exists(), "a remove of a missing key leaves no file")
        for key in ("k1", "k2"):
            ensure(p.create(1, "c", key, "v") == "ok 1", "create " + key)
        wait_for(lambda: same_read(p, "c", "k2"), 5, "creates replicated")
        ups = {n: p.ups(n) for n in (1, 2)}
        downs = p.downs(2)
        p.link.sever()   # no acknowledgement can empty the file meanwhile
        wait_for(lambda: p.downs(2) > downs, 5, "cut noticed")
        ensure(p.remove(1, "c", "k1") == "ok", "first remove")
        ensure(path.exists() and path.stat().st_size == bound, "the file holds the first entry")
        if os.name != "nt":
            ensure(path.stat().st_mode & 0o777 == 0o600, "deletion file mode")
        ensure(p.remove(1, "c", "k2") == "no_room", "second remove past the bound")
        ensure(p.read(1, "c", "k2").startswith("ok ") and p.read(2, "c", "k2").startswith("ok "), "k2 kept")
        p.link.heal()
        p.wait_linked(ups)
        wait_for(lambda: p.read(2, "c", "k1") == "missing", 10, "remove merged")
        wait_for(lambda: not path.exists(), 10, "the file is gone after the merge")
        ensure(p.read(1, "c", "k2").startswith("ok ") and p.read(2, "c", "k2").startswith("ok "), "k2 still kept")
        # A byte flipped in a kept file.
        downs = p.downs(2)
        p.link.sever()
        wait_for(lambda: p.downs(2) > downs, 5, "cut noticed")
        ensure(p.remove(1, "c", "k2") == "ok", "remove to keep")
        p.end(1, "quit")
        data = bytearray(path.read_bytes())
        data[8 + 12 + 57] ^= 0x01   # the first byte of the entry's context
        path.write_bytes(bytes(data))
        p.link.heal()
        for _ in range(2):
            p.start(1)
            ensure(p.state(1) == "failed deletion_file", "damaged file fails the store")
            ensure(p.read(1, "c", "k2") == "unavailable", "a Failed store serves nothing")
            p.end(1, "quit")
        path.unlink()
        p.start(1)
        p.wait_state(1, "serving")
        ensure(p.state(2).startswith("serving"), "node 2 serving")
    finally:
        p.close()


def planned_stop(exe, base):
    for setting in ("available", "strict"):
        # A budget the writes of the case never fill.
        p = Pair(exe, base, setting=setting, stores=["store s b1 67108864 4096 120 3600 5 10 0"])
        try:
            p.start_both()
            answered = []
            lock = threading.Lock()
            stopping = threading.Event()

            def writer(t):
                i = 0
                while True:
                    key = "t%d-%d" % (t, i)
                    r = p[1].cmd("create s %s %s %s 600" % (h("c"), h(key), h("v")))
                    if r is None:
                        return
                    if r.startswith("ok "):
                        with lock:
                            answered.append(key)
                    elif not stopping.is_set():
                        raise RuntimeError("write refused before the stop: " + r)
                    i += 1

            with ThreadPoolExecutor(2) as pool:
                writers = [pool.submit(writer, t) for t in (0, 1)]
                time.sleep(1.0)
                stopping.set()
                ensure(p.cmd(1, "stop") == "ok", "stop")
                for w in writers:
                    w.result()
            p.end(1)
            left = [l for l in p.finished[1] if l.startswith("event=left ")]
            ensure(len(left) == 1 and " acked=1" in left[0], "one left acked=1 line (%s): %s" % (setting, left))
            ensure(len(answered) > 10, "writes before the stop")
            wait_for(lambda: len(p[2].events("peer_left")) == 1, 5, "node 2 logs peer_left")
            time.sleep(1.5)   # longer than the keepalive bound: nothing follows the leave
            ensure(p.state(2).startswith("serving"), "node 2 serving after the leave (%s)" % setting)
            ensure(not p[2].events("peer_lost"), "the leave is no loss")
            downs = p[2].events("link_down")
            ensure(downs and downs[-1].get("loss") == "0", "the leave's link_down has loss=0: %s" % downs)
            losses = p.report(2)[("peer", "1")]["losses"]
            ensure(losses == "0", "node 2 reports losses=0 after the leave (%s): %s" % (setting, losses))
            for key in answered:
                ensure(p.read(2, "c", key).startswith("ok "), "write %s held by node 2" % key)
        finally:
            p.close()

    # A leave whose peer does not answer ends at the leave setting, which may
    # be longer than 3 s; the keepalive bound (twice keepalive) is longer still.
    p = Pair(exe, base, timing={"leave": 5000, "keepalive": 5000})
    try:
        p.start_both()
        p.link.hold()
        t0 = time.monotonic()
        ensure(p.cmd(1, "stop") == "ok", "stop")
        took = time.monotonic() - t0
        p.end(1)
        ensure(4.5 <= took < 8, "leave took %.1f s" % took)
        left = [l for l in p.finished[1] if l.startswith("event=left ")]
        ensure(len(left) == 1 and " acked=0" in left[0], "left acked=0: %s" % left)
    finally:
        p.close()


def peer_loss(exe, base):
    for setting, survivor in (("available", "serving"), ("strict", "frozen")):
        p = Pair(exe, base, setting=setting)
        try:
            p.start_both()
            ensure(p.create(1, "c", "k", "v") == "ok 1", "create")
            wait_for(lambda: same_read(p, "c", "k"), 5, "create replicated")

            def check(nodes, losses):
                for n in nodes:
                    wait_for(lambda: len(p[n].events("peer_lost")) > losses[n], 10, "loss on node %d" % n)
                    p.wait_state(n, survivor, 10)
                    r = p.read(n, "c", "k")
                    ensure(r == "unavailable" if survivor != "serving" else r.startswith("ok "),
                           "read on node %d %s: %s" % (n, survivor, r))

            # Kill.
            p.end(2)
            check([1], {1: 0})
            losses = p.report(1)[("peer", "2")]["losses"]
            ensure(losses == "1", "node 1 reports losses=1 after the kill (%s): %s" % (setting, losses))
            ensure(p[1].events("link_down")[-1].get("loss") == "1", "the kill's link_down has loss=1")
            p.start(2)
            p.wait_state(1, "serving")
            p.wait_state(2, "serving")
            # Relay cut, and relay pause: the keepalive bound ends the link.
            for fault in ("sever", "hold"):
                ups = {n: p.ups(n) for n in (1, 2)}
                losses = {n: len(p[n].events("peer_lost")) for n in (1, 2)}
                getattr(p.link, fault)()
                check([1, 2], losses)
                p.link.heal()
                p.wait_linked(ups)
        finally:
            p.close()


def never_empty(exe, base):
    p = Pair(exe, base, setting="strict")
    try:
        p.start_both()
        ensure(p.cmd(1, "fill s %s 100 32 600" % h("c")) == "ok=100", "fill")
        wait_for(lambda: p.records(2) == 100, 10, "fill replicated")
        p.end(2)
        p.wait_state(1, "frozen", 10)
        ensure(p.read(1, "c", "k0") == "unavailable", "frozen read")
        ensure(p.records(1) == 100, "frozen node keeps its records")
        p.start(2)
        p.wait_state(1, "serving")
        p.wait_state(2, "serving")
        ensure(p.records(1) == 100 and p.records(2) == 100, "both hold 100")
    finally:
        p.close()


def all_down(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        p.end(1)
        p.end(2)
        p.start_both()
        for n in (1, 2):
            ensure(p.records(n) == 0, "zero records")
            ensure(len(p[n].events("started_empty")) == 1 and not p[n].events("recovered"), "started_empty")
    finally:
        p.close()


def capacity(exe, base):
    # A link allowance large enough that only the budget refuses.
    p = Pair(exe, base, stores=["store s b1 1048576 4096 120 3600 5 10 16777216"])
    try:
        p.start_both()
        value = "v" * 4000
        keys = []
        while True:
            key = "k%d" % len(keys)
            r = p.create(1, "c", key, value)
            if r == "no_room":
                break
            ensure(r == "ok 1", "create " + r)
            keys.append(key)
            ensure(len(keys) < 1000, "never full")
        wait_for(lambda: p.records(2) == len(keys), 10, "full store replicated")
        ensure(p.create(2, "c", key, value) == "no_room", "the same create on node 2")
        for k in keys:
            ensure(same_read(p, "c", k), "key %s on both" % k)
        ensure(p.remove(1, "c", keys[0]) == "ok" and p.remove(2, "c", keys[1]) == "ok", "removes when full")
        for n in (1, 2):
            s = p.report(n)[("store", STORE)]
            ensure(int(s["used"]) <= int(s["limit"]), "used <= limit on node %d" % n)
    finally:
        p.close()


def fail_closed(exe, base):
    def none_reads(p):
        for n in p.procs:
            ensure(p.read(n, "c", "k") == "unavailable", "a read on node %d" % n)

    p = Pair(exe, base, stores=["store s b1 1048576 4096 1 3600 5 0 0"])
    try:
        p.start(1)
        p.start(2)
        for n in (1, 2):
            ensure(p.state(n) == "failed config", "tombstone_seconds 1")
        none_reads(p)
    finally:
        p.close()

    waiting = {"startup_wait": 60000}
    for name, extra, stores2, cause in (
            ("binding", {}, ["store s b2 1048576 4096 120 3600 5 10 0"], "shape_binding"),
            ("budget", {}, ["store s b1 2097152 4096 120 3600 5 10 0"], "shape_budget"),
            ("chunk_bytes", {2: ["chunk_bytes 32768"]}, None, "setting")):
        p = Pair(exe, base, timing=waiting, extra=extra)
        if stores2:
            p.stores[2] = stores2
        try:
            p.start(1)
            p.start(2)
            for n in (1, 2):
                p.wait_state(n, "joining " + cause, 10)
            none_reads(p)
        finally:
            p.close()

    # Node 2 with an enrollment from another pair, made for node 1's address.
    p = Pair(exe, base, timing=waiting, relay=False)
    try:
        other_a, other_b = p.root / "x1", p.root / "x2"
        p.enroll(other_a, p.address[1], other_b, "127.0.0.1:%d" % free_port())
        p.enrollment[2] = other_b
        p.start(1)
        p.start(2)
        # Node 2 refuses node 1's key first, so node 1 sees only a closed handshake.
        p.wait_state(2, "joining pin", 10)
        ensure(p.state(1).startswith("joining"), "node 1 joining")
        none_reads(p)
    finally:
        p.close()

    p = Pair(exe, base, timing=waiting)
    try:
        p.start(1)
        p.start(2, ["--wall-offset-ms", "9000"])
        p.wait_state(1, "joining clock", 10)
        ensure(p.state(2).startswith("joining"), "node 2 joining")
        none_reads(p)
    finally:
        p.close()


def two_servers(exe, base):
    p = Pair(exe, base)
    p.members[1] = "1 2 3"
    try:
        p.start(1)
        ensure(p.state(1) == "failed too_many_members", "three members refused")
        ensure(p.read(1, "c", "k") == "unavailable", "nothing served")

        # The reader thread may not have taken the line from stderr yet.
        def lines():
            return [l for l in p[1].all_lines() if "cause=too_many_members" in l]

        wait_for(lambda: lines(), 5, "the line with the cause")
        ensure(len(lines()) == 1, "one line with the cause: %s" % lines())
    finally:
        p.close()


def long_split(exe, base):
    # A split longer than half the 16 s tombstone retention, with the removes
    # still in force when the copy is taken (LONG_SPLIT_S). The timing
    # relation holds: 500 * 16 > 1000 + 500 + 2 * 1000 + 100.
    timing = {"exchange_stall": 1000, "keepalive": 1000, "resume_wait": 500}
    p = Pair(exe, base, timing=timing, stores=["store s b1 1048576 4096 16 3600 5 1 0"])
    try:
        p.start_both()
        for key in ("a", "b"):
            ensure(p.create(1, "c", key, "v") == "ok 1", "create " + key)
        wait_for(lambda: same_read(p, "c", "a") and same_read(p, "c", "b"), 5, "creates replicated")
        ups = {n: p.ups(n) for n in (1, 2)}
        downs = p.downs(2)
        p.link.sever()
        wait_for(lambda: p.downs(2) > downs, 10, "cut noticed")
        ensure(p.remove(1, "c", "a") == "ok", "remove on node 1")
        ensure(p.remove(2, "c", "b") == "ok", "remove on node 2")
        time.sleep(LONG_SPLIT_S)
        p.link.heal()
        p.wait_linked(ups, 30)
        wait_for(lambda: missing_on_both(p, "c", "a") and missing_on_both(p, "c", "b"), 15, "both removes kept")
        ensure(len(p[2].events("copy_discarded")) == 1, "one copy_discarded on node 2")
        ensure(not p[1].events("copy_discarded"), "node 1 keeps its copy")
    finally:
        p.close()


def link_upkeep(exe, base):
    p = Pair(exe, base, timing={"refresh": 3000}, extra={1: ["rotate_after 5"], 2: ["rotate_after 5"]},
             stores=["store s b1 67108864 4096 120 3600 5 10 0"])   # a budget 30 s of writes never fill
    try:
        p.start_both()
        failures = []
        until = time.monotonic() + 30

        def work(n):
            i = 0
            ctx = "u%d" % n
            while time.monotonic() < until:
                r = p.create(n, ctx, "k%d" % i, "v")
                t = p.cmd(n, "touch s %s 600" % h(ctx))
                if r != "ok 1" or t != "ok":
                    failures.append((n, r, t))
                i += 1
                time.sleep(0.01)

        with ThreadPoolExecutor(2) as pool:
            list(pool.map(work, (1, 2)))
        ensure(not failures, "writes refused: %s" % failures[:5])
        for n in (1, 2):
            states = p[n].events("state")
            first = next(i for i, e in enumerate(states) if e["state"] == "serving")
            ensure(len(states) == first + 1, "a state change after the first serving on node %d" % n)
            ensure(len(p[n].events("exchange_end")) == 1, "one exchange_end on node %d" % n)
            ensure(len(p[n].events("key_current")) >= 1, "a rotation on node %d" % n)
            ensure(len(p[n].events("rehandshake_end")) >= 2, "refreshes on node %d" % n)
    finally:
        p.close()


def store_independence(exe, base):
    s = STORE_LINE
    t1 = "store t b1 1048576 4096 120 3600 5 10 0"
    t2 = "store t b1 2097152 4096 120 3600 5 10 0"
    p = Pair(exe, base, timing={"startup_wait": 60000})
    p.stores = {1: [s, t1], 2: [s, t2]}
    try:
        p.start_both()
        ensure(p.create(1, "c", "k", "v") == "ok 1", "create in s")
        wait_for(lambda: same_read(p, "c", "k"), 5, "s replicates")
        for n in (1, 2):
            p.wait_state(n, "joining shape_budget", 10, store="t")
            ensure(p.read(n, "c", "k", store="t") == "unavailable", "t serves nothing")
    finally:
        p.close()


def isolation(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        bad = []
        until = time.monotonic() + 10

        def work(args):
            n, t = args
            rng = random.Random(n * 100 + t)
            contexts = ["n%dt%dc%d" % (n, t, c) for c in range(16)]
            created = set()
            counter = 0
            while time.monotonic() < until:
                ctx, key = rng.choice(contexts), "key%d" % rng.randrange(8)
                counter += 1
                value = "%s/%s/%d" % (ctx, key, counter)
                if (ctx, key) in created:
                    r = p.update(n, ctx, key, value)
                else:
                    r = p.create(n, ctx, key, value)
                    created.add((ctx, key))
                if not r.startswith("ok "):
                    bad.append(("write", n, ctx, key, r))
                # Read any thread's context, on either node.
                rn = rng.choice((1, 2))
                other = "n%dt%dc%d" % (rng.choice((1, 2)), rng.randrange(4), rng.randrange(16))
                okey = "key%d" % rng.randrange(8)
                r = p.read(rn, other, okey)
                if r.startswith("ok "):
                    got = bytes.fromhex(r.split()[3]).decode()
                    if not got.startswith("%s/%s/" % (other, okey)):
                        bad.append(("read", rn, other, okey, got))
                elif r != "missing":
                    bad.append(("read", rn, other, okey, r))

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(work, [(n, t) for n in (1, 2) for t in range(4)]))
        ensure(not bad, "isolation: %s" % bad[:5])
    finally:
        p.close()


def downgrade(exe, base):
    openssl = shutil.which("openssl")
    if not openssl:
        raise Skipped("no openssl program")
    p = Pair(exe, base, relay=False)
    try:
        # s_client stands in for the dialer, node 2, with its enrolled key and a
        # certificate made from it, so that only the protocol or the cipher can
        # be what the listener refuses.
        fields = (p.enrollment[2] / "peer.conf").read_text().split()
        key = p.enrollment[2] / (fields[6] + ".key")   # rcp2 role local remote created cluster key_name ...
        cert = p.root / "dialer.pem"
        made = subprocess.run([openssl, "req", "-new", "-x509", "-key", str(key), "-subj", "/CN=cache-peer.invalid",
                               "-days", "1", "-out", str(cert)], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=20)
        if made.returncode != 0:
            version = subprocess.run([openssl, "version"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                     timeout=20).stdout.strip()
            found = re.match(r"OpenSSL (\d+)\.(\d+)", version)
            if found and (int(found.group(1)), int(found.group(2))) < (3, 5):
                raise Skipped("%s has no ML-DSA, which needs OpenSSL 3.5" % version)
            raise Skipped("the dialer's key cannot be read by %s here" % (version or "openssl"))
        p.start(1)   # the listener alone, so the handshake is not held behind a link
        time.sleep(0.3)
        # The group and signature the transport allows (src/tls.cpp), so that
        # nothing but the protocol or the cipher differs from the dialer's own.
        client = [openssl, "s_client", "-connect", p.address[1], "-cert", str(cert), "-key", str(key),
                  "-groups", "MLKEM1024", "-sigalgs", "mldsa87"]
        done = subprocess.run(client + ["-tls1_3"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=20)
        ensure(re.search(r"New, TLSv1\.3, Cipher is", done.stdout),
               "the dialer's own handshake did not complete: %s %s" % (done.stdout[-1500:], done.stderr[-1500:]))
        for args in (["-tls1_2"], ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]):
            done = subprocess.run(client + args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
            ensure(not re.search(r"New, TLSv1\.[0-9], Cipher is", done.stdout),
                   "a downgraded handshake completed: %s" % args)
    finally:
        p.close()


def write_latency(exe, base):
    p = Pair(exe, base)
    try:
        p.start_both()
        line = p.cmd(1, "bench s 2000 256")
        ensure(re.fullmatch(r"p50_us=\d+ p99_us=\d+ p999_us=\d+ errors=0", line), "bench: " + line)
        print("write_latency: " + line, flush=True)
    finally:
        p.close()


CASES = [replication, restart, background_send, delete, crash_in_split, deletion_file, planned_stop, peer_loss,
         never_empty, all_down, capacity, fail_closed, two_servers, long_split, link_upkeep, store_independence,
         isolation, downgrade, write_latency]


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    exe = Path(sys.argv[1]).resolve()
    if not exe.is_file():
        print("no rl_node at " + str(exe), file=sys.stderr)
        return 1
    wanted = set(sys.argv[2:])
    base = Path(tempfile.mkdtemp(prefix="rl-stores-")).resolve()
    passed, skipped, failed = 0, 0, 0
    try:
        for case in CASES:
            if wanted and case.__name__ not in wanted:
                continue
            t0 = time.monotonic()
            try:
                case(exe, base)
                passed += 1
                print("ok %s %.1fs" % (case.__name__, time.monotonic() - t0), flush=True)
            except Skipped as why:
                skipped += 1
                print("skipped %s: %s" % (case.__name__, why), flush=True)
            except Exception:
                failed += 1
                print("FAILED %s" % case.__name__, flush=True)
                traceback.print_exc()
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("%d ok, %d skipped, %d failed" % (passed, skipped, failed), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
