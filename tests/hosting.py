# SPDX-License-Identifier: Apache-2.0
"""Replicated stores in a real Apache: their settings and the gate."""
import argparse
import contextlib
import http.client
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

JOINING, SERVING, FROZEN, DRAINING = 1, 2, 3, 4       # rl::State
MERGED, PEER_LOST, STALE_COPY = 4, 8, 12               # rl::Cause
WINDOWS = os.name == "nt"
KILL = getattr(signal, "SIGKILL", signal.SIGTERM)      # on Windows os.kill ends the process at once
LATER = 60                                             # for an endpoint that is free again; it takes up to about 20 s
STORE = """<RepCacheStore {name}>
    RepCacheStoreBinding synthetic
    RepCacheStoreClass small {budget} 4096
</RepCacheStore>
"""


def ensure(check, message):
    if not check:
        raise RuntimeError(message)


def health_paths(count, prefix=""):
    """That many RepCacheHealthPath lines, each after a line's end."""
    return "".join(f"\nRepCacheHealthPath /{prefix}{n}" for n in range(count))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def until(check, seconds, message):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = check()
        if got:
            return got
        time.sleep(0.02)
    raise RuntimeError("Timed out: " + message)


def kernel():
    """The calls of Windows that Python does not have."""
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, result, arguments in (("OpenEventW", ctypes.c_void_p, [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]),
                                    ("OpenProcess", ctypes.c_void_p, [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]),
                                    ("CreateNamedPipeW", ctypes.c_void_p,
                                     [ctypes.c_wchar_p] + [ctypes.c_uint32] * 6 + [ctypes.c_void_p]),
                                    ("WaitForSingleObject", ctypes.c_uint32, [ctypes.c_void_p, ctypes.c_uint32]),
                                    ("SetEvent", ctypes.c_int, [ctypes.c_void_p]), ("CloseHandle", ctypes.c_int, [ctypes.c_void_p])):
        call = getattr(k, name)
        call.restype, call.argtypes = result, arguments
    return k


def tell(pid, what):
    """What httpd -k does on Windows: signal the parent's named event."""
    k = kernel()
    event = k.OpenEventW(2, 0, f"ap{pid}_{what}")
    ensure(event, "no event to signal " + what)
    done = k.SetEvent(event)
    k.CloseHandle(event)
    ensure(done, "cannot signal " + what)


def alive(pid):
    """Whether this process runs; one of Unix that ended and was not waited for does not."""
    if WINDOWS:                                        # os.kill(pid, 0) is no question there
        k = kernel()
        process = k.OpenProcess(0x00100000, 0, pid)    # SYNCHRONIZE
        if not process:
            return False
        waits = k.WaitForSingleObject(process, 0) == 0x102
        k.CloseHandle(process)
        return waits
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return not Path("/proc/self/stat").exists()    # gone meanwhile, or a system without /proc


def told(name, text):
    """The end of a log, for whoever reads why a test failed."""
    print(f"--- {name}\n{text[-6000:]}", flush=True)


class Site:
    """One Apache with the given node settings; plain, gated and client hosts."""
    all = []                                           # of the case that runs

    def __init__(self, args, root, stores=("s",), node="", extra="", budget="1M", single=False, log=None, recycle=False, health=()):
        self.args, self.root, self.single, self.log = args, root, single, log
        self.health = health                           # the paths that each gated host checks
        # On Windows a worker that ends makes the server read its settings
        # again, so there only the cases about that have it.
        self.recycle = (20 if recycle else 0) if WINDOWS else 0 if single else 5
        self.helper = (args.dist.resolve() / "bin" / "repcache-pair.exe").as_posix()
        self.all.append(self)
        self.httpd = str(args.httpd.resolve())
        self.port, self.count, self.heard, self.proc = free_port(), 0, None, None
        self.env = {}                                  # more of it for the server
        self.endpoint = f"\\\\.\\pipe\\hosting-{os.getpid()}-{self.port}" if WINDOWS else str(root / "repcache-store.sock")
        self.tool = args.dist.resolve() / "bin" / ("repcache-pair.exe" if WINDOWS else "repcache-pair")
        if not WINDOWS:                                # another account may not reach the build's own directory
            self.tool = shutil.copy(self.tool, root / "repcache-pair")
        root.chmod(0o755)
        (root / "www").mkdir()
        for page in ("page", "check", "err", "health", "live", "ready"):
            (root / "www" / page).write_text("CONTENT-" + page)
        self.own = root / "owner"
        self.own.mkdir()
        self.control = self.own / "control"
        self.control.write_text("0 none\n")
        self.user = ""
        if not WINDOWS and os.geteuid() == 0:
            import pwd
            account = pwd.getpwnam("www-data")
            self.user = "User www-data\nGroup www-data"
            os.chown(self.own, account.pw_uid, account.pw_gid)
        self.write(stores, node, extra, budget)

    def write(self, stores, node="", extra="", budget="1M"):
        modules = self.args.modules.resolve().as_posix()
        builtins = subprocess.check_output([self.httpd, "-l"], text=True)
        load = [f'LoadModule mpm_{self.args.mpm}_module "{modules}/mod_mpm_{self.args.mpm}.so"'] if "mpm_" not in builtins else []
        binary = (self.args.dist.resolve() / "bin").as_posix()
        root, own = self.root.as_posix(), self.own.as_posix()
        if WINDOWS:
            load = [f'LoadFile "{binary}/repcache.dll"']
            if stores:
                node += f'\nRepCacheNodeHelper "{self.helper}"\nRepCacheNodeEndpoint "{self.endpoint}"'
        for name in ("authz_core", "setenvif", "headers") + (() if WINDOWS else ("unixd",)):
            if f"mod_{name}.c" not in builtins:
                load.append(f'LoadModule {name}_module "{modules}/mod_{name}.so"')
        check = "".join("\n    RepCacheHealthPath " + path for path in self.health)
        rules = [("plain", "")] + [("gate-" + s, "RepCacheRequire " + s + check) for s in stores]
        if stores:
            rules.append(("client", f"RepCacheRequire {stores[0]} client"))
        hosts = "\n".join(f"""<VirtualHost 127.0.0.1:{self.port}>
    ServerName {name}
    {rule}
    ErrorDocument 503 /err
    ErrorDocument 400 /err
</VirtualHost>""" for name, rule in rules)
        defs = "".join(STORE.format(name=s, budget=budget) for s in stores)
        self.conf = self.root / "httpd.conf"
        self.conf.write_text(f"""ServerRoot "{root}"
ServerName localhost
Listen 127.0.0.1:{self.port}
PidFile "{root}/httpd.pid"
ErrorLog "{root}/error.log"
DefaultRuntimeDir "{root}"
LogLevel notice
EnableSendfile Off
EnableMMAP Off
KeepAlive Off
{'ThreadsPerChild 8' if WINDOWS else 'StartServers 2'}
MaxConnectionsPerChild {self.recycle}
{self.user}
{chr(10).join(load)}
LoadModule repcache_module "{binary}/mod_repcache.so"
{'RepCacheNode 1' + chr(10) + f'RepCacheNodeLog "{self.log or own + "/store"}"' if stores else ''}
{node}
{defs}{extra}
DocumentRoot "{root}/www"
<Directory "{root}/www">
    Require all granted
</Directory>
{hosts}
""")

    def test(self):
        run = subprocess.run([self.httpd, "-f", str(self.conf), "-t"], capture_output=True, text=True, env=dict(os.environ, **self.env))
        return run.returncode, run.stdout + run.stderr

    def launch(self):
        env = dict(os.environ, REPCACHE_STAND_IN=str(self.control), **self.env)
        self.heard = None                              # what starts() gave when the stand-in last answered
        self.proc = subprocess.Popen([self.httpd, "-f", str(self.conf), "-X" if self.single else "-DFOREGROUND"],
                                     env=env, start_new_session=not WINDOWS)

    def start(self):
        self.launch()
        def up():
            ensure(self.proc.poll() is None, "Apache exited during startup: " + self.errors()[-800:])
            try:
                return self.get("plain") == 200
            except OSError:
                return False
        until(up, 30 if WINDOWS else 15, "Apache start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            if WINDOWS:
                tell(self.proc.pid, "shutdown")
            else:
                self.proc.send_signal(signal.SIGTERM)
        if self.proc:
            self.proc.wait(timeout=45 if WINDOWS else 20)
        self.proc = None
        if WINDOWS:                                    # it would be replaced, and fetch() forgives what that breaks
            ensure(not re.search(r"child process \d+ exited with status", self.errors()), "a worker did not end as it should")

    def abandon(self):
        """After a failure: says what the server and the owner logged and leaves no process."""
        told(f"{self.root.name}: error log", self.errors())
        told(f"{self.root.name}: owner's log", self.events())
        if self.proc and self.proc.poll() is None:
            if WINDOWS:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)], capture_output=True, timeout=30)
            else:
                try:
                    os.killpg(self.proc.pid, KILL)
                except ProcessLookupError:
                    pass

    def fetch(self, host, path="/page"):
        """The status, the body and the headers."""
        for tries in range(5):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                c.request("GET", path, headers={"Host": host})
                r = c.getresponse()
                return r.status, r.read().decode(errors="replace"), r.headers
            except (ConnectionResetError, ConnectionAbortedError):
                # A worker of Windows that ends resets what it did not begin.
                if not WINDOWS or not self.recycle or tries == 4:
                    raise
            finally:
                c.close()

    def get(self, host, path="/page", body=False):
        got = self.fetch(host, path)
        return got[:2] if body else got[0]

    def malformed(self):
        """The whole answer to a request that Apache refuses while it reads it: the first host's."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET /page HTTP/1.1\r\nHost: plain\r\nno header\r\n\r\n")
            return b"".join(iter(lambda: s.recv(4096), b"")).decode(errors="replace")

    def send(self, text):
        self.count += 1
        fresh = self.control.with_suffix(".new")
        fresh.write_text(f"{self.count} {text}\n")
        fresh.chmod(0o644)
        for tries in range(200):
            try:
                os.replace(fresh, self.control)
                return
            except PermissionError:                    # Windows, while the stand-in reads it
                if tries == 199:
                    raise
                time.sleep(0.005)

    def answered(self):
        """The stand-in's answer to the last line sent, or None."""
        reply = Path(str(self.control) + ".reply")
        got = reply.read_text().split(" ", 1) if reply.exists() else []
        return got[1].strip() if len(got) == 2 and got[0] == str(self.count) and got[1].endswith("\n") else None

    def command(self, text, seconds=5):
        """Has the stand-in carry out one line once and gives its answer."""
        # What the file holds when a stand-in first looks is not carried out.
        # So before the first command to each owner, lines that do nothing are
        # sent, each with a new number, until one is answered.
        end = time.monotonic() + 5
        while self.heard != (starts := self.starts()):
            ensure(time.monotonic() < end, "Timed out: a stand-in that answers")
            self.send("ping")
            pause = time.monotonic() + 0.3
            while self.heard != starts and time.monotonic() < pause:
                if self.answered() is not None:
                    self.heard = starts
                time.sleep(0.01)
        self.send(text)
        return None if text in ("crash", "hang") else until(self.answered, seconds, "stand-in " + text)

    def serve(self, *stores):
        for s in stores or ("s",):
            ensure(self.command(f"state {s} {SERVING} {MERGED}") == "ok", "stand-in state")
            until(lambda: self.get("gate-" + s) == 200, 3, "open gate")

    def operator(self, what="report", **options):
        return subprocess.run([str(self.tool), "--store", self.endpoint, what], capture_output=True, text=True, **options)

    def report(self):
        """The rows of each kind, by kind, with their fields."""
        run = self.operator()
        ensure(run.returncode == 0, f"operator command: {run.returncode} {run.stderr}")
        rows = {}
        for line in run.stdout.splitlines():
            kind, *rest = line.split()
            rows.setdefault(kind, []).append(dict(field.split("=", 1) for field in rest))
        return rows

    def running(self, but=0, seconds=10):
        """The pid and the epoch of the owner that answers the operator, once it is not the one given."""
        def asked():
            try:
                row, = self.report()["owner"]
            except RuntimeError:                       # nobody there, or it has just gone
                return None
            return int(row["pid"]) != but and (int(row["pid"]), int(row["epoch"]))
        return until(asked, seconds, "an owner that answers")

    def starts(self):
        """(pid, epoch, delay in ms) of every owner the parent started, from the error log."""
        return [tuple(map(int, m)) for m in re.findall(r"store owner (\d+) started, epoch (\d+), delay (\d+) ms", self.errors())]

    def owner(self):
        """The pid of the last owner that runs a node, from its own log."""
        return int(until(lambda: re.findall(r" pid=(\d+) event=owner_start ", self.events()), 5, "an owner")[-1])

    def errors(self):
        log = self.root / "error.log"
        return log.read_text(errors="replace") if log.exists() else ""

    def events(self):
        return "".join(p.read_text() for p in sorted(self.own.glob("store_*.log")))


def settled(site):
    """Whether the Windows server is not between two workers."""
    text = site.errors()
    return (text.count("resuming normal operations") == text.count("worker threads.") and
            text.rfind("reached MaxConnectionsPerChild") <= text.rfind("Received restart signal"))


def graceful(site):
    if WINDOWS:                                        # so that what follows is due to this and not to a worker that ended
        time.sleep(0.3)
        until(lambda: settled(site), 30, "the last worker's start")
    lines = site.errors().count("resuming normal operations")
    if WINDOWS:
        tell(site.proc.pid, "restart")
        until(lambda: site.errors().count("resuming normal operations") > lines and settled(site), 30, "reload")
    else:
        site.proc.send_signal(signal.SIGUSR1)
    until(lambda: site.errors().count("resuming normal operations") > lines, 30, "reload")
    time.sleep(1.5)                                    # the workers of the last configuration leave


def owner_accounts(site):
    """The configuration test refuses every account that an owner must not have."""
    kept = site.user
    if os.geteuid() != 0:
        # The owner has the account that starts the server, whatever Group says.
        ensure(0 not in (os.getegid(), *os.getgroups()), "this test needs an account without the group 0")
        site.user = "Group #0"
        site.write(("s",))
        code, out = site.test()
        ensure(code == 0, "an account that is not the owner's was refused: " + out)
        site.user = kept
        # Only root could give the owner another one.
        for setting, text in ((f'RepCacheNodeUser "#{os.geteuid()}"', None), ("RepCacheNodeUser root", "started as root"),
                              ("RepCacheNodeUser daemon", "started as root"), ('RepCacheNodeUser "#x"', "no account #x"),
                              ('RepCacheNodeOperator "#x"', "no account #x"), (f'RepCacheNodeOperator "#{os.geteuid()}"', None),
                              ("RepCacheNodeOperator root", "RepCacheNodeOperator names another account, which needs a server that is started as root"),
                              ("RepCacheNodeOperator daemon", "RepCacheNodeOperator names another account")):
            site.write(("s",), node=setting)
            code, out = site.test()
            ensure((code == 0) == (text is None) and (text or "") in out, f"{setting}: {out}")
        return
    for user, text in (("User www-data\nGroup #0", "must not have group id 0"),
                       ("User www-data", "Group has to be set"),
                       ("User www-data\nGroup #4294967295", "Group has to be set"),
                       ("Group www-data", "User has to be set"),
                       ("User #4294967295\nGroup www-data", "User has to be set"),
                       ("User #0\nGroup www-data", "root")):      # Apache may refuse this one before the module does
        site.user = user
        site.write(("s",))
        code, out = site.test()
        ensure(code != 0 and text in out, f"{user!r} was taken for the owner: {out}")
        if "User #0" not in user:
            site.write(())
            ensure(site.test()[0] == 0, f"{user!r} was refused although there is no store")
            site.write(("s",), node="RepCacheNodeUser nobody")
            code, out = site.test()
            ensure(code == 0, f"{user!r} was refused although the owner has an account of its own: {out}")
    site.user = kept


def config_test(args, root):
    site = Site(args, root)
    code, out = site.test()
    ensure(code == 0, "sound settings refused: " + out)
    ensure(not (root / "repcache-store.sock").exists() and not list(site.own.glob("store_*")), "a configuration test started an owner")
    for broken, text in [({"stores": ("s",), "extra": "RepCacheRequire t"}, "names store t"),
                         ({"stores": ("s",), "extra": "RepCacheStoreBinding x"}, "belongs inside"),
                         ({"stores": ("s",), "node": "RepCacheNode 2"}, "given twice"),
                         ({"stores": ("s", "s")}, "defined twice"),
                         ({"stores": ("s",), "node": "RepCacheNodeTiming peer_wait 5000"}, "1 to 1200"),
                         ({"stores": ("s",), "node": "RepCacheNodeTiming peer_wait 500"}, "resume_wait"),
                         ({"stores": ("s",), "extra": "<VirtualHost *:1>\nRepCacheNodeChunk 4096\n</VirtualHost>"}, "RepCacheNodeChunk"),
                         ({"stores": ("s",), "extra": "<VirtualHost *:1>\n" + STORE.format(name="t", budget="1M") + "</VirtualHost>"},
                          "<RepCacheStore"),
                         ({"stores": ("s",), "extra": "<RepCacheStore t>\n<RepCacheStore u>\n</RepCacheStore>\n</RepCacheStore>"},
                          "inside another"),
                         ({"stores": ("s",), "extra": "<RepCacheStore t u>\n</RepCacheStore>"}, "takes one name"),
                         ({"stores": ("s",), "extra": "<RepCacheStore>\n</RepCacheStore>"}, "a store name is"),
                         ({"stores": ("s",), "extra": "RepCacheRequire s clients"}, "the word client"),
                         ({"stores": ("s",), "extra": "<Location />\nRepCacheRequire s\n</Location>"}, "RepCacheRequire"),
                         ({"stores": ("s",), "node": 'RepCacheNodePeer 2 ""'}, "takes two arguments"),
                         ({"stores": ("s",), "node": "RepCacheNodePeer 1 peer"}, "names this node"),
                         ({"stores": ("s",), "node": "RepCacheNodePeer 2 two\nRepCacheNodePeer 3 three"}, "supports exactly two servers"),
                         ({"stores": ("s",), "extra": "RepCacheHealthPath /health"},
                          "the main server has RepCacheHealthPath /health but requires no store"),
                         ({"stores": ("s",), "extra": "<VirtualHost *:1>\nRepCacheHealthPath /health\n</VirtualHost>"},
                          "httpd.conf has RepCacheHealthPath /health but requires no store"),
                         ({"stores": ("s",), "extra": "RepCacheHealthPath health"}, "begins with /"),
                         ({"stores": ("s",), "extra": "RepCacheHealthPath /a?b"}, "begins with /"),
                         ({"stores": ("s",), "extra": "RepCacheHealthPath /a /b"}, "RepCacheHealthPath takes one argument"),
                         ({"stores": ("s",), "extra": "<Location />\nRepCacheHealthPath /h\n</Location>"}, "RepCacheHealthPath"),
                         # Apache folds a leading //, and clients and proxies may decode escapes or take out dot segments.
                         # On Windows Apache turns a backslash into /. Its configuration parser keeps a single one inside a word.
                         *(({"stores": ("s",), "extra": "RepCacheRequire s\nRepCacheHealthPath " + path}, "has no . or .. segment and no empty one")
                           for path in ("//health", "/./health", "/a/../health", "/health/.", "/%68ealth", "/a\\health")),
                         ({"stores": ("s",), "extra": "RepCacheRequire s" + health_paths(17)},
                          "RepCacheHealthPath takes at most 16 paths in one host"),
                         ({"stores": ("s",), "extra": "RepCacheRequire s" + health_paths(9) + "\n<VirtualHost *:1>" + health_paths(8, "v") +
                           "\n</VirtualHost>"},
                          "httpd.conf has 17 health paths with those of the main server; at most 16 are taken"),
                         ({"stores": ("s",), "node": "RepCacheNodeTiming drain 0"}, "drain takes milliseconds from 1 to 3600000"),
                         ({"stores": ("s",), "node": "RepCacheNodeTiming drain 5\nRepCacheNodeTiming drain 6"}, "drain is given twice"),
                         ({"stores": (), "extra": "RepCacheHealthPath /health"},
                          "the main server has RepCacheHealthPath /health but requires no store"),
                         ({"stores": (), "extra": "RepCacheRequire t"}, "names store t"),
                         ({"stores": (), "node": "RepCacheNode 1"}, "at least one <RepCacheStore>"),
                         ({"stores": (), "extra": STORE.format(name="t", budget="1M")}, "stores need RepCacheNode")]:
        site.write(**broken)
        code, out = site.test()
        ensure(code != 0 and text in out, f"expected a refusal with '{text}': {out}")
        if text.startswith("httpd.conf has"):          # and where that host is
            line = site.conf.read_text().splitlines().index("<VirtualHost *:1>") + 1
            ensure(f"the <VirtualHost> on line {line} of " in out, f"expected the host's line {line}: {out}")
    if not WINDOWS:
        site.write(("s",), node="RepCacheNodeHelper helper")
        code, out = site.test()
        ensure(code != 0 and "Windows only" in out, "a setting for Windows was taken: " + out)
        for setting, text in (("RepCacheNodeOperator no-such-account", "RepCacheNodeOperator: no account no-such-account"),
                              ("RepCacheNodeUser no-such-account", "RepCacheNodeUser: no account no-such-account"),
                              ("RepCacheNodeOperator root\nRepCacheNodeOperator root", "RepCacheNodeOperator is given twice"),
                              ("RepCacheNodeOperator root root", "takes one argument")):
            site.write(("s",), node=setting)
            code, out = site.test()
            ensure(code != 0 and text in out, f"expected a refusal with '{text}': {out}")
        site.write((), node="RepCacheNodeOperator root")
        code, out = site.test()
        ensure(code != 0 and "need RepCacheNode" in out, "an account without a node was taken: " + out)
        # An endpoint that no start would take, given or by default. One of exactly 100 bytes is sound.
        deep = root / ("x" * 100)
        deep.mkdir()
        for setting, sound in ((f'RepCacheNodeEndpoint "/{"x" * 99}"', True), (f'RepCacheNodeEndpoint "/{"x" * 100}"', False),
                               (f'DefaultRuntimeDir "{deep}"', False)):
            site.write(("s",), extra=setting)
            code, out = site.test()
            ensure((code == 0) == sound and ("the RepCacheNodeEndpoint path must be at most 100 bytes" in out) != sound,
                   f"the endpoint's length, {setting}: {out}")
        # A relative one starts at the server's root, which counts.
        for more, sound in ((0, True), (1, False)):
            site.write(("s",), extra=f'RepCacheNodeEndpoint "{"x" * (99 - len(str(root)) + more)}"')
            code, out = site.test()
            ensure((code == 0) == sound and ("must be at most 100 bytes" in out) != sound, "a relative endpoint: " + out)
        owner_accounts(site)
    else:
        for setting in ("RepCacheNodeUser SYSTEM", "RepCacheNodeOperator SYSTEM"):
            site.write(("s",), node=setting)
            code, out = site.test()
            ensure(code != 0 and setting.split()[0] + " is not supported on Windows" in out, f"{setting}: {out}")
        # The server's settings read two backslashes as one, so both ways to write a pipe's name are taken.
        kept, name = site.endpoint, "\\\\.\\pipe\\"
        for endpoint, sound in ((name + "x", True), ("\\\\\\\\.\\pipe\\x", True), (name, False), (name + "a\\b", False),
                                ("\\\\server\\pipe\\x", False), ("repcache-store", False), (name + "x" * 191, True),
                                (name + "x" * 192, False)):
            site.endpoint = endpoint
            site.write(("s",))
            code, out = site.test()
            ensure((code == 0) == sound and ("takes the name of a pipe" in out) != sound, f"the endpoint {endpoint}: {out}")
        site.endpoint, helper = kept, site.helper
        site.helper = "C:/" + "x" * 1022
        site.write(("s",))
        code, out = site.test()
        ensure(code != 0 and ("too long" in out or "RepCacheNodeHelper has an invalid path" in out), "a helper's path without end: " + out)
        site.helper = helper
    # Other sections that Apache takes away while it reads do not hide the block.
    site.write(("s",), extra="<RepCacheStore t>\n<IfModule repcache_module>\nRepCacheStoreBinding x\n</IfModule>\n"
               "RepCacheStoreClass small 1M 4096\n</RepCacheStore>\nRepCacheRequire t\nRepCacheNodePeer 2 peer")
    code, out = site.test()
    ensure(code == 0, "sound settings refused: " + out)
    # Health paths add up like requirements, and a host has the main server's.
    site.write(("s",), node="RepCacheNodeTiming drain 1", extra="RepCacheRequire s\nRepCacheHealthPath /a\nRepCacheHealthPath /b")
    code, out = site.test()
    ensure(code == 0, "sound health paths refused: " + out)
    # Sixteen in one host, and sixteen with the main server's.
    site.write(("s",), extra="RepCacheRequire s" + health_paths(8) + "\n<VirtualHost *:1>" + health_paths(8, "v") +
               "\n</VirtualHost>\n<VirtualHost *:2>\nRepCacheRequire s" + health_paths(8, "w") + "\n</VirtualHost>")
    code, out = site.test()
    ensure(code == 0, "sixteen health paths refused: " + out)
    site.write(("s",), extra="<VirtualHost *:1>\nRepCacheRequire s" + health_paths(16) + "\n</VirtualHost>")
    code, out = site.test()
    ensure(code == 0, "sixteen health paths of one host refused: " + out)


def closed_gate(args, root):
    """Nothing serves yet, so a host that needs a store answers 503, and nothing else of it runs."""
    # A name of its own, of at most 12 characters: on Unix a named cache outlives the server that made it.
    site = Site(args, root, extra=f'RepCacheName c{os.getpid()}\nSetEnvIf Request_URI "^/check$" REPCACHE_KEY=' + "a" * 64 +
                '\nHeader always set X-Count "%{REPCACHE_COUNT}e"\n'
                "<RepCacheStore bad>\nRepCacheStoreBinding b\n</RepCacheStore>")
    site.start()
    try:
        ensure(site.get("plain") == 200, "a host without a requirement is not touched")
        for host in ("gate-s", "client"):
            got = site.get(host, body=True)
            ensure(got == (503, "store not ready\n"), f"closed gate of {host}: {got}")
            ensure(site.get(host, "/no-such") == 503, "no exemption")
            ensure([site.get(host, "/check") for _ in range(2)] == [503, 503], "closed gate")
        ensure("CONTENT-err" in site.malformed(), "the error page of a host without a requirement")
        status, _, headers = site.fetch("plain", "/check")
        ensure(status == 200 and headers["X-Count"] == "1", f"refused requests were counted: {headers['X-Count']}")
        ensure(site.errors().count("store bad will be failed: a store needs at least one class") == 1, "one reason in the error log")
        ensure("store s will be failed" not in site.errors(), "a sound store was reported")
    finally:
        site.stop()


def inherited_gate(args, root):
    """A requirement of the main server holds for every host beside the host's own."""
    site = Site(args, root, stores=("s", "t"), extra="RepCacheRequire s")
    site.launch()
    try:
        def answer():
            try:
                return site.get("plain")
            except OSError:
                return None
        ensure(until(answer, 30 if WINDOWS else 15, "Apache start") == 503, "the main server's requirement was not inherited")
        ensure(site.get("gate-t") == 503, "a host with both")
        # Refused before any gate; the redirect to the host's error page is not.
        got = site.malformed()
        ensure(got.startswith("HTTP/1.1 400 ") and "CONTENT" not in got, "an error page passed the closed gate: " + got)
        site.serve("s")
        ensure(site.get("plain") == 200, "the main server's store serves")
        ensure(site.get("gate-t") == 503, "a host's own requirement was lost")
        ensure("CONTENT-err" in site.malformed(), "the error page of an open host")
        site.serve("t")
        site.command(f"state s {FROZEN} {PEER_LOST}")
        until(lambda: site.get("plain") == 503, 1, "the main server's closed gate")
        ensure(site.get("gate-t") == 503, "a host with its own requirement lost the main server's")
        site.serve("s")
        ensure(site.get("gate-t") == 200, "a host with both, and both serve")
    finally:
        site.stop()


def gate(args, root):
    """The gate follows the state that the owner publishes."""
    site = Site(args, root, extra=f'RepCacheName g{os.getpid()}\nSetEnvIf Request_URI "^/check$" REPCACHE_KEY=' + "a" * 64 +
                '\nHeader always set X-Count "%{REPCACHE_COUNT}e"\nErrorDocument 404 /err')
    site.start()
    try:
        ensure(site.get("plain") == 200, "a host without a requirement is not touched")
        got = site.get("gate-s", body=True)
        ensure(got == (503, "store not ready\n"), f"closed gate: {got}")
        ensure(site.get("gate-s", "/no-such") == 503, "no exemption")
        ensure([site.get("gate-s", "/check") for _ in range(2)] == [503, 503], "closed gate")
        site.serve()
        status, _, headers = site.fetch("gate-s", "/check")
        ensure(status == 200 and headers["X-Count"] == "1", f"refused requests were counted: {headers['X-Count']}")
        got = site.get("gate-s", "/no-such", body=True)
        ensure(got == (404, "CONTENT-err"), f"the error page of an admitted request: {got}")
        ensure(site.get("client") == 503, "a required client is not attached")
        for state, cause in ((FROZEN, PEER_LOST), (JOINING, STALE_COPY), (0, 2)):
            site.command(f"state s {state} {cause}")
            until(lambda: site.get("gate-s") == 503, 1, "closed gate")
            ensure(site.get("plain") == 200, "plain host while closed")
            site.serve()
        until(lambda: "event=state store=s state=frozen cause=peer_lost records=0" in site.events(), 2, "state line")
    finally:
        site.stop()


def report_row(site, name="s"):
    return next(row for row in site.report()["store"] if row["name"] == name)


def draining(args, root):
    """A store that drains: the health path answers 503 at once, other gated pages only after the drain limit."""
    limit = 3.0
    site = Site(args, root, node=f"RepCacheNodeTiming drain {int(limit * 1000)}", health=("/health", "/live"))
    site.start()
    try:
        ensure(site.get("gate-s", "/health") == 503 and site.get("gate-s") == 503, "a joining store opens nothing")
        site.serve()
        got = site.get("gate-s", "/health", body=True)
        ensure(got == (200, "CONTENT-health"), f"the health path of a store that serves: {got}")
        got = site.get("gate-s", "/live", body=True)
        ensure(got == (200, "CONTENT-live"), f"the second health path of a store that serves: {got}")
        ensure(site.get("plain", "/health") == 200, "a host without a requirement has no health path")
        began = time.monotonic()
        ensure(site.command("drain s") == "ok", "stand-in drain")
        got = site.get("gate-s", "/health", body=True)
        ensure(got == (503, "store not ready\n"), f"the health path while draining: {got}")
        got = site.get("gate-s", "/live", body=True)
        ensure(got == (503, "store not ready\n"), f"the second health path while draining: {got}")
        ensure(site.get("gate-s", body=True) == (200, "CONTENT-page"), "an ordinary gated page while draining")
        ensure(site.get("gate-s", "/health?probe=1") == 503, "a query is not part of the path")
        # Matched as received, before decoding, and by case: another spelling is an ordinary gated page.
        # On a file system that does not heed case, /Health is the page of /health, and answers 200.
        ensure(site.get("gate-s", "/Health") in (200, 404) and site.get("gate-s", "/%68ealth") == 200, "the health path is matched exactly")
        ensure(site.get("client") == 503, "a required client is still required")
        row = report_row(site)
        ensure(row["state"] == "draining" and row["cause"] == "peer_lost" and 0 < int(row["drain_left_ms"]) <= limit * 1000,
               f"the report while draining: {row}")
        ensure(site.report()["owner"][0]["drain_ms"] == str(int(limit * 1000)), "the drain limit is not reported")
        until(lambda: "event=state store=s state=draining cause=peer_lost" in site.events(), 2, "the state line")
        while (status := site.get("gate-s")) == 200:
            ensure(time.monotonic() - began < limit + 3, "still open well after the drain limit")
            time.sleep(0.05)
        closed = time.monotonic() - began
        ensure(status == 503 and closed >= limit - 0.05, f"closed after {closed:.2f} s with {status}")
        ensure(site.get("gate-s", "/health") == 503 and site.get("plain") == 200, "after the drain limit")
        until(lambda: "event=drain_passed store=s drain_ms=3000" in site.events(), 3, "the line about the drain limit")
        ensure(report_row(site)["drain_left_ms"] == "0", "time left after the limit")
        # Serving again opens both, and a new drain has its own limit.
        site.serve()
        ensure(site.get("gate-s", "/health") == 200 and "drain_left_ms" not in report_row(site), "serving again")
        site.command("drain s")
        ensure(site.get("gate-s") == 200 and site.get("gate-s", "/health") == 503, "a second drain")
        # Joining and failed close every path at once, as before.
        for state, cause in ((JOINING, STALE_COPY), (0, 2)):
            site.serve()
            site.command(f"state s {state} {cause}")
            ensure(site.get("gate-s") == 503 and site.get("gate-s", "/health") == 503, f"state {state}")
    finally:
        site.stop()
    # A health path of the main server holds in every host beside the host's own,
    # so with it every host requires the store.
    (root / "inherited").mkdir()
    site = Site(args, root / "inherited", extra="RepCacheRequire s\nRepCacheHealthPath /ready", health=("/health",))
    site.launch()
    try:
        ensure(until(lambda: answers(site, "plain"), 30 if WINDOWS else 15, "Apache start") == 503, "the main server's requirement")
        site.serve()
        ensure([site.get(host, path) for host, path in (("gate-s", "/ready"), ("gate-s", "/health"), ("plain", "/ready"))] == [200] * 3,
               "the health paths of a store that serves")
        ensure(site.command("drain s") == "ok", "stand-in drain")
        got = [site.get(host, path, body=True) for host, path in (("gate-s", "/ready"), ("gate-s", "/health"), ("plain", "/ready"))]
        ensure(got == [(503, "store not ready\n")] * 3, f"the main server's and a host's own health paths while draining: {got}")
        # This host requires the store, but the path is another host's.
        got = site.get("plain", "/health", body=True)
        ensure(got == (200, "CONTENT-health"), f"a health path of another host while draining: {got}")
        ensure(site.get("gate-s") == 200 and site.get("plain") == 200, "ordinary gated pages while draining")
    finally:
        site.stop()


def drain_reload(args, root):
    """A graceful reload while a store drains: the new workers keep the start the owner wrote, not one of their own."""
    limit = 25.0 if WINDOWS else 6.0
    site = Site(args, root, node=f"RepCacheNodeTiming drain {int(limit * 1000)}", health=("/health",))
    site.start()
    try:
        site.serve()
        pid = site.running()[0]
        began = time.monotonic()
        ensure(site.command("drain s") == "ok", "stand-in drain")
        time.sleep(2)                                  # a start taken again at the reload would be this much later
        graceful(site)
        ensure(time.monotonic() - began < limit - 1, "the reload took too long for this test")
        ensure(site.running()[0] == pid and site.report()["owner"][0]["config_differs"] == "0", "the owner after the reload")
        ensure(answers(site, "gate-s") == 200 and site.get("gate-s", "/health") == 503, "after the reload")
        closed = until(lambda: answers(site, "gate-s") == 503 and time.monotonic(), limit + 5, "the gate after the drain limit") - began
        ensure(limit - 0.05 <= closed < limit + 1.5, f"closed {closed:.2f} s after the drain began")
        ensure(site.get("gate-s", "/health") == 503, "the health path after the drain limit")
        until(lambda: site.events().count("event=drain_passed store=s") == 1, 3, "the line about the drain limit")
    finally:
        site.stop()


def single_process(args, root):
    site = Site(args, root, single=True)
    site.start()
    try:
        site.serve()
        os.kill(site.owner(), KILL)
        until(lambda: site.get("gate-s") == 503, 2.5, "gate without a supervisor")
        ensure(site.get("plain") == 200, "the end of the owner reached another host")
    finally:
        site.stop()


def one_owner(args, root):
    """One owner for one parent: from the last configuration pass until the server stops."""
    site = Site(args, root, recycle=True)
    site.start()
    try:
        pid = site.owner()
        text = site.errors()
        # httpd reads its settings twice before it serves, and logs in both passes.
        before = re.findall(r"store owner (\d+) started", text[:text.index("resuming normal operations")])
        ensure(before == [str(pid)] and site.events().count("event=owner_start") == 1,
               f"an owner was started in the first configuration pass: {before}, and {pid} serves")
        ensure(site.starts() == [(pid, 1, 0)], f"owners started: {site.starts()}")
        ensure(text.index("store owner") < text.index("resuming normal operations"), "the owner came after the workers")
        ensure(site.test()[0] == 0, "configuration test beside a server")
        site.serve()
        for _ in range(20):                            # over workers that end after 5 each, or 20 on Windows
            ensure(site.get("gate-s") == 200, "request during recycling")
        graceful(site)
        ensure(site.get("gate-s") == 200 and site.owner() == pid and len(site.starts()) == 1, "a reload touched the owner")
        ensure(site.events().count("event=owner_start") == 1, "a second owner")
        ensure("event=endpoint_failed" not in site.events(), "no operator endpoint")
        # Said when the owner started, not at the reload.
        ensure(site.errors().count("the store owner and the request workers use one account") == 1, "one warning")
        row, = site.report()["owner"]
        ensure((row["apart_workers"], row["apart_operator"]) == ("0", "0" if WINDOWS or os.geteuid() else "1"), f"accounts: {row}")
    finally:
        site.stop()
    ensure("event=owner_leave epoch=1" in site.events() and "cause=leave" in site.events(), "planned leave")
    ensure(not alive(pid), "owner left behind")


def confined(args, root):
    """What the owner took from the parent and what it gave up."""
    if WINDOWS:
        print("  skipped: there is no fork", flush=True)
        return
    site = Site(args, root, extra=f'CoreDumpDirectory "{root}"')
    site.start()
    try:
        site.serve()
        pid = site.owner()
        ensure(os.getpgid(pid) == pid, "the owner is in the server's process group")
        if sys.platform != "linux":
            return
        status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
        uid, gid, groups = os.geteuid(), os.getegid(), os.getgroups()
        if uid == 0:
            uid, gid = os.stat(site.own).st_uid, os.stat(site.own).st_gid
            groups = os.getgrouplist("www-data", gid)
        ensure(status["Uid"].split() == [str(uid)] * 4 and status["Gid"].split() == [str(gid)] * 4, "account: " + str(status))
        ensure(set(map(int, status["Groups"].split())) == set(groups), "groups: " + status["Groups"])
        # Linux gives these files to root when a process must not be dumped.
        ensure(os.stat(f"/proc/{site.proc.pid}/environ").st_uid == os.geteuid(), "this check says nothing here")
        ensure(os.stat(f"/proc/{pid}/environ").st_uid == 0, "the owner can be dumped")
        limits = Path(f"/proc/{pid}/limits").read_text()
        ensure(re.search(r"^Max core file size\s+0\s+0\s", limits, re.M), "the owner may write a core file: " + limits)
    finally:
        site.stop()


def relative_paths(args, root):
    """A relative path starts at ServerRoot, not where the server was started."""
    site = Site(args, root, log="owner/store", node="" if WINDOWS else "RepCacheNodeEndpoint operator.sock")
    if not WINDOWS:                                    # there it is a pipe's name
        site.endpoint = str(root / "operator.sock")
    ensure(Path.cwd().resolve() != root.resolve(), "the test runs in the server's root")
    site.start()
    try:
        site.owner()
        site.serve()
        ensure(site.report()["store"][0]["state"] == "serving", "the operator command")
    finally:
        site.stop()


def parent_gone(args, root):
    """An owner does not outlive its parent and holds nothing of the server's."""
    if WINDOWS:                                        # there is no fork, so the owner has nothing of the server's
        site = Site(args, root)
        site.start()
        site.serve()
        pid = site.owner()
        workers = {int(n) for n in re.findall(r"Created child process (\d+)", site.errors())}
        site.proc.kill()
        site.proc.wait(timeout=5)
        until(lambda: not alive(pid), 5, "the owner leaves when the parent is gone")
        ensure("event=owner_leave" in site.events(), "planned leave")
        until(lambda: not any(map(alive, workers)), 40, "the worker ends, too")
        return
    def port_is_free():
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", site.port))
                probe.listen()
                return True
            except OSError:
                return False
    def kill_all():                                    # the server leads its group; the owner is not in it
        try:
            os.killpg(site.proc.pid, KILL)
        except ProcessLookupError:
            pass
        site.proc.wait(timeout=5)
    site = Site(args, root)
    try:
        site.start()
        site.serve()
        pid = site.owner()
        site.proc.kill()
        until(lambda: not alive(pid), 5, "the owner leaves when the parent is gone")
        ensure("event=owner_leave" in site.events(), "planned leave")
    finally:
        kill_all()
    until(port_is_free, 5, "the workers' port")
    try:
        site.start()
        until(lambda: site.events().count("event=owner_start") == 2, 5, "the next owner")
        pid = site.owner()
        site.command("hang")
        time.sleep(1.2)                                # until the owner's main thread waits, too
    finally:
        kill_all()
    ensure(alive(pid), "the owner was meant to be stuck")
    until(port_is_free, 1, "the web server's port")
    ensure(alive(pid), "the check came too late")
    until(lambda: not alive(pid), 5, "a stuck owner ends itself")


def without_stores(args, root):
    site = Site(args, root, stores=())
    site.start()
    try:
        ensure(site.get("plain") == 200 and not (root / "repcache-store.sock").exists(), "stores")
        ensure("store" not in site.errors(), "a server without stores says nothing about them")
    finally:
        site.stop()


def operator(args, root):
    """The operator command, who may use it, and callers that try to hold the endpoint."""
    site = Site(args, root)
    site.start()
    try:
        pid = site.owner()
        until(lambda: site.report()["store"][0]["state"] == "joining", 5, "a node")
        row = site.report()
        ensure(row["owner"][0]["pid"] == str(pid) and row["class"][0]["limit"] == str(1 << 20), "report")
        ensure(any(c["event"] == "state" and c["cause"] == "start" for c in row["counter"]), "counters")
        run = site.operator("serve-alone")
        ensure((run.returncode, run.stdout) == (0, "ok\n"), "serve-alone")
        until(lambda: site.get("gate-s") == 200, 2, "serving alone")
        who = r"sid:S-1-[0-9-]+" if WINDOWS else f"uid:{os.geteuid()}"
        until(lambda: re.search(f"event=operator request=serve-alone caller={who} allowed=1", site.events()), 2, "use is logged")
        ensure("state=serving cause=by_operator" in site.events(), "cause")
        ensure(site.operator("stop").returncode == 2, "unknown request")
        if WINDOWS:                                       # CI has no second account, so who may open the pipe is read
            read = ("$ErrorActionPreference = 'Stop'; $p = New-Object IO.Pipes.NamedPipeClientStream('.', '%s', 'InOut'); "
                    "$p.Connect(5000); $p.GetAccessControl().GetSecurityDescriptorSddlForm('Access, Owner'); $p.Dispose()"
                    % site.endpoint.rsplit("\\", 1)[1])
            run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", read], capture_output=True, text=True, timeout=60)
            sddl = run.stdout.strip()
            ensure(sddl.startswith("O:BA") and "D:P" in sddl and re.findall(r"\((\w+);[^)]*;(\w+)\)", sddl) in
                   ([("A", "SY"), ("A", "BA")], [("A", "BA"), ("A", "SY")]), f"the pipe's access list: {sddl} {run.stderr}")
            return
        path = root / "repcache-store.sock"
        ensure(path.stat().st_mode & 0o777 == 0o600, "endpoint mode")
        with socket.socket(socket.AF_UNIX) as slow, socket.socket(socket.AF_UNIX) as junk:
            slow.connect(str(path))                       # never writes, must not hold the endpoint for ever
            junk.connect(str(path))
            junk.sendall(b"x" * 200)
            ensure(site.operator(timeout=10).returncode == 0, "endpoint blocked")
            ensure(site.get("gate-s") == 200, "a slow caller closed the gate")
        if os.geteuid() == 0:
            path.chmod(0o666)                             # past the file mode, the caller's account still decides
            site.command(f"state s {JOINING} {STALE_COPY}")
            run = site.operator("serve-alone", user="nobody")
            ensure(run.returncode == 4, "another account was served")
            until(lambda: re.search(r"request=serve-alone caller=uid:\d+ allowed=0", site.events()), 2, "refused use is logged")
            ensure(site.get("gate-s") == 503, "a refused request was carried out")
            path.chmod(0o600)
            ensure(site.operator("serve-alone", user="nobody").returncode == 3, "the file mode")
        with socket.socket(socket.AF_UNIX) as slow:       # nor hold up the leave
            slow.connect(str(path))
            time.sleep(0.3)
            site.stop()
            ensure("event=owner_leave epoch=1" in site.events(), "a slow caller cost the planned leave")
        ensure(site.operator().returncode == 3, "nobody serves the socket that is left")
        site.start()                                      # and it is replaced
        until(lambda: site.events().count("event=owner_start") == 2, 5, "the next owner")
        ensure(site.report()["owner"][0]["pid"] == str(site.owner()), "the next owner's endpoint")
        site.serve()
        site.command("hang")
        until(lambda: site.get("gate-s") == 503, 5, "the gate of a stuck owner")
        begin = time.monotonic()
        ensure(site.operator(timeout=10).returncode == 3 and time.monotonic() - begin < 7, "the command waits for a stuck owner")
    finally:
        site.stop()


def no_endpoint(args, root):
    """Stores run without the operator command when its endpoint cannot be opened."""
    if WINDOWS:
        print("  skipped: a pipe has no file", flush=True)
        return
    path = root / "repcache-store.sock"
    site = Site(args, root)
    path.write_text("mine")
    site.start()
    try:
        site.owner()
        until(lambda: "event=endpoint_failed" in site.events(), 2, "the owner's log says so")
        text = site.errors()
        ensure("store owner: endpoint path is taken" in text, "the error log says why: " + text)
        site.serve()
        ensure(site.operator().returncode == 3 and path.read_text() == "mine", "a file at the path")
        ensure("without the operator command, trying again" in text, "what happens about it: " + text)
        path.unlink()
        until(lambda: "event=endpoint_open" in site.events(), LATER, "the endpoint is opened later")
        ensure(site.report()["store"][0]["state"] == "serving", "the endpoint that was opened later")
        info = path.lstat()
        ensure(info.st_mode & 0o777 == 0o600 and info.st_uid == os.geteuid(), f"who may use it: {info}")
        pid, _ = site.running()                           # its next owner opens it again
        os.kill(pid, KILL)
        site.running(but=pid)
    finally:
        site.stop()
    if os.geteuid() == 0:                                 # nobody is there who could open it later
        (root / "alone").mkdir()
        alone = Site(args, root / "alone", single=True)
        Path(alone.endpoint).write_text("mine")
        alone.start()
        try:
            until(lambda: "without the operator command until the server is restarted" in alone.errors(), 5, "what to do about it")
        finally:
            alone.stop()
    shared = root / "shared"
    shared.mkdir()
    shared.chmod(0o775)
    site.endpoint = str(shared / "s")
    site.write(("s",), node=f'RepCacheNodeEndpoint "{shared}/s"\nRepCacheNodePeer 2 unusable')
    site.start()
    try:
        until(lambda: "endpoint directory can be changed by others" in site.errors(), 5, "a directory that others can change")
        ensure(not (shared / "s").exists() and site.get("gate-s") == 503, "an endpoint in a shared directory")
    finally:
        site.stop()
    shared.chmod(0o755)
    site.start()                                          # the endpoint opens, but the node cannot start
    try:
        until(lambda: site.events().count("event=owner_start") == 4, 5, "the fourth owner")
        until(lambda: (shared / "s").exists(), 5, "the endpoint")
        ensure(site.report()["store"][0] == {"name": "s", "state": "failed", "cause": "config", "records": "0"}, "no node")
        ensure(site.operator("serve-alone").returncode == 5, "there is no node to instruct")
    finally:
        site.stop()


def command_alone(args, root):
    """The operator command against something else that listens, which may answer anything or nothing."""
    if WINDOWS:
        print("  skipped: a pipe has no file", flush=True)
        return
    site = Site(args, root, stores=())
    ensure(site.operator().returncode == 3, "there is no endpoint")
    for wrong in ((), (site.endpoint,), (site.endpoint, "other"), (site.endpoint, "report", "more")):
        run = subprocess.run([str(site.tool), "--store", *wrong], capture_output=True, text=True)
        ensure(run.returncode == 2 and "--store ENDPOINT report|serve-alone" in run.stderr and not run.stdout, f"usage: {run}")
    site.endpoint = str(root / ("x" * 200))
    ensure(site.operator().returncode == 3, "a path that is too long")
    site.endpoint = str(root / "other")
    def drip(c):
        for _ in range(100):
            c.sendall(b"x\n")
            time.sleep(0.1)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(site.endpoint)
        server.listen()
        for reply, code in ((lambda c: c.sendall(b"store name=s\nend\n"), 0), (lambda c: c.sendall(b"refused\nend\n"), 4),
                            (lambda c: c.sendall(b"unavailable\nend\n"), 5), (lambda c: c.sendall(b"unknown request\nend\n"), 4),
                            (lambda c: c.sendall(b"store name=s\n"), 3), (lambda c: c.sendall(b"store name=bend\n"), 3),
                            (lambda c: None, 3), (lambda c: time.sleep(6), 3), (drip, 3)):
            def serve():
                c, _ = server.accept()
                with c:
                    line = c.recv(100)
                    ensure(re.fullmatch(rb"report \d+\n", line), f"the request: {line}")
                    if sys.platform == "linux":           # where this is the owner's clock, too
                        left = int(line.split()[1]) - time.monotonic() * 1000
                        ensure(0 < left <= 5001, f"until when the command waits: {left} ms from now")
                    try:
                        reply(c)
                    except OSError:                       # the command has left
                        pass
            thread = threading.Thread(target=serve)
            thread.start()
            begin = time.monotonic()
            run = site.operator(timeout=20)
            took = time.monotonic() - begin
            thread.join()
            ensure(run.returncode == code and took < 5.8, f"expected {code} within 5 s, got {run} after {took:.1f} s")
            ensure("serve alone" not in run.stderr, "a warning about something else: " + run.stderr)
        def exchange(what, reply, **options):
            """The command's run and the line it sent."""
            heard = []
            def serve():
                c, _ = server.accept()
                with c:
                    heard.append(c.recv(100))
                    try:
                        reply(c)
                    except OSError:                       # the command has left
                        pass
            thread = threading.Thread(target=serve)
            thread.start()
            run = subprocess.run([str(site.tool), "--store", site.endpoint, what], text=True, timeout=60,
                                 **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **options})
            thread.join()
            return run, heard[0]
        # An instruction whose answer is lost may have been carried out, and the command says what to do about it.
        for reply in (lambda c: None, lambda c: c.sendall(b"o"), lambda c: time.sleep(6)):
            run, line = exchange("serve-alone", reply)
            ensure(re.fullmatch(rb"serve-alone \d+\n", line), f"the instruction: {line}")
            ensure(run.returncode == 3 and not run.stdout and "not known whether" in run.stderr and "report" in run.stderr and
                   "before any other node is told to serve alone" in run.stderr, f"an outcome that is not known: {run}")
        if os.path.exists("/dev/full"):
            with open("/dev/full", "w") as full:
                run, _ = exchange("serve-alone", lambda c: c.sendall(b"ok\nend\n"), stdout=full)
            ensure(run.returncode == 3 and "not known whether" in run.stderr, f"an answer that cannot be shown: {run}")
        # Whatever answers cannot fill the memory or steer the terminal.
        run, _ = exchange("report", lambda c: c.sendall(b"a\x00b\x1b[31mc\x07\r\t\x7f\x9b\xc2\x9b d\nlast\nend\n"))
        ensure(run.returncode == 0 and run.stdout == "a?b?[31mc??????? d\nlast\n", f"control characters: {run}")
        run, _ = exchange("report", lambda c: c.sendall(b"x" * ((4 << 20) - 5) + b"\nend\n"))
        ensure(run.returncode == 0 and len(run.stdout) == (4 << 20) - 4, f"4 MiB: {run.returncode} {run.stderr} {len(run.stdout)}")
        sent = []
        def flood(c):
            while sum(sent) < 64 << 20:
                sent.append(c.send(b"x" * 65535 + b"\n"))
        run, _ = exchange("report", flood)
        ensure(run.returncode == 3 and not run.stdout and "too long" in run.stderr, f"an answer without an end: {run.returncode} {run.stderr}")
        ensure(4 << 20 <= sum(sent) < 8 << 20, f"the command read {sum(sent)} bytes")


def late_order(args, root):
    """An instruction that the command gave up on is not carried out afterwards."""
    if WINDOWS:
        print("  skipped: written for a socket", flush=True)
        return
    site = Site(args, root)
    site.start()
    callers = []
    try:
        until(lambda: site.report()["store"][0]["state"] == "joining", 5, "a node")
        for _ in range(4):                                # they write nothing, and each may take 2 s
            callers.append(socket.socket(socket.AF_UNIX))
            callers[-1].connect(site.endpoint)
        run = site.operator("serve-alone", timeout=60)
        ensure(run.returncode == 3 and "not known whether" in run.stderr, f"the command was meant to give up: {run}")
        until(lambda: "event=operator_expired request=serve-alone" in site.events() or "by_operator" in site.events(), 30, "the owner's turn")
        now = site.report()
        ensure(now["store"][0]["state"] == "joining" and site.get("gate-s") == 503, f"an instruction reported as failed was carried out: {now}")
        ensure("by_operator" not in site.events(), "an instruction reported as failed was carried out")
        for c in callers:
            c.close()
        ensure(site.operator("serve-alone").returncode == 0, "the next one")
        until(lambda: site.get("gate-s") == 200, 5, "serving alone")
    finally:
        for c in callers:
            c.close()
        site.stop()


def shared_endpoint(args, root):
    """A second server with the same endpoint does not take it from the first."""
    if WINDOWS:
        print("  skipped: a pipe has no file", flush=True)
        return
    root.chmod(0o755)
    (root / "a").mkdir()
    (root / "b").mkdir()
    first = Site(args, root / "a")
    second = Site(args, root / "b", node=f'RepCacheNodeEndpoint "{first.endpoint}"')
    second.endpoint = first.endpoint
    first.start()
    try:
        pid, _ = first.running()
        second.start()
        until(lambda: "store owner: endpoint path is taken" in second.errors(), 5, "the second server says so")
        ensure(first.running() == (pid, 1), "the first server lost its endpoint")
        second.serve()                                    # without the operator command
        ensure(first.report()["store"][0]["state"] == "joining", "the first server's store")
        first.stop()
        ensure(second.running(but=pid, seconds=LATER) == (second.owner(), 1), "the endpoint once it is free")
        ensure(second.report()["store"][0]["state"] == "serving", "the second server's store")
        lets_go(second)
        pid = second.owner()
        os.kill(pid, signal.SIGKILL)                      # nobody else kept the endpoint, so the next owner can open it
        second.running(but=pid)
        ensure(second.errors().count("store owner: endpoint path is taken") == 1, "the endpoint did not end with its owner")
    finally:
        first.stop()
        second.stop()


def lets_go(site):
    """Once the owner has an endpoint that the server's parent sent it, the parent gives up its own descriptor."""
    if sys.platform != "linux":
        return
    def held():
        rows = [line.split() for line in Path("/proc/net/unix").read_text().splitlines()]
        named = {f"socket:[{row[6]}]" for row in rows if row[7:] == [site.endpoint]}
        ensure(named, "nobody has the endpoint")
        for fd in Path(f"/proc/{site.proc.pid}/fd").iterdir():
            try:
                if os.readlink(fd) in named:
                    return True
            except FileNotFoundError:                     # closed meanwhile
                pass
        return False
    until(lambda: not held(), LATER, "the parent lets go of the endpoint")


def slow_leave(args, root):
    """A server started while the one before it still ends gracefully gets the operator command in the end."""
    if WINDOWS:
        print("  skipped: there is no such signal", flush=True)
        return
    site = Site(args, root)
    with open(root / "www" / "big", "wb") as big:
        big.truncate(64 << 20)
    before = None
    site.start()
    try:
        old, _ = site.running()
        with socket.socket() as slow:                     # its answer keeps the old server from ending
            slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            slow.connect(("127.0.0.1", site.port))
            slow.sendall(b"GET /big HTTP/1.1\r\nHost: plain\r\n\r\n")
            slow.recv(1)
            before = site.proc
            before.send_signal(signal.SIGWINCH)
            def closed():
                try:
                    socket.create_connection(("127.0.0.1", site.port), timeout=5).close()
                except ConnectionRefusedError:
                    return True
                return False
            until(closed, 10, "the old server takes no more connections")
            site.start()
            until(lambda: "store owner: endpoint path is taken" in site.errors(), 5, "the new server says so")
            new = site.owner()
            graceful(site)                                # what the new owner waits for outlives a reload
            ensure(before.poll() is None and new != old and site.running()[0] == old, "the old server was meant to be there still")
        before.wait(timeout=30)
        ensure(site.running(but=old, seconds=LATER) == (new, 1), "the endpoint once the old server is gone")
        ensure(site.get("gate-s") == 503 and site.operator("serve-alone").returncode == 0, "the instruction")
        until(lambda: site.get("gate-s") == 200, 5, "the new server serves alone")
        ensure(len(site.starts()) == 2, f"the owner was started again: {site.starts()}")
    finally:
        site.stop()
        if before and before.poll() is None:
            before.kill()
            before.wait()


def keeps_copy(args, root):
    """Workers and graceful reloads come and go; the owner and its records stay until a restart."""
    site = Site(args, root, recycle=True)
    site.start()
    try:
        site.serve()
        ensure(site.command("fill s 200 64") == "200", "fill")
        first, epoch = site.running()
        ensure(epoch == 1, "the first epoch")
        for _ in range(40):                            # over workers that end after 5 each, or 20 on Windows
            ensure(site.get("gate-s") == 200, "request during recycling")
        for n in range(2):
            if WINDOWS:                                # the server has the file open
                read = len(site.errors())
            else:
                read = 0
                (root / "error.log").rename(root / f"error.log.{n}")
            graceful(site)
            ensure(site.get("gate-s") == 200, "a graceful reload closed the gate")
            ensure("store" not in site.errors()[read:], "a reload with the same settings has nothing to say: " + site.errors())
        now = site.report()
        ensure(now["owner"][0]["pid"] == str(first) and now["store"][0]["records"] == "200", "the copy was not kept")
        # New settings do not reach an owner that runs, and it says so.
        site.write(("s", "t"))
        graceful(site)
        now = site.report()
        ensure(now["owner"][0]["pid"] == str(first) and now["owner"][0]["config_differs"] == "1", "the difference is not reported")
        ensure(site.get("gate-s") == 200 and site.get("gate-t") == 503, "gates after a change")
        ensure("the store settings changed" in site.errors(), "the difference is not logged")
        ensure("the accounts changed" not in site.errors(), "no account changed")
        site.write(("s",))
        graceful(site)
        ensure(site.report()["owner"][0]["config_differs"] == "0", "a difference that is gone is still reported")
        ensure(site.errors().count("the store settings changed") == 1, "the old settings were called changed")
        # Not even settings without any store.
        site.write(())
        graceful(site)
        now = site.report()
        ensure(now["owner"][0]["pid"] == str(first) and now["owner"][0]["config_differs"] == "1", "an owner nobody asks for any more")
        ensure(now["store"][0]["records"] == "200" and site.get("plain") == 200, "the copy after its settings were removed")
        # A restart takes them. On Windows every restart is graceful, so there it is a stop and a start.
        site.write(("s", "t"))
        if WINDOWS:
            site.stop()
            site.start()
        else:
            site.proc.send_signal(signal.SIGHUP)
        until(lambda: not alive(first), 5, "the old owner leaves")
        second, epoch = site.running(but=first)
        now = site.report()
        ensure(epoch == (1 if WINDOWS else 2) and [s["name"] for s in now["store"]] == ["s", "t"], f"the new settings: {now}")
        ensure([s["records"] for s in now["store"]] == ["0", "0"] and now["owner"][0]["config_differs"] == "0", "a restart starts empty")
        until(lambda: answers(site, "gate-s") == 503, 5, "the gate after a restart")
        ensure("event=owner_leave epoch=1" in site.events() and "cause=leave" in site.events(), "planned leave")
        ensure(site.starts()[-1] == (second, epoch, 0), f"a planned leave was taken for an early death: {site.starts()}")
        ensure(not re.search(r"store owner \d+ ended", site.errors()), "a planned leave was taken for a crash")
    finally:
        site.stop()
    ensure(not alive(second), "owner left behind")


def other_layout(args, root):
    """A graceful reload onto a module of another layout leaves that module's owner alone, says why and keeps the gate shut."""
    layout = root / "layout"
    layout.write_text("1\n")                           # until it is gone the test build takes this for its layout number
    site = Site(args, root)
    site.env["REPCACHE_STAND_IN_LAYOUT"] = str(layout)
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        layout.unlink()
        graceful(site)
        ensure(site.errors().count("the store owner was started by another version of the module") == 1, "another version: " +
               site.errors())
        ensure("the store settings changed" not in site.errors(), "another version was taken for changed settings")
        until(lambda: answers(site, "gate-s") == 503, 5, "the gate after a reload onto another version")
        ensure(site.get("plain") == 200 and alive(first) and site.running()[0] == first, "the owner of the other version")
        if not WINDOWS:                                # a restart ends it, and the next owner is this version's
            site.proc.send_signal(signal.SIGHUP)
            until(lambda: not alive(first), 10, "the owner of the other version leaves")
            second, _ = site.running(but=first)
            site.serve()
            ensure(site.errors().count("started by another version") == 1, "a restart was taken for another version")
            ensure(site.report()["owner"][0]["config_differs"] == "0", "the owner after the restart")
            first = second
    finally:
        site.stop()
    until(lambda: not alive(first), 10, "the owner leaves with the server")


def answers(site, host):
    """The status, or None while the server takes no connection."""
    try:
        return site.get(host)
    except OSError:
        return None


def crash(args, root):
    """An owner that dies is replaced, each time a little later, and nobody else notices."""
    # The settings take a moment to read, for the last part. A worker of Windows reads them, too.
    site = Site(args, root, extra="".join(f'SetEnvIf User-Agent "^a[^b]*(c|d)+{n}$" unused\n' for n in range(10000 if WINDOWS else 40000)))
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        os.kill(first, KILL)
        until(lambda: site.get("gate-s") == 503, 2.5, "the gate closes after a crash")
        ensure(site.get("plain") == 200, "a crash of the owner reached another host")
        begin = time.monotonic()
        pid, epoch = site.running(but=first)
        ensure(time.monotonic() - begin < 6 and epoch == 2 and site.get("gate-s") == 503, "a new owner does not serve yet")
        ensure(f"store owner {first} ended" in site.errors(), "the death is not in the error log")
        site.serve()
        for n in range(3):                             # each early death doubles the wait: 2, 4, 8 s
            os.kill(pid, KILL)
            until(lambda: f"epoch {n + 3}, delay {2000 << n} ms" in site.errors(), 4, "the next owner")
            if n < 2:
                pid, _ = site.running(but=pid)
        # In its wait an owner answers no report. The next one waits longer, not less.
        os.kill(site.starts()[-1][0], KILL)
        until(lambda: site.starts()[-1][2] == 16000, 4, "a death during the wait counts, too")
        ensure([s[1:] for s in site.starts()] == [(1, 0), (2, 1000), (3, 2000), (4, 4000), (5, 8000), (6, 16000)],
               f"starts: {site.starts()}")
        # A restart begins the count again, and does not wait for the wait.
        waiting = site.starts()[-1][0]
        if WINDOWS:                                    # which only a stop and a start do there
            begin = time.monotonic()
            site.stop()
            ensure(time.monotonic() - begin < 12, "the stop waited for the wait")
            site.start()
            epoch = 1
        else:
            site.proc.send_signal(signal.SIGHUP)
            epoch = 7
        until(lambda: site.starts()[-1][1:] == (epoch, 0), 10, "an owner after a restart")
        ensure(not alive(waiting), "the owner that waited")
        site.serve()
        # The death of one while the settings are read again is noticed, too.
        pid = site.starts()[-1][0]
        reloads = site.errors().count("resuming normal operations")
        read = len(site.errors())
        if WINDOWS:
            tell(site.proc.pid, "restart")
        else:
            site.proc.send_signal(signal.SIGUSR1)      # each MPM has its own words for what follows
        until(lambda: re.search("doing (graceful )?restart|Received restart signal", site.errors()[read:], re.I), 5, "the reload")
        os.kill(pid, KILL)
        until(lambda: site.starts()[-1][1:] == (epoch + 1, 1000), 15, "an owner after a death during a reload")
        until(lambda: site.errors().count("resuming normal operations") > reloads, 15, "the end of the reload")
        ensure(site.errors().count(f"store owner {pid} ended") == 1, "that death is reported once")
        site.running(but=pid)
        site.serve()
        ensure(len(site.starts()) == 8, "one owner for each death")
    finally:
        site.stop()


def endpoint_taken(args, root):
    """Something else at the operator endpoint costs the operator command, not the stores."""
    path = root / "repcache-store.sock"
    site = Site(args, root)
    if WINDOWS:                                        # a pipe of that name, which this process holds
        k = kernel()
        taken = k.CreateNamedPipeW(site.endpoint, 3, 0, 1, 256, 256, 0, None)
        ensure(taken not in (None, 2 ** 64 - 1), "no pipe of that name")
    else:
        path.write_text("not a socket")
    site.start()
    try:
        site.serve()
        time.sleep(10)
        ensure(site.get("gate-s") == 200 and len(site.starts()) == 1, f"the owner was started again: {site.starts()}")
        ensure(site.events().count("event=endpoint_failed") == 1, "endpoint_failed")
        if WINDOWS:
            ensure(site.errors().count("the store owner's operator endpoint cannot be opened") == 1, "not once in the error log")
            k.CloseHandle(taken)
        else:
            ensure("endpoint path is taken" in site.errors(), "not in the error log")
            ensure(path.read_text() == "not a socket", "somebody's file was removed")
            path.unlink()
        until(lambda: site.operator().returncode == 0, 8 if WINDOWS else LATER, "the endpoint once the name is free")
        ensure(len(site.starts()) == 1, f"the owner was started again: {site.starts()}")
    finally:
        site.stop()


def fault(site):
    """Preloads tests/hosting_fault.c; gives the files that switch fork and /dev/null off and the one
    that names a process whose end is hidden, or None where it cannot."""
    if sys.platform != "linux" or not shutil.which("cc"):
        print("  skipped: needs Linux and a C compiler", flush=True)
        return None
    library = site.root / "fault.so"
    subprocess.run(["cc", "-shared", "-fPIC", "-o", library, Path(__file__).with_name("hosting_fault.c"), "-ldl"], check=True)
    site.env = {"LD_PRELOAD": str(library), "REPCACHE_FAULT": str(site.root / "fault")}
    return site.root / "fault.fork", site.root / "fault.open", site.root / "fault.wait"


def early_end(args, root):
    """An owner that ends before it runs a node is not started again without a pause."""
    site = Site(args, root)
    switches = fault(site)
    if not switches:
        return
    no_open = switches[1]
    no_open.touch()
    site.start()
    try:
        until(lambda: len(site.starts()) >= 5, 14, "five starts")
        ensure([s[2] for s in site.starts()] == [0, 1000, 2000, 4000, 8000], f"delays: {site.starts()}")
        ensure("no null device" in site.errors(), "the reason in the error log")
        ensure(site.get("gate-s") == 503 and site.get("plain") == 200, "the gate without an owner")
        no_open.unlink()
        until(lambda: site.operator().returncode == 0, 12, "a start that works")
        site.serve()
    finally:
        site.stop()


def no_fork(args, root):
    """A fork that fails is tried again by the parent, without a reload, for as long as somebody wants an owner."""
    site = Site(args, root)
    switches = fault(site)
    if not switches:
        return
    no_fork = switches[0]
    def lose():
        """The owner dies and no other can be started."""
        no_fork.touch()
        os.kill(site.starts()[-1][0], KILL)
        until(lambda: site.get("gate-s") == 503, 2.5, "the gate closes after a crash")
    no_fork.touch()                                    # the first start fails, too
    site.start()
    try:
        ensure(site.get("gate-s") == 503 and not site.starts(), "no owner expected")
        ensure(site.errors().count("cannot be started") == 1, "the first failure is said")
        no_fork.unlink()
        until(site.starts, 15, "the first owner")
        site.running()                                 # what the control file holds before that is not carried out
        site.serve()
        lose()
        time.sleep(12)
        ensure(site.errors().count("cannot be started") == 2 and len(site.starts()) == 1, "said once for each time it goes wrong")
        no_fork.unlink()
        until(lambda: len(site.starts()) == 2, 15, "a new owner")
        site.running()
        site.serve()
        # While there is none, a graceful reload takes new settings at once.
        lose()
        until(lambda: site.errors().count("cannot be started") == 3, 5, "the third failure")
        site.write(("s", "t"))
        graceful(site)
        no_fork.unlink()
        until(lambda: len(site.starts()) == 3, 15, "an owner with the new settings")
        site.running()
        now = site.report()
        ensure([s["name"] for s in now["store"]] == ["s", "t"] and now["owner"][0]["config_differs"] == "0", f"new settings: {now}")
        site.serve("s", "t")
        # And when they have no store, nobody wants an owner.
        lose()
        until(lambda: site.errors().count("cannot be started") == 4, 5, "the fourth failure")
        site.write(())
        graceful(site)
        no_fork.unlink()
        time.sleep(12)
        ensure(len(site.starts()) == 3 and site.get("plain") == 200, "an owner that nobody asked for")
    finally:
        site.stop()


def no_helper(args, root):
    """An executable that is not there is looked for again, and a reload can name another one."""
    if not WINDOWS:
        print("  skipped: the owner is no program of its own", flush=True)
        return
    site = Site(args, root)
    helper, there = site.helper, root / "helper" / "repcache-pair.exe"
    there.parent.mkdir()
    site.helper = there.as_posix()
    site.write(("s",))
    ensure(site.test()[0] == 0, "an executable that is missing is no mistake in the settings")
    site.start()
    try:
        ensure(site.get("gate-s") == 503 and site.get("plain") == 200 and not site.starts(), "no owner expected")
        ensure(site.errors().count("the store owner cannot be started") == 1, "the failure is said")
        shutil.copy(helper, there)
        until(site.starts, 40, "the supervisor's next try")
        ensure(site.errors().count("the store owner cannot be started") == 1, "said more than once")
        site.running()
        site.serve()
        # While there is none, a reload takes new settings at once.
        site.stop()
        site.helper = str(root / "none.exe")
        site.write(("s",))
        site.start()
        ensure(site.get("gate-s") == 503 and len(site.starts()) == 1, "no owner expected")
        site.helper = helper
        site.write(("s", "t"))
        graceful(site)
        until(lambda: len(site.starts()) == 2, 5, "an owner with the new settings")
        site.running()
        now = site.report()
        ensure([s["name"] for s in now["store"]] == ["s", "t"] and now["owner"][0]["config_differs"] == "0", f"new settings: {now}")
        site.serve("s", "t")
    finally:
        site.stop()


def reaped(pid):
    """Whether this process ended and its parent took its status."""
    if WINDOWS:
        return not alive(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def write_without_module(site):
    site.write(())
    text = site.conf.read_text()
    lines = [line for line in text.splitlines() if not line.startswith("LoadModule repcache_module")]
    ensure(len(lines) == len(text.splitlines()) - 1, "the module's line")
    site.conf.write_text("\n".join(lines) + "\n")


def module_removed(args, root):
    """A hard restart into a configuration without the module, or without a store, ends the owner."""
    def restart():
        lines = site.errors().count("resuming normal operations")
        site.proc.send_signal(signal.SIGHUP)
        until(lambda: site.errors().count("resuming normal operations") > lines, 30, "the restart")
        until(lambda: answers(site, "plain") == 200, 15, "the server after a restart")
    site = Site(args, root)
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        write_without_module(site)
        if WINDOWS:                                    # there is no such restart, and the module is gone at the end
            graceful(site)
            ensure(site.running() == (first, 1), "a restart without the module touched the owner")
            site.stop()
            until(lambda: not alive(first), 5, "the owner leaves with a server that does not know it")
            ensure("event=owner_leave epoch=1" in site.events(), "planned leave")
            return
        restart()
        ensure(not alive(first), "a hard restart without the module left the owner running")
        ensure("event=owner_leave epoch=1" in site.events() and "cause=leave" in site.events(), "planned leave")
        site.write(("s",))
        graceful(site)                                 # and the module comes back to a clean start
        second, epoch = site.running(but=first)
        ensure(epoch == 2 and site.starts()[-1] == (second, 2, 0), f"starts: {site.starts()}")
        site.serve()
        graceful(site)                                 # the cleanup of a graceful reload lets it run
        ensure(site.running() == (second, 2) and site.get("gate-s") == 200, "a graceful reload ended the owner")
        site.write(())                                 # the module stays, without a store
        restart()
        ensure(not alive(second), "a hard restart without a store left the owner running")
        ensure("ended " not in site.errors(), "a planned leave was taken for a crash")
    finally:
        site.stop()
    (root / "single").mkdir()
    site = Site(args, root / "single", single=True)    # one process that is parent and worker
    site.start()
    try:
        site.serve()
        pid, _ = site.running()
    finally:
        site.stop()
    until(lambda: not alive(pid), 10, "the owner of a single process leaves with it")


def module_gone(args, root):
    """An owner that ends while no configuration has the module is replaced when the module is back."""
    def without_module():
        write_without_module(site)
        graceful(site)
    site = Site(args, root)
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        without_module()
        site.write(("s",))
        graceful(site)
        ensure(site.running() == (first, 1) and site.get("gate-s") == 200, "an owner that lived on was not kept")
        without_module()
        ensure(alive(first), "the owner was meant to live on")
        os.kill(first, KILL)
        until(lambda: reaped(first), 5, "the server takes the status")
        site.write(("s", "t"))
        graceful(site)
        until(lambda: len(site.starts()) == 2, 5, "a new owner once the module is back")
        ensure(site.starts()[-1][1:] == (2, 1000), f"starts: {site.starts()}")
        ensure(site.errors().count(f"store owner {first} ended") == 1, "the death is reported once")
        second, _ = site.running(but=first)
        ensure(site.report()["owner"][0]["config_differs"] == "0", "the new owner has the new settings")
        site.serve("s", "t")
        os.kill(second, KILL)                          # and that one is watched
        until(lambda: len(site.starts()) == 3, 5, "the next owner")
        # With no store left, none is started for one that ended unseen.
        third, _ = site.running(but=second)
        without_module()
        os.kill(third, KILL)
        until(lambda: reaped(third), 5, "the server takes the status")
        site.write(())
        graceful(site)
        time.sleep(12)
        ensure(len(site.starts()) == 3 and site.get("plain") == 200, "an owner that nobody asked for")
        ensure("shows no life" not in site.errors(), "a process that is gone was signalled")
    finally:
        site.stop()


def lost_status(args, root):
    """An owner whose end is never reported is missed by the parent, which does not signal its number."""
    site = Site(args, root)
    switches = fault(site)
    if not switches:
        return
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        switches[2].write_text(f"{first}\n")
        os.kill(first, KILL)
        until(lambda: reaped(first), 5, "the server takes the status")
        until(lambda: len(site.starts()) == 2, 20, "a new owner")
        ensure(site.errors().count(f"store owner {first} ended") == 1, "the death is reported once")
        site.running(but=first)
        site.serve()
        ensure("shows no life" not in site.errors(), "a process that is gone was signalled")
    finally:
        site.stop()


def hang(args, root):
    """An owner that shows no life closes the gate and is ended."""
    site = Site(args, root)
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        site.command("hang")
        until(lambda: site.get("gate-s") == 503, 4, "the gate closes when the owner hangs")
        ensure(site.get("plain") == 200, "a hung owner reached another host")
        begin = time.monotonic()
        for _ in range(50):
            ensure(site.get("gate-s") == 503, "gate")
        ensure(time.monotonic() - begin < 3, "the gate waited for the owner")
        until(lambda: not alive(first), 120, "a hung owner is ended")
        ensure("shows no life" in site.errors(), "not logged")
        second, epoch = site.running(but=first)
        ensure(epoch == 2, "the epoch after a hang")
        # A restart does not wait for one, either.
        site.serve()
        site.command("hang")
        time.sleep(1.2)                                # until the owner's main thread waits, too
        if WINDOWS:                                    # a reload changes nothing about it
            third = second
            graceful(site)
            ensure(site.get("plain") == 200 and site.get("gate-s") == 503 and alive(second), "a reload with a hung owner")
        else:
            site.proc.send_signal(signal.SIGHUP)
            third, epoch = site.running(but=second)
            ensure(epoch == 3 and not alive(second), "a restart with a hung owner")
            until(lambda: answers(site, "plain") == 200, 5, "the server after a restart")
            site.command("hang")
            time.sleep(1.2)
        ensure(site.operator(timeout=10).returncode == 3, "the operator command must give up on a hung owner")
    finally:
        begin = time.monotonic()
        site.stop()
    ensure(time.monotonic() - begin < 15 and not alive(third), "a hung owner held or outlived the stop")


def stalled(args, root):
    """An owner is ended after two looks at the same old heartbeat, and not because everything stood still."""
    site = Site(args, root)
    if not fault(site):
        return
    looks = site.root / "fault.looks"
    looks.touch()
    def look(times=1):
        """Waits until the parent has looked after its owner this often."""
        seen = looks.stat().st_size
        until(lambda: looks.stat().st_size >= seen + times, 60, "the parent's look")
        time.sleep(0.5)                                # what it leads to
    site.start()
    owner = None
    try:
        site.serve()
        owner, _ = site.running()
        # The parent sees the last heartbeat, then neither runs for a while.
        # After it the parent has its turn before the owner.
        os.kill(owner, signal.SIGSTOP)
        begin = time.monotonic()
        look()
        site.proc.send_signal(signal.SIGSTOP)
        time.sleep(max(0, 33 - (time.monotonic() - begin)))
        site.proc.send_signal(signal.SIGCONT)
        look()
        ensure(alive(owner) and "shows no life" not in site.errors(), "a pause was taken for a hung owner")
        os.kill(owner, signal.SIGCONT)
        look(3)
        ensure(site.running() == (owner, 1) and site.get("gate-s") == 200, "the owner after a pause")
        # One that really shows no life goes, but not before both looks.
        os.kill(owner, signal.SIGSTOP)
        begin = time.monotonic()
        until(lambda: not alive(owner), 150, "an owner without life is ended")
        took = time.monotonic() - begin
        ensure(took > 39, f"it was given only {took:.1f} s")
        ensure(site.errors().count("shows no life") == 1, "not logged once")
        ensure(site.running(but=owner)[1] == 2, "the next owner")
        owner = None
    finally:
        site.proc.send_signal(signal.SIGCONT)
        if owner and alive(owner):
            os.kill(owner, signal.SIGCONT)
        site.stop()


def steady(args, root):
    """The delays begin again after an owner that ran for long. The test build takes how long that is from the environment."""
    site = Site(args, root)
    site.env = {"REPCACHE_STAND_IN_STEADY_MS": "20000"}
    site.start()
    try:
        pid = 0
        for _ in range(2):
            pid, _ = site.running(but=pid)
            os.kill(pid, KILL)
        pid, _ = site.running(but=pid)
        ensure([s[2] for s in site.starts()] == [0, 1000, 2000], f"early ends: {site.starts()}")
        time.sleep(22.5)                               # its delay and the time it has to run after that
        os.kill(pid, KILL)
        pid, _ = site.running(but=pid)
        os.kill(pid, KILL)
        until(lambda: len(site.starts()) == 5, 10, "the last owner")
        ensure([s[2] for s in site.starts()] == [0, 1000, 2000, 0, 1000], f"the count did not begin again: {site.starts()}")
    finally:
        site.stop()


def group_zero(args, root):
    """An owner's account with the group 0, or that is a member of it, is refused. The accounts are made up."""
    if WINDOWS or os.geteuid() != 0:
        print("  skipped: only root can give the owner an account", flush=True)
        return
    site = Site(args, root)
    if not fault(site):
        return
    member = "the store owner must not have group id 0, and its account is a member of that group"
    for user, node, text in ((site.user, "RepCacheNodeUser repcache-plain", None),
                             (site.user, "RepCacheNodeUser repcache-group0", "which is the group of the RepCacheNodeUser account"),
                             (site.user, "RepCacheNodeUser repcache-member0", member),
                             ("User repcache-plain\nGroup www-data", "", None),
                             ("User repcache-member0\nGroup www-data", "", member),
                             ("User repcache-member0\nGroup www-data", "RepCacheNodeUser repcache-plain", None)):
        site.user = user
        site.write(("s",), node=node)
        code, out = site.test()
        ensure((code == 0) == (text is None) and (text or "") in out, f"{user!r} {node}: {out}")


def writable_page(args, root):
    """Only the parent and the owner have a view of the states that can be written."""
    if sys.platform != "linux":
        print("  skipped: needs /proc", flush=True)
        return
    if not (args.modules / "mod_cgid.so").exists():
        print("  skipped: there is no mod_cgid", flush=True)
        return
    # The directory for core files lets a child that gave up root be read by its own account.
    sock = f"{root}/cgid.sock"
    site = Site(args, root, extra=f'LoadModule cgid_module "{args.modules.resolve()}/mod_cgid.so"\nScriptSock "{sock}"\n'
                f'CoreDumpDirectory "{root}"\nLogLevel notice cgid:trace1')
    code, out = site.test()
    if code and "mod_cgid.so" in out:
        print("  skipped: mod_cgid cannot be loaded:", out.strip().splitlines()[0], flush=True)
        return
    ensure(code == 0, f"the settings: {out}")
    def daemon():
        """The child that listens on mod_cgid's socket, whose name gets the parent's number. Not every
        version of Apache logs the daemon's number, and one that does must agree."""
        def find():
            listening = set()
            for line in Path("/proc/net/unix").read_text().splitlines()[1:]:
                field = line.split()                   # Num RefCount Protocol Flags Type St Inode Path
                if len(field) == 8 and int(field[3], 16) & 0x10000 and field[7].startswith(sock + "."):
                    listening.add(f"socket:[{field[6]}]")
            found = [pid for pid in children() if listening & descriptors(pid)]
            said = re.findall(r"cgid daemon listening on .*pid (\d+)", site.errors())
            return found[0] if len(found) == 1 and (not said or int(said[-1]) == found[0]) else None
        return until(find, 5, "the daemon")
    def descriptors(pid):
        """The sockets this process has open, or none when it is gone. Read as its own account, as its views are."""
        try:
            it = os.stat(f"/proc/{pid}")
            account = {"user": it.st_uid, "group": it.st_gid, "extra_groups": []} if it.st_uid != os.geteuid() else {}
            run = subprocess.run(["find", f"/proc/{pid}/fd", "-mindepth", "1", "-lname", "socket:*", "-printf", "%l\\n"],
                                 capture_output=True, text=True, **account)
        except FileNotFoundError:
            return set()
        return set(run.stdout.split())
    def views(pid):
        """How this process has the page, or None when it is gone."""
        try:
            it = os.stat(f"/proc/{pid}")
            account = {"user": it.st_uid, "group": it.st_gid, "extra_groups": []} if it.st_uid != os.geteuid() else {}
            run = subprocess.run(["cat", f"/proc/{pid}/maps"], capture_output=True, text=True, **account)
        except FileNotFoundError:
            return None
        if run.returncode:
            ensure(not alive(pid), f"process {pid} cannot be read: {run.stderr}")
            return None
        return [line.split()[1] for line in run.stdout.splitlines() if "/rcs_" in line]
    def children():
        out = []
        for entry in Path("/proc").glob("[0-9]*"):
            try:
                if int((entry / "stat").read_text().rsplit(")", 1)[1].split()[1]) == site.proc.pid:
                    out.append(int(entry.name))
            except OSError:
                pass
        return out
    def look(when, owner):
        ensure(sorted(views(site.proc.pid)) == ["r--s", "rw-s"], f"{when}: the parent's views: {views(site.proc.pid)}")
        found = {pid: got for pid in children() if pid != owner and (got := views(pid)) is not None}
        ensure(len(found) >= 2 and daemon() in found, f"{when}: too few processes, {found}")
        ensure(not any("w" in how for got in found.values() for how in got), f"{when}: another process can write the page, {found}")
    site.start()
    try:
        site.serve()
        first, _ = site.running()
        look("at the start", first)
        graceful(site)
        look("after a reload", first)
        ensure(site.running() == (first, 1) and site.get("gate-s") == 200, "the owner after a reload")
        os.kill(first, KILL)
        second, _ = site.running(but=first)
        site.serve()                                   # its own view is one that it can write
        old = daemon()
        os.kill(old, KILL)
        until(lambda: daemon() != old, 10, "another daemon")
        look("after another owner and another daemon", second)
        ensure(site.running() == (second, 2) and site.get("gate-s") == 200, "the second owner")
    finally:
        site.stop()


def graceful_stop(args, root):
    if WINDOWS:
        print("  skipped: there is no such signal", flush=True)
        return
    site = Site(args, root)
    site.start()
    try:
        site.serve()
        pid, _ = site.running()
        site.proc.send_signal(signal.SIGWINCH)
        site.proc.wait(timeout=20)
    finally:
        site.stop()
    ensure(not alive(pid) and "event=owner_leave" in site.events(), "the owner outlived a graceful stop")
    ensure("ended with status" not in site.errors(), "a planned leave was taken for a crash")


def failed(args, root):
    """A store that cannot be made exists as failed; the others are not touched."""
    site = Site(args, root)
    site.write(("s",), extra="<RepCacheStore bad>\nRepCacheStoreBinding b\n</RepCacheStore>\n"
               f"<VirtualHost 127.0.0.1:{site.port}>\nServerName gate-bad\nRepCacheRequire bad\n</VirtualHost>")
    site.start()
    try:
        ensure("store bad will be failed: a store needs at least one class" in site.errors(), "no reason in the error log")
        site.serve()
        ensure(site.get("gate-bad") == 503, "a failed store must gate its host")
        rows = {s["name"]: s for s in site.report()["store"]}
        ensure((rows["bad"]["state"], rows["bad"]["cause"], rows["s"]["state"]) == ("failed", "config", "serving"), f"states: {rows}")
    finally:
        site.stop()


def bad_enrollment(args, root):
    """An enrollment that cannot be used fails the stores and is tried again by the same owner."""
    site = Site(args, root, node="RepCacheNodePeer 2 unusable")
    site.start()
    try:
        until(lambda: "event=start_failed reason=unsafe_enrollment_path" in site.events(), 5, "start_failed")
        pid, epoch = site.running()
        ensure(site.get("gate-s") == 503 and site.report()["store"][0]["state"] == "failed", "must be failed, not absent")
        time.sleep(4)
        ensure(site.events().count("event=start_failed") == 1, "a repeated line")
        ensure(site.running() == (pid, epoch) == (pid, 1), "the owner was lost")
        ensure(site.operator("serve-alone").returncode == 5, "serve-alone without a node")
    finally:
        site.stop()


def own_log(args, root):
    """The owner's log comes back after it was removed, names no record, and the parent says when it cannot be written."""
    site = Site(args, root)
    site.start()
    try:
        site.serve()
        ensure(site.command("fill s 8 32") == "8", "fill")     # names context-<n> and key-<n>
        log, = site.own.glob("store_*.log")
        for tries in range(200):
            try:
                log.unlink()
                break
            except PermissionError:                    # Windows, while the owner writes it
                if not WINDOWS or tries == 199:
                    raise
                time.sleep(0.005)
        site.command(f"state s {FROZEN} {PEER_LOST}")
        until(lambda: "state=frozen" in site.events(), 3, "the log after it was removed")
        for line in site.events().splitlines():
            ensure(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ pid=\d+ event=[a-z_]+( [a-z_]+=[A-Za-z0-9_.:-]+)*", line), "line format: " + line)
        ensure("event=state store=s state=frozen cause=peer_lost records=8" in site.events(), "the record count")
        ensure("context-" not in site.events() and "key-" not in site.events(), "a record's name in the log")
        if WINDOWS:
            return
        log, = site.own.glob("store_*.log")
        log.unlink()
        site.own.chmod(0o555)
        ensure(site.operator("serve-alone").returncode == 0, "a line for the log")
        until(lambda: "the store owner cannot write its log" in site.errors(), 15, "the parent says so")
        ensure(site.get("gate-s") == 200, "a log that cannot be written closed the gate")
        site.own.chmod(0o755)
        until(lambda: "request=serve-alone" in site.events(), 5, "the line is written later")
    finally:
        site.own.chmod(0o755)
        site.stop()


def separate(args, root):
    """The owner and its operator with accounts of their own."""
    if WINDOWS or os.geteuid() != 0 or not Path("/proc/self/status").exists():
        print("  skipped: needs root and /proc", flush=True)
        return
    import pwd
    settings = "RepCacheNodeUser nobody\nRepCacheNodeOperator "
    site = Site(args, root)
    for user, text in (("root", "must not be root"), ("#0", "must not be root"), ("#x", "no account"), ("#", "no account"),
                       ("#-1", "no account"), ("#4294967295", "no account"), ("#4294967296", "no account"),
                       ("#18446744073709551616", "no account"), ("#54321", "no account")):
        site.write(("s",), node=f'RepCacheNodeUser "{user}"')
        code, out = site.test()
        ensure(code != 0 and text in out, f"RepCacheNodeUser {user}: {out}")
    nobody = pwd.getpwnam("nobody")
    site.write(("s",), node=settings + '"#0"')
    os.chown(site.own, nobody.pw_uid, -1)
    site.start()
    try:
        site.serve()
        pid, _ = site.running()
        row, = site.report()["owner"]
        ensure(row["apart_workers"] == "1" and row["apart_operator"] == "1", f"separation is not reported: {row}")
        ensure(re.search("event=owner_start .*apart_workers=1 apart_operator=1", site.events()), "separation is not logged")
        status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
        ensure(status["Uid"].split() == [str(nobody.pw_uid)] * 4 and status["Gid"].split() == [str(nobody.pw_gid)] * 4,
               "account: " + str(status))
        ensure(set(map(int, status["Groups"].split())) == set(os.getgrouplist("nobody", nobody.pw_gid)), "groups: " + status["Groups"])
        kill = subprocess.run(["kill", "-TERM", str(pid)], user="www-data", capture_output=True)
        time.sleep(0.5)
        ensure(kill.returncode != 0 and alive(pid) and site.running()[0] == pid, "a worker's account can end the owner")
        ensure("use one account" not in site.errors(), "a warning although all are separate")
        # An owner that runs keeps its operator, and the error log says so.
        site.write(("s",), node=settings + "daemon")
        graceful(site)
        ensure("the old operator account keeps its access" in site.errors(), "a changed account must be named")
        ensure(site.running()[0] == pid and site.operator(user="daemon").returncode == 3, "the new operator before a restart")
        # An account that is named no more does not linger. The default operator is the one that started.
        site.write(("s",), node="RepCacheNodeUser nobody")
        graceful(site)
        ensure(site.report()["owner"][0]["config_differs"] == "0", "an account of the last configuration was kept")
    finally:
        site.stop()
    site.write(("s",), node=settings + "daemon")
    site.start()
    try:
        until(lambda: site.operator(user="daemon").returncode == 0, 5, "the operator's own account")
        ensure(site.operator().returncode == 4 and site.operator(user="www-data").returncode == 3, "other accounts than the operator's")
        ensure("use one account" not in site.errors(), "a warning although all are separate")
    finally:
        site.stop()
    site.write(("s",), node=settings + "www-data")
    site.start()
    try:
        until(lambda: site.operator(user="www-data").returncode == 0, 5, "the workers' account as operator")
        ensure("apart_workers=1 apart_operator=0" in site.operator(user="www-data").stdout, "an operator that is not apart")
        ensure(site.errors().count("the operator command and the request workers use one account") == 1, "no warning for the operator")
        ensure("the store owner and the request workers use one account" not in site.errors(), "a warning for the owner")
    finally:
        site.stop()


def memory(args, root):
    """The owner's memory stays within the budget and a quarter more, whatever sizes were written."""
    if not Path("/proc/self/status").exists():
        print("  skipped: needs /proc", flush=True)
        return
    # The same names again and again with values of other sizes: what one size
    # gives back must serve the next.
    root.chmod(0o755)
    churn = [(40000, 1000), (40000, 16), (20000, 2500), (20000, 16), (12000, 4000), (40000, 100), (12000, 16)] * 3
    for what, fills, last in (("small values", [], 16), ("changes of size", churn, 300)):
        site = Site(args, Path(tempfile.mkdtemp(dir=root)), budget="64M")
        site.start()
        try:
            site.serve()
            pid, _ = site.running()
            def anonymous():
                return int(re.search(r"RssAnon:\s+(\d+)", Path(f"/proc/{pid}/status").read_text()).group(1)) * 1024
            before = anonymous()
            for count, size in fills:
                ensure(site.command(f"fill s {count} {size}", 30) == str(count), f"fill {count} {size}")
            made = int(site.command(f"fill s 1000000 {last}", 30))              # until the class is full
            used, grew = int(site.report()["class"][0]["used"]), anonymous() - before
            print(f"  {what}: {made} records, counted {used >> 20} MiB, resident +{grew >> 20} MiB", flush=True)
            ensure(used > 60 << 20 and used <= 64 << 20 and grew <= 1.25 * (64 << 20), "the owner outgrew its budget")
            ensure(site.running()[0] == pid, "the owner was replaced meanwhile")
        finally:
            site.stop()


CASES = [config_test, without_stores, closed_gate, inherited_gate, gate, draining, drain_reload, single_process, one_owner, confined, relative_paths,
         writable_page, keeps_copy, other_layout, crash, steady, endpoint_taken, early_end, no_fork, no_helper, module_gone, module_removed, lost_status,
         hang, stalled, parent_gone, graceful_stop, failed, bad_enrollment, operator, late_order, no_endpoint, shared_endpoint, slow_leave,
         command_alone, own_log, separate, group_zero, memory]


@contextlib.contextmanager
def limited(name, seconds):
    """Ends the whole test when what is inside takes longer, and says where it was and what the servers logged."""
    test = threading.get_ident()
    def end():
        try:
            print(f"FAILED {name}: not done after {seconds:.0f} s, at", flush=True)
            print("".join(traceback.format_stack(sys._current_frames()[test])), flush=True)
            for site in Site.all:
                site.abandon()
        finally:
            os._exit(1)
    timer = threading.Timer(seconds, end)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def main():
    parser = argparse.ArgumentParser()
    for arg in ("httpd", "modules", "dist"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--mpm", default="event", choices=("event", "worker", "prefork"))
    parser.add_argument("--only", default="", help="cases, separated by commas")
    parser.add_argument("--limit", type=float, default=300, help="seconds that one case may take")
    args = parser.parse_args()
    only = args.only.split(",") if args.only else [case.__name__ for case in CASES]
    unknown = set(only) - {case.__name__ for case in CASES}
    ensure(not unknown, "no such case: " + ", ".join(sorted(unknown)))
    for case in CASES:
        if case.__name__ in only:
            Site.all.clear()
            begin = time.monotonic()
            # What an end by force leaves open cannot be removed on Windows.
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=WINDOWS) as directory, limited(case.__name__, args.limit):
                try:
                    case(args, Path(directory))
                except BaseException:
                    print("FAILED", "winnt" if WINDOWS else args.mpm, case.__name__, flush=True)
                    for site in Site.all:
                        site.abandon()
                    raise
            print("ok", "winnt" if WINDOWS else args.mpm, case.__name__, f"{time.monotonic() - begin:.0f} s", flush=True)


if __name__ == "__main__":
    main()
