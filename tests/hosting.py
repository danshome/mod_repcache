# SPDX-License-Identifier: Apache-2.0
"""Replicated stores in a real Apache: their settings and the gate."""
import argparse
import http.client
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

JOINING, SERVING, FROZEN = 1, 2, 3                     # rl::State
MERGED, PEER_LOST, STALE_COPY = 4, 8, 12               # rl::Cause
WINDOWS = os.name == "nt"
KILL = getattr(signal, "SIGKILL", signal.SIGTERM)      # on Windows os.kill ends the process at once
STORE = """<RepCacheStore {name}>
    RepCacheStoreBinding synthetic
    RepCacheStoreClass small {budget} 4096
</RepCacheStore>
"""


def ensure(check, message):
    if not check:
        raise RuntimeError(message)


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


def tell(pid, what):
    """What httpd -k does on Windows: signal the parent's named event."""
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenEventW.restype = ctypes.c_void_p
    k.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
    k.SetEvent.argtypes = k.CloseHandle.argtypes = [ctypes.c_void_p]
    event = k.OpenEventW(2, 0, f"ap{pid}_{what}")
    ensure(event, "no event to signal " + what)
    done = k.SetEvent(event)
    k.CloseHandle(event)
    ensure(done, "cannot signal " + what)


def alive(pid):
    """Whether this Unix process runs; one that ended and was not waited for does not."""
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


class Site:
    """One Apache with the given node settings; plain, gated and client hosts."""

    def __init__(self, args, root, stores=("s",), node="", extra="", budget="1M", single=False, log=None):
        self.args, self.root, self.single, self.log = args, root, single, log
        self.httpd = str(args.httpd.resolve())
        self.port, self.count, self.heard, self.proc = free_port(), 0, None, None
        self.endpoint = f"\\\\.\\pipe\\hosting-{os.getpid()}-{self.port}" if WINDOWS else str(root / "repcache-store.sock")
        root.chmod(0o755)
        (root / "www").mkdir()
        for page in ("page", "check", "err"):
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
                node += f'\nRepCacheNodeHelper "{binary}/repcache-pair.exe"\nRepCacheNodeEndpoint "{self.endpoint}"'
        for name in ("authz_core", "setenvif", "headers") + (() if WINDOWS else ("unixd",)):
            if f"mod_{name}.c" not in builtins:
                load.append(f'LoadModule {name}_module "{modules}/mod_{name}.so"')
        rules = [("plain", "")] + [("gate-" + s, "RepCacheRequire " + s) for s in stores]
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
MaxConnectionsPerChild {0 if self.single else 20 if WINDOWS else 5}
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
        run = subprocess.run([self.httpd, "-f", str(self.conf), "-t"], capture_output=True, text=True)
        return run.returncode, run.stdout + run.stderr

    def launch(self):
        env = dict(os.environ, REPCACHE_STAND_IN=str(self.control))
        self.heard = None                              # what starts() gave when the stand-in last answered
        self.proc =subprocess.Popen([self.httpd, "-f", str(self.conf), "-X" if self.single else "-DFOREGROUND"],
                                     env=env, start_new_session=not WINDOWS)

    def start(self):
        self.launch()
        def up():
            ensure(self.proc.poll() is None, "Apache exited during startup: " + self.errors()[-800:])
            try:
                return self.get("plain") == 200
            except OSError:
                return False
        until(up, 15, "Apache start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            if WINDOWS:
                tell(self.proc.pid, "shutdown")
            else:
                self.proc.send_signal(signal.SIGTERM)
        if self.proc:
            self.proc.wait(timeout=45 if WINDOWS else 20)
        self.proc = None

    def fetch(self, host, path="/page"):
        """The status, the body and the headers."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("GET", path, headers={"Host": host})
            r = c.getresponse()
            return r.status, r.read().decode(errors="replace"), r.headers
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
        os.replace(fresh, self.control)

    def answered(self):
        """The stand-in's answer to the last line sent, or None."""
        reply = Path(str(self.control) + ".reply")
        got = reply.read_text().split(" ", 1) if reply.exists() else []
        return got[1].strip() if len(got) == 2 and got[0] == str(self.count) and got[1].endswith("\n") else None

    def command(self, text):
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
        return None if text in ("crash", "hang") else until(self.answered, 5, "stand-in " + text)

    def serve(self, *stores):
        for s in stores or ("s",):
            ensure(self.command(f"state {s} {SERVING} {MERGED}") == "ok", "stand-in state")
            until(lambda: self.get("gate-" + s) == 200, 3, "open gate")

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


def graceful(site):
    lines = site.errors().count("resuming normal operations")
    if WINDOWS:
        tell(site.proc.pid, "restart")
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
                         ({"stores": (), "extra": "RepCacheRequire t"}, "names store t"),
                         ({"stores": (), "node": "RepCacheNode 1"}, "at least one <RepCacheStore>"),
                         ({"stores": (), "extra": STORE.format(name="t", budget="1M")}, "stores need RepCacheNode")]:
        site.write(**broken)
        code, out = site.test()
        ensure(code != 0 and text in out, f"expected a refusal with '{text}': {out}")
    if not WINDOWS:
        site.write(("s",), node="RepCacheNodeHelper helper")
        code, out = site.test()
        ensure(code != 0 and "Windows only" in out, "a setting for Windows was taken: " + out)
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
    # Other sections that Apache takes away while it reads do not hide the block.
    site.write(("s",), extra="<RepCacheStore t>\n<IfModule repcache_module>\nRepCacheStoreBinding x\n</IfModule>\n"
               "RepCacheStoreClass small 1M 4096\n</RepCacheStore>\nRepCacheRequire t\nRepCacheNodePeer 2 peer")
    code, out = site.test()
    ensure(code == 0, "sound settings refused: " + out)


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
        ensure(until(answer, 15, "Apache start") == 503, "the main server's requirement was not inherited")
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
    site = Site(args, root)
    site.start()
    try:
        pid = site.owner()
        ensure(site.starts() == [(pid, 1, 0)], f"owners started: {site.starts()}")
        text = site.errors()
        ensure(text.index("store owner") < text.index("resuming normal operations"), "the owner came after the workers")
        ensure(site.test()[0] == 0, "configuration test beside a server")
        site.serve()
        for _ in range(20):                            # over workers that end after 5 each
            ensure(site.get("gate-s") == 200, "request during recycling")
        graceful(site)
        ensure(site.get("gate-s") == 200 and site.owner() == pid and len(site.starts()) == 1, "a reload touched the owner")
        ensure(site.events().count("event=owner_start") == 1, "a second owner")
        ensure("event=endpoint_failed" in site.events(), "there is no operator endpoint yet")
    finally:
        site.stop()
    ensure("event=owner_leave epoch=1" in site.events() and "cause=leave" in site.events(), "planned leave")
    if not WINDOWS:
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
    site = Site(args, root, log="owner/store")
    ensure(Path.cwd().resolve() != root.resolve(), "the test runs in the server's root")
    site.start()
    try:
        site.owner()
        site.serve()
    finally:
        site.stop()


def parent_gone(args, root):
    """An owner does not outlive its parent and holds nothing of the server's."""
    if WINDOWS:
        print("  skipped: there is no fork", flush=True)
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


CASES = [config_test, without_stores, closed_gate, inherited_gate, gate, single_process, one_owner, confined, relative_paths,
         parent_gone]


def main():
    parser = argparse.ArgumentParser()
    for arg in ("httpd", "modules", "dist"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--mpm", default="event", choices=("event", "worker", "prefork"))
    parser.add_argument("--only", default="", help="cases, separated by commas")
    args = parser.parse_args()
    only = args.only.split(",") if args.only else [case.__name__ for case in CASES]
    unknown = set(only) - {case.__name__ for case in CASES}
    ensure(not unknown, "no such case: " + ", ".join(sorted(unknown)))
    for case in CASES:
        if case.__name__ in only:
            with tempfile.TemporaryDirectory() as directory:
                case(args, Path(directory))
            print("ok", args.mpm, case.__name__, flush=True)


if __name__ == "__main__":
    main()
