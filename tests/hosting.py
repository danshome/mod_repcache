# SPDX-License-Identifier: Apache-2.0
"""Replicated stores in a real Apache: their settings and the gate."""
import argparse
import http.client
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

SERVING, MERGED = 2, 4                                 # rl::State, rl::Cause
WINDOWS = os.name == "nt"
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


class Site:
    """One Apache with the given node settings; plain, gated and client hosts."""

    def __init__(self, args, root, stores=("s",), node="", extra="", budget="1M"):
        self.args, self.root = args, root
        self.httpd = str(args.httpd.resolve())
        self.port, self.count, self.proc = free_port(), 0, None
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
MaxConnectionsPerChild {20 if WINDOWS else 5}
{self.user}
{chr(10).join(load)}
LoadModule repcache_module "{binary}/mod_repcache.so"
{'RepCacheNode 1' + chr(10) + f'RepCacheNodeLog "{own}/store"' if stores else ''}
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
        self.proc = subprocess.Popen([self.httpd, "-f", str(self.conf), "-DFOREGROUND"], env=env, start_new_session=not WINDOWS)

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

    def command(self, text):
        """Has the stand-in carry out one line and gives its answer."""
        self.count += 1
        fresh = self.control.with_suffix(".new")
        fresh.write_text(f"{self.count} {text}\n")
        fresh.chmod(0o644)
        os.replace(fresh, self.control)
        reply = Path(str(self.control) + ".reply")
        def answered():
            got = reply.read_text().split(" ", 1) if reply.exists() else []
            return got[1].strip() if len(got) == 2 and got[0] == str(self.count) and got[1].endswith("\n") else None
        return None if text in ("crash", "hang") else until(answered, 5, "stand-in " + text)

    def serve(self, *stores):
        for s in stores or ("s",):
            ensure(self.command(f"state {s} {SERVING} {MERGED}") == "ok", "stand-in state")
            until(lambda: self.get("gate-" + s) == 200, 3, "open gate")

    def errors(self):
        log = self.root / "error.log"
        return log.read_text(errors="replace") if log.exists() else ""

    def events(self):
        return "".join(p.read_text() for p in sorted(self.own.glob("store_*.log")))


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
    finally:
        site.stop()


def without_stores(args, root):
    site = Site(args, root, stores=())
    site.start()
    try:
        ensure(site.get("plain") == 200 and not (root / "repcache-store.sock").exists(), "stores")
        ensure("store" not in site.errors(), "a server without stores says nothing about them")
    finally:
        site.stop()


CASES = [config_test, without_stores, closed_gate, inherited_gate]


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
