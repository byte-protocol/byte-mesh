"""Tor as the way to the start nodes (0.171, 31.12.2026, task a03b).

Why: a new device somewhere on the internet has to find at least one other BYTE device before Wi-Fi, Bluetooth or the
own-device ways can do anything. The start nodes are the published meeting places for that. They are reached as Tor
onion services (v3): the device that runs a start node shows no address of its own, nobody can tell from the start
list where it stands or who pays for it, and the dialer's address stays hidden too. There is no port to open at home,
no name, no certificate authority: the onion address IS the key of the service.

What this module does:
- `connect(host, port)`: a TCP stream to an .onion (or any) address through a SOCKS5 proxy (RFC 1928, the name is
  resolved by Tor, never by the device: a DNS lookup of an .onion name would leak). The proxy is a Tor already running on
  the device (the tor daemon on 9050, the Tor Browser on 9150, Orbot on Android on 9050, config `tor.socks` for another
  one) or the tor program this node starts itself (`tor.path`, or `tor` on the PATH; Windows: tor.exe next to the app).
- `Tor.start()`: starts that program when wanted (DataDirectory in the node's data folder, SocksPort on a free local
  port); with `tor.onion` the same tor publishes this node's listener as an onion service (keys in data_dir/tor/onion,
  mode 700, never in a repository): that is how a start node is made.
- `start_peers()`: the start list mesh/start_peers.json (DATA in the source tree, like start_follow.json: a fork edits
  the file, every rebuild ships the same one). Entries are {"host", "port", "kind", "label"}; the node dials them like
  fixed «connect» addresses. Config `start_peers`: true (default) / false (none) / a list (replaces the file: tests, forks).

The link handshake (mesh/link.py) runs unchanged over the Tor stream: the network key, the signed identities and the
version check are the same as over Wi-Fi. A start node is only a node with a public door; it relays, it stakes, it has
no special right. Nothing here routes BYTE pages through Tor: only the way to a start node is a Tor circuit.
"""
import atexit
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

START_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "start_peers.json")
SOCKS_CANDIDATES = (("127.0.0.1", 9050), ("127.0.0.1", 9150))   # tor daemon / Orbot, Tor Browser
PROBE_EVERY_S = 20          # a missing proxy is looked for again this often (Orbot started later, tor daemon came up)
CONNECT_TIMEOUT_S = 45      # a circuit to an onion service takes a few seconds, the first one longer
BOOTSTRAP_WAIT_S = 120      # own tor: time until «Bootstrapped 100%» before the node says it did not come up


def is_onion(host) -> bool:
    return str(host or "").strip().lower().rstrip(".").endswith(".onion")


def parse_addr(text, default_port=9050):
    """"127.0.0.1:9050" / "9050" / ("127.0.0.1", 9050) -> (host, port) or None."""
    if not text:
        return None
    if isinstance(text, (tuple, list)) and len(text) == 2:
        return str(text[0]), int(text[1])
    t = str(text).strip()
    if t.isdigit():
        return "127.0.0.1", int(t)
    if ":" in t:
        h, p = t.rsplit(":", 1)
        if p.isdigit():
            return (h.strip("[]") or "127.0.0.1"), int(p)
    return None


def socks5_connect(proxy, host, port, timeout=CONNECT_TIMEOUT_S):
    """A TCP stream to host:port through the SOCKS5 proxy (no authentication; the name travels to the proxy, which
    resolves it: an .onion name must never be looked up locally). Raises OSError with the SOCKS reply text."""
    s = socket.create_connection(proxy, timeout=min(timeout, 10))
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")                       # version 5, one method: no authentication
        r = _read(s, 2)
        if r[0] != 5 or r[1] != 0:
            raise OSError(f"SOCKS proxy {proxy[0]}:{proxy[1]} refused (method {r[1]})")
        name = str(host).encode("idna") if not isinstance(host, bytes) else host
        if len(name) > 255:
            raise OSError("host name too long for SOCKS")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", int(port)))
        r = _read(s, 4)
        if r[1] != 0:
            raise OSError(f"SOCKS: {SOCKS_REPLIES.get(r[1], 'reply %d' % r[1])} ({host}:{port})")
        if r[3] == 1:
            _read(s, 4 + 2)
        elif r[3] == 4:
            _read(s, 16 + 2)
        elif r[3] == 3:
            n = _read(s, 1)[0]
            _read(s, n + 2)
        else:
            raise OSError("SOCKS: bad address type in reply")
        s.settimeout(None)
        return s
    except Exception:
        s.close()
        raise


SOCKS_REPLIES = {1: "general failure", 2: "not allowed by ruleset", 3: "network unreachable", 4: "host unreachable",
                 5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address type not supported"}


def _read(s, n):
    parts, rest = [], n
    while rest:
        b = s.recv(rest)
        if not b:
            raise OSError("SOCKS proxy closed the connection")
        parts.append(b)
        rest -= len(b)
    return b"".join(parts)


def probe(addr, timeout=1.5) -> bool:
    """Does something answer the SOCKS5 greeting at addr? (Any SOCKS5 proxy, usually Tor.)"""
    try:
        s = socket.create_connection(addr, timeout=timeout)
    except OSError:
        return False
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        return len(r) == 2 and r[0] == 5 and r[1] == 0
    except OSError:
        return False
    finally:
        s.close()


def find_tor_program(explicit=None):
    """The tor program to start ourselves: config `tor.path`, `tor`/`tor.exe` on the PATH, next to the running program,
    or the one the Tor Browser / Brave brought along (Windows). None when there is none."""
    cands = []
    if explicit:
        cands.append(str(explicit))
    env = os.environ.get("BYTE_TOR")
    if env:
        cands.append(env)
    w = shutil.which("tor")
    if w:
        cands.append(w)
    here = os.path.dirname(os.path.abspath(sys.argv[0] or "."))
    exe = "tor.exe" if os.name == "nt" else "tor"
    cands += [os.path.join(here, exe), os.path.join(here, "tor", exe)]
    if os.name == "nt":
        for base in (os.environ.get("LOCALAPPDATA", ""), os.environ.get("ProgramFiles", "")):
            if base:
                cands.append(os.path.join(base, "Tor", "tor.exe"))
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def start_peers(cfg=None, path=START_FILE):
    """The start list as dial entries: config `start_peers` False -> [], a list -> that list, else the file."""
    v = (cfg or {}).get("start_peers", True)
    if v is False:
        return []
    items = v if isinstance(v, list) else _load(path)
    out = []
    for e in items:
        if not isinstance(e, dict) or not e.get("host") or not e.get("port"):
            continue
        try:
            port = int(e["port"])
        except (TypeError, ValueError):
            continue
        out.append({"host": str(e["host"]).strip().lower(), "port": port, "kind": str(e.get("kind") or "internet"),
                    "label": str(e.get("label") or ""), "start": True})
    return out


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


class Tor:
    """The node's view of Tor: where the SOCKS proxy is (found or own), whether it answers, the own onion address."""

    def __init__(self, node, cfg=None):
        self.node = node
        self.cfg = cfg if cfg is not None else ((getattr(node, "cfg", None) or {}).get("tor") or {})
        self.data_dir = os.path.join(getattr(node, "data_dir", ".") or ".", "tor")
        self.fixed = parse_addr(self.cfg.get("socks"))   # the owner named a proxy: only that one
        self.own_socks = None       # (host, port) of the tor this node started
        self.proc = None
        self.onion = None           # "xxx.onion" of the own onion service (start node)
        self.error = None           # last reason why Tor is not usable (shown in the app)
        self._found = None          # (addr, t) of the last successful probe
        self._probed_at = 0.0
        self._lock = threading.Lock()
        self.log = []               # last lines of the own tor process

    # ---------- the proxy ----------
    def socks(self):
        """The SOCKS address to use right now, or None (nothing found; `error` says so)."""
        if self.own_socks and self.proc and self.proc.poll() is None:
            if not self._bootstrapped:   # the own tor is still building its first circuits: not yet
                self.error = "Tor is starting"
                return None
            return self.own_socks
        if self.fixed:
            return self.fixed
        with self._lock:
            now = time.time()
            if self._found and now - self._found[1] < PROBE_EVERY_S:
                return self._found[0]
            if now - self._probed_at < PROBE_EVERY_S and self._found is None and self._probed_at:
                return None
            self._probed_at = now
            for a in SOCKS_CANDIDATES:
                if probe(a):
                    self._found = (a, now)
                    self.error = None
                    return a
            self._found = None
            if not self.error:
                self.error = "no Tor found (tor daemon, Tor Browser or Orbot)"
            return None

    def available(self) -> bool:
        return self.socks() is not None

    def connect(self, host, port, timeout=CONNECT_TIMEOUT_S):
        """A stream to host:port through Tor. OSError when there is no proxy or the circuit failed."""
        proxy = self.socks()
        if proxy is None:
            raise OSError(self.error or "no Tor proxy")
        try:
            s = socks5_connect(proxy, host, port, timeout)
        except OSError as e:
            if self._found and proxy == self._found[0]:
                self._found = None   # the proxy went away: look again next time
            self.error = str(e)
            raise
        self.error = None
        return s

    # ---------- own tor process ----------
    def wanted(self) -> bool:
        """Start a tor of our own? `tor.run` true, or an onion service is asked for (a start node)."""
        return bool(self.cfg.get("run") or self.cfg.get("onion"))

    def start(self, wait=True):
        """Start the tor program (when wanted and found). Returns True when it answers on its SOCKS port."""
        if not self.wanted() or self.proc is not None:
            return self.proc is not None and self.proc.poll() is None
        prog = find_tor_program(self.cfg.get("path"))
        if not prog:
            self.error = "tor program not found (config tor.path)"
            self._say("error", f"Tor: {self.error}")
            return False
        os.makedirs(self.data_dir, mode=0o700, exist_ok=True)
        port = self._free_port()
        lines = [f"DataDirectory {self._q(os.path.join(self.data_dir, 'data'))}", f"SocksPort 127.0.0.1:{port}",
                 "ClientOnly 1" if not self.cfg.get("onion") else "", "AvoidDiskWrites 1", "Log notice stdout"]
        if self.cfg.get("onion"):
            o = self.cfg["onion"] if isinstance(self.cfg["onion"], dict) else {}
            public = int(o.get("public", 8481))                            # the port in the onion address
            target = str(o.get("target") or self._listen_target())           # the node's own listener
            lines += ["ClientOnly 0", f"HiddenServiceDir {self._q(os.path.join(self.data_dir, 'onion'))}",
                      "HiddenServiceVersion 3", f"HiddenServicePort {public} {target}"]
        torrc = os.path.join(self.data_dir, "torrc")
        with open(torrc, "w", encoding="utf-8") as f:
            f.write("\n".join(l for l in lines if l) + "\n")
        try:
            flags = {"creationflags": 0x08000000} if os.name == "nt" else {}   # CREATE_NO_WINDOW
            self.proc = subprocess.Popen([prog, "-f", torrc], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, cwd=self.data_dir, **flags)
        except OSError as e:
            self.error = f"tor did not start: {e}"
            self._say("error", f"Tor: {self.error}")
            self.proc = None
            return False
        self.own_socks = ("127.0.0.1", port)
        atexit.register(self.stop)
        threading.Thread(target=self._pump, daemon=True).start()
        self._say("tor", f"Tor started ({os.path.basename(prog)}), SOCKS 127.0.0.1:{port}"
                         + (", publishing this node as an onion service" if self.cfg.get("onion") else ""))
        if not wait:
            return True
        end = time.time() + BOOTSTRAP_WAIT_S
        while time.time() < end and self.proc.poll() is None:
            if self._bootstrapped:
                break
            time.sleep(0.5)
        if self.cfg.get("onion"):
            self._read_hostname()
        if not self._bootstrapped:
            self.error = "Tor did not finish bootstrapping" if self.proc.poll() is None else f"tor ended (code {self.proc.returncode})"
            self._say("error", f"Tor: {self.error}")
            return False
        self.error = None
        return True

    _bootstrapped = False

    def _pump(self):
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").rstrip()
                self.log.append(line)
                del self.log[:-60]
                if "Bootstrapped 100%" in line:
                    self._bootstrapped = True
                    self._say("tor", "Tor is up (bootstrapped 100 %)" + (f", onion service {self.onion}" if self._read_hostname() else ""))
                elif "[err]" in line:   # warnings (GeoIP file, relative paths) are only kept in `log`
                    self.error = line.split("] ", 1)[-1][:160]
        except (OSError, ValueError):
            pass

    def _read_hostname(self):
        p = os.path.join(self.data_dir, "onion", "hostname")
        try:
            with open(p, encoding="utf-8") as f:
                self.onion = f.read().strip() or None
        except OSError:
            self.onion = None
        return self.onion

    def stop(self):
        p, self.proc = self.proc, None
        if p is None:
            return
        try:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        except OSError:
            pass

    def _listen_target(self):
        """The node's own TCP listener for the onion service: the `listen` entry of kind "internet" first, else the
        first TCP one (never Bluetooth's loopback port)."""
        ls = [h for h in (getattr(self.node, "cfg", {}) or {}).get("listen", []) if isinstance(h, dict) and h.get("kind") != "bluetooth"]
        ls.sort(key=lambda h: 0 if h.get("kind") == "internet" else 1)
        if ls:
            host = ls[0].get("host") or "127.0.0.1"
            if host in ("0.0.0.0", "::", ""):
                host = "127.0.0.1"
            return f"{host}:{int(ls[0].get('port', 8481))}"
        return "127.0.0.1:8481"

    @staticmethod
    def _free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    @staticmethod
    def _q(path):
        p = path.replace("\\", "/")
        return f'"{p}"' if " " in p else p

    def _say(self, type_, text):
        ev = getattr(self.node, "event", None)
        if callable(ev):
            try:
                ev(type_, text)
            except Exception:
                pass

    # ---------- for the app ----------
    def state(self):
        proxy = self.socks()
        return {"socks": f"{proxy[0]}:{proxy[1]}" if proxy else None, "available": proxy is not None,
                "own": bool(self.proc and self.proc.poll() is None), "onion": self.onion, "error": None if proxy else self.error,
                "android_orbot": sys.platform == "linux" and bool(os.environ.get("ANDROID_DATA"))}
