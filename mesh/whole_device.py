"""Whole device over BYTE: the internet of the whole system comes over the BYTE network from a gateway (docs/WHOLE-DEVICE.md).

Off by default, set per device. When on, a virtual network adapter (Windows: Wintun, Linux: tun) takes every connection
of the system; tun2proxy turns them into TCP streams to a SOCKS5 entry of this node on 127.0.0.1, and each stream goes
as onion requests over the same routes, prices and invoices as the browser's internet exit to a gateway that opens the
real connection on its side. Own internet is never used while it is on: DNS goes over TCP through the tunnel as well,
other UDP (QUIC, ...) is not carried (apps fall back to TCP), and if the gateway is gone, traffic stops instead of leaking.

Three parts:
- StreamExit (gateway side): kind "tcp" requests -> real TCP connections to public addresses only (the SSRF guard of the
  internet exit), at most MAX_STREAMS per requesting link, idle streams closed after IDLE_S.
- Socks (this device): SOCKS5 CONNECT on 127.0.0.1 only; UDP ASSOCIATE and BIND are refused.
- WholeDevice (the switch): picks the gateway, runs the SOCKS entry, asks the privileged helper (tools/whole_device) to
  bring the adapter up or down and keeps a lease: if this node stops renewing it (app closed, crash) the helper restores
  the normal network by itself within LEASE_S. Right after switching on, the app has CONFIRM_S to confirm («Keep»);
  otherwise the helper switches back on its own (like a display resolution dialog).

Stream protocol (inside the onion request {"kind": "tcp", ...}, reply content = bytes from the target):
  op "open"  host, port              -> head {"sid"}
  op "io"    sid, up (base64), off (upstream offset), fin, wait_ms
                                     -> head {"off": downstream offset of the content, "eof": target closed + drained}
  op "close" sid
"""
import base64
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

from . import internet_exit

MAX_STREAMS = 64          # open streams per requesting link at a gateway
IDLE_S = 120              # a stream without any request for this long is closed at the gateway
DOWN_BUFFER = 2 * 1024 * 1024   # gateway reads ahead at most this much per stream (TCP back pressure beyond)
DOWN_MAX = 512 * 1024     # bytes per reply
UP_MAX = 48 * 1024        # bytes per request (base64 in the onion layer)
POLL_WAIT_MS = 2000       # long poll at the gateway when there is nothing to send
BLOCKED_PORTS = {25}      # mail relaying from a gateway's address
CONFIRM_S = 60            # after switching on: confirm within this time or it switches back by itself
LEASE_S = 15              # the helper switches back when the node stops renewing for this long
LEASE_EVERY_S = 3
REQ_TIMEOUT_S = 20


class StreamError(Exception):
    pass


# ---------------------------------------------------------------- gateway side

class _Stream:
    def __init__(self, sock, owner):
        self.sock, self.owner = sock, owner
        self.buf = bytearray()
        self.off = 0              # downstream offset of buf[0]
        self.eof = False
        self.up_next = 0          # next upstream offset to write
        self.up_wait = {}         # out-of-order upstream chunks
        self.cv = threading.Condition()
        self.last = time.time()
        self.bytes_up = self.bytes_down = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            while True:
                with self.cv:
                    while len(self.buf) >= DOWN_BUFFER and not self.eof:
                        self.cv.wait(1)
                    if self.eof:
                        return
                d = self.sock.recv(65536)
                with self.cv:
                    if not d:
                        self.eof = True
                    else:
                        self.buf += d
                        self.bytes_down += len(d)
                    self.cv.notify_all()
                if not d:
                    return
        except OSError:
            with self.cv:
                self.eof = True
                self.cv.notify_all()

    def write(self, off, data, fin):
        with self.cv:
            if off < self.up_next:            # repeated chunk: already written
                return
            self.up_wait[off] = (data, fin)
            while self.up_next in self.up_wait:
                d, f = self.up_wait.pop(self.up_next)
                if d:
                    self.sock.sendall(d)
                    self.bytes_up += len(d)
                self.up_next += len(d)
                if f:
                    try:
                        self.sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

    def take(self, wait_s):
        with self.cv:
            end = time.time() + wait_s
            while not self.buf and not self.eof and time.time() < end:
                self.cv.wait(end - time.time())
            out = bytes(self.buf[:DOWN_MAX])
            off = self.off
            del self.buf[:len(out)]
            self.off += len(out)
            self.cv.notify_all()
            return off, out, self.eof and not self.buf

    def close(self):
        with self.cv:
            self.eof = True
            self.cv.notify_all()
        try:
            self.sock.close()
        except OSError:
            pass


class StreamExit:
    """The gateway's side: real TCP connections on behalf of BYTE users (only public addresses)."""

    def __init__(self, node=None, connect=None):
        self.node = node
        self.connect = connect or self._connect
        self.streams = {}
        self.lock = threading.Lock()
        self.opened = 0
        threading.Thread(target=self._sweep, daemon=True).start()

    def _connect(self, host, port):
        """Public addresses only (the internet exit's guard: every resolved address checked, connected to the checked
        IP). cfg exit.bind_device (Linux): the gateway shares exactly this uplink (e.g. "wlan0" when its default route
        points at a cable that carries no internet)."""
        dev = ((self.node.cfg.get("exit") or {}).get("bind_device") if self.node else None)
        if not dev or not hasattr(socket, "SO_BINDTODEVICE"):
            return internet_exit._connect_public((host, port), timeout=15)
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        bad = [i[4][0] for i in infos if not internet_exit.public_ip(i[4][0])]
        if not infos or bad:
            raise internet_exit.BlockedAddress(f"{host} is not a public internet address: blocked")
        err = None
        for family, type_, proto, _, sa in infos:
            s = socket.socket(family, type_, proto)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, str(dev).encode())
                s.settimeout(15)
                s.connect(sa)
                return s
            except OSError as e:
                err = e
                s.close()
        raise err or OSError(f"cannot connect to {host}")

    def _sweep(self):
        while True:
            time.sleep(10)
            t = time.time()
            with self.lock:
                old = [k for k, s in self.streams.items() if t - s.last > IDLE_S]
                gone = [self.streams.pop(k) for k in old]
            for s in gone:
                s.close()

    def handle(self, a, owner):
        """a = the request dict, owner = id of the link it came over. Returns (head, content)."""
        op = a.get("op")
        if op == "open":
            host, port = str(a.get("host", ""))[:255], int(a.get("port", 0))
            if not host or not 0 < port < 65536:
                raise StreamError("bad target")
            if port in BLOCKED_PORTS:
                raise StreamError(f"port {port} is not carried by this gateway")
            with self.lock:
                if sum(1 for s in self.streams.values() if s.owner == owner) >= MAX_STREAMS:
                    raise StreamError("too many open streams from this link")
            sock = self.connect(host, port)
            sock.settimeout(None)
            sid = os.urandom(8).hex()
            with self.lock:
                self.streams[sid] = _Stream(sock, owner)
                self.opened += 1
            return {"sid": sid}, b""
        sid = str(a.get("sid", ""))
        with self.lock:
            s = self.streams.get(sid)
        if s is None or s.owner != owner:
            raise StreamError("stream unknown or closed")
        s.last = time.time()
        if op == "close":
            with self.lock:
                self.streams.pop(sid, None)
            s.close()
            return {"closed": True}, b""
        if op != "io":
            raise StreamError("unknown stream operation")
        up = base64.b64decode(a.get("up") or "")
        if len(up) > UP_MAX:
            raise StreamError("upstream chunk too large")
        if up or a.get("fin"):
            s.write(int(a.get("off", 0)), up, bool(a.get("fin")))
        wait = 0 if up else min(int(a.get("wait_ms", 0)), POLL_WAIT_MS) / 1000
        off, down, eof = s.take(wait)
        if eof:
            with self.lock:
                self.streams.pop(sid, None)
            s.close()
        return {"off": off, "eof": eof}, down

    def close_all(self):
        """"Share internet" off: every open stream of other devices ends at once (no byte more from or to the internet)."""
        with self.lock:
            gone = list(self.streams.values())
            self.streams.clear()
        for s in gone:
            s.close()
        return len(gone)

    def state(self):
        with self.lock:
            return {"open": len(self.streams), "opened": self.opened,
                    "users": len({s.owner for s in self.streams.values()})}


# ---------------------------------------------------------------- this device: SOCKS5 entry

def _recv_exact(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise ConnectionError("closed during the SOCKS greeting")
        b += d
    return b


def socks_greeting(c):
    """Reads a SOCKS5 CONNECT request. Returns (host, port) or None after refusing it."""
    ver, n = _recv_exact(c, 2)
    if ver != 5:
        return None
    methods = _recv_exact(c, n)
    if 0 not in methods:
        c.sendall(b"\x05\xff")
        return None
    c.sendall(b"\x05\x00")
    ver, cmd, _, atyp = _recv_exact(c, 4)
    if atyp == 1:
        host = socket.inet_ntoa(_recv_exact(c, 4))
    elif atyp == 3:
        host = _recv_exact(c, _recv_exact(c, 1)[0]).decode("ascii", "replace")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, _recv_exact(c, 16))
    else:
        c.sendall(b"\x05\x08\x00\x01" + b"\0" * 6)
        return None
    port = struct.unpack(">H", _recv_exact(c, 2))[0]
    if cmd != 1:   # only CONNECT: UDP ASSOCIATE / BIND are not carried (no UDP leak, no listening on the gateway)
        c.sendall(b"\x05\x07\x00\x01" + b"\0" * 6)
        return None
    return host, port


class Socks:
    def __init__(self, opener):
        self.opener = opener   # (host, port) -> ClientStream, raises on failure
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(128)
        self.port = self.srv.getsockname()[1]
        self.running = True
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self.running:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            t = socks_greeting(c)
            if t is None:
                c.close()
                return
            try:
                st = self.opener(*t)
            except Exception:   # noqa: BLE001 (gateway refused or not reachable: "host unreachable")
                c.sendall(b"\x05\x04\x00\x01" + b"\0" * 6)
                c.close()
                return
            c.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
            st.pump(c)
        except Exception:   # noqa: BLE001 (a broken greeting or stream ends only this connection)
            try:
                c.close()
            except OSError:
                pass

    def stop(self):
        self.running = False
        try:
            self.srv.close()
        except OSError:
            pass


class ClientStream:
    """One TCP connection of this device, carried over BYTE. call(request_dict) -> (head, content) does one onion
    request to the gateway; upstream and a long poll run side by side, the downstream is put in order by offset."""

    def __init__(self, call, sid, meter):
        self.call, self.sid, self.meter = call, sid, meter
        self.down = {}
        self.down_next = 0
        self.lock = threading.Lock()
        self.done = threading.Event()

    def _deliver(self, c, head, data):
        if not head.get("ok", True):
            raise StreamError(head.get("text", "gateway error"))
        with self.lock:
            if data:
                self.down[int(head["off"])] = data
                self.meter(0, len(data))
            while self.down_next in self.down:
                d = self.down.pop(self.down_next)
                c.sendall(d)
                self.down_next += len(d)
            if head.get("eof") and not self.down:
                self.done.set()

    def pump(self, c):
        def up():
            off = 0
            try:
                while not self.done.is_set():
                    d = c.recv(UP_MAX)
                    h, data = self.call({"kind": "tcp", "op": "io", "sid": self.sid, "off": off,
                                         "up": base64.b64encode(d).decode(), "fin": not d})
                    off += len(d)
                    self.meter(len(d), 0)
                    self._deliver(c, h, data)
                    if not d:
                        return
            except Exception:   # noqa: BLE001
                self.done.set()

        threading.Thread(target=up, daemon=True).start()
        try:
            while not self.done.is_set():
                h, data = self.call({"kind": "tcp", "op": "io", "sid": self.sid, "wait_ms": POLL_WAIT_MS})
                self._deliver(c, h, data)
        except Exception:   # noqa: BLE001
            pass
        finally:
            self.done.set()
            try:
                self.call({"kind": "tcp", "op": "close", "sid": self.sid})
            except Exception:   # noqa: BLE001
                pass
            try:
                c.close()
            except OSError:
                pass


# ---------------------------------------------------------------- the privileged helper (adapter, routes, DNS)

def spool_dir():
    if sys.platform == "win32":
        return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "BYTE-VPN")
    return "/var/lib/byte-vpn"


class Helper:
    """Talks to the helper through its spool folder: req/<op>.json written by this node, state.json written by the
    helper (only it may write there). Windows: scheduled task \\BYTE\\VPN-Helper (installed once, one UAC);
    Linux: sudo -n for the installed helper (one sudoers line, set up once)."""

    def __init__(self, folder=None, start=None):
        self.folder = folder or spool_dir()
        self._start = start

    def installed(self):
        return os.path.isdir(os.path.join(self.folder, "req"))

    def _write(self, name, obj):
        p = os.path.join(self.folder, "req", name + ".json")
        tmp = f"{p}.{os.getpid()}-{threading.get_ident()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        for i in range(10):   # Windows: the helper may be reading the old file right now
            try:
                os.replace(tmp, p)
                return
            except PermissionError:
                time.sleep(0.05 * (i + 1))
        os.remove(tmp)
        raise PermissionError(f"cannot write {p}")

    def state(self):
        try:
            with open(os.path.join(self.folder, "state.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"phase": "off"}

    def lease(self):
        self._write("lease", {"t": time.time()})

    def on(self, port, bypass, confirm_s):
        for n in ("off", "confirm"):
            try:
                os.remove(os.path.join(self.folder, "req", n + ".json"))
            except OSError:
                pass
        self.lease()
        self._write("on", {"port": port, "bypass": bypass, "confirm_s": confirm_s, "lease_s": LEASE_S,
                           "t": time.time()})
        self.start()

    def confirm(self):
        self._write("confirm", {"t": time.time()})

    def off(self):
        self._write("off", {"t": time.time()})

    def start(self):
        if self._start:
            return self._start()
        if sys.platform == "win32":
            r = subprocess.run(["schtasks", "/run", "/tn", r"\BYTE\VPN-Helper"], capture_output=True, text=True,
                               creationflags=0x08000000)
        else:
            r = subprocess.run(["sudo", "-n", "/usr/local/lib/byte-vpn/byte-vpn-helper"], capture_output=True,
                               text=True)
        if r.returncode != 0:
            raise StreamError("helper could not be started: " + (r.stderr or r.stdout).strip()[:200])


# ---------------------------------------------------------------- Android: the app is the helper

class AppHelper:
    """Android: the BYTE app's VpnService is the helper (the node runs beside it, e.g. in Termux, and cannot open an
    adapter itself). The node only keeps the wish here; the app reads it from GET /api/whole_device («helper_wish»),
    brings its VpnService up or down and reports back with POST /api/whole_device {"helper": {...}}. If the app stops
    reporting for LEASE_S, the node counts the adapter as gone; if the node stops answering, the app's VpnService
    closes by itself (the same lease, seen from the other side)."""

    def __init__(self):
        self.wish = None          # {"on": bool, "port", "bypass", "confirm_s", "t"}
        self.reported = {"phase": "off"}
        self.reported_t = 0.0
        self.confirmed = False

    def installed(self):
        return True               # the permission prompt of Android comes with the first switch-on

    def state(self):
        if self.reported.get("phase") != "off" and time.time() - self.reported_t > LEASE_S:
            return {"phase": "off", "reason": "the app stopped reporting (closed or crashed)", "t": time.time()}
        return dict(self.reported, t=self.reported_t)

    def report(self, d):
        self.reported = {k: d[k] for k in ("phase", "reason", "adapter", "error") if k in d and isinstance(d[k], (str, type(None)))}
        self.reported_t = time.time()

    def lease(self):
        pass

    def on(self, port, bypass, confirm_s):
        self.confirmed = False
        self.wish = {"on": True, "port": port, "bypass": bypass, "confirm_s": confirm_s, "t": time.time()}

    def confirm(self):
        self.confirmed = True
        if self.wish:
            self.wish["confirm_s"] = 0

    def off(self):
        self.wish = {"on": False, "t": time.time()}


# ---------------------------------------------------------------- the switch

MODES = ("app", "whole", "auto")   # Internet only in BYTE | Whole device | Automatic
FAST_KBIT = 2000                   # Automatic: a way this fast (or faster) carries the whole device
SLOW_KINDS = {"call", "radio", "nearby", "satellite", "sound", "ultrasound", "sms"}   # always slow, whatever it measures
AUTO_EVERY_S = 5
AUTO_STEADY = 2                    # Automatic switches only after the same verdict this many times in a row


class WholeDevice:
    """The device's setting «Internet over BYTE»: one switch (use it at all: yes/no) and one slider with three
    positions. Kept per device in the node's config ("internet_via_byte"), off = «Internet only in BYTE»."""

    def __init__(self, node, helper=None):
        self.node = node
        self.helper = helper or (AppHelper() if node.cfg.get("platform") == "android" else Helper())
        self.lock = threading.Lock()
        self.on = False
        self.socks = None
        self.route = None
        self.since = None
        self.confirm_until = None
        self.bytes_up = self.bytes_down = self.cost = self.streams = self.failed = 0
        self.error = None
        self.reason = None
        self.why = None
        self._verdict = (None, 0)
        self._ticking = False
        self._tried = False

    # -- the setting
    def pref(self):
        c = self.node.cfg.get("internet_via_byte") or {}
        mode = c.get("mode") if c.get("mode") in MODES else "app"
        return {"use": c.get("use", True) is not False, "mode": mode}

    def set_pref(self, use=None, mode=None):
        p = self.pref()
        if use is not None:
            p["use"] = bool(use)
        if mode is not None:
            if mode not in MODES:
                raise StreamError(f"unknown position {mode!r}")
            p["mode"] = mode
        self.node.cfg["internet_via_byte"] = p
        self.node.save_config()
        self._verdict = (None, 0)
        self.apply(manual=mode == "whole")
        self.start_ticker()
        return self.state()

    def start_ticker(self):
        if self._ticking:
            return
        self._ticking = True

        def tick():
            while self.node.running:
                time.sleep(AUTO_EVERY_S)
                try:
                    self.apply()
                except Exception as e:   # noqa: BLE001
                    self.error = str(e)[:200]
        threading.Thread(target=tick, daemon=True).start()

    def judge(self, route=None):
        """Automatic: (whole device yes/no, why). Fast = every leg of the way to the gateway measures FAST_KBIT or more
        and none is a slow kind (sound, phone line, radio ...); Bluetooth counts by what it measures."""
        try:
            route = route or self._choose()
        except StreamError as e:
            return False, f"no gateway in reach ({e})"
        kinds = [k for k in route.get("kinds") or [] if k]
        slow = sorted(set(kinds) & SLOW_KINDS)
        kbit = route.get("kbit") or 0
        way = " + ".join(kinds) or "?"
        if slow:
            return False, f"slow way to {route['gateway_name']} ({way}): internet stays in BYTE"
        if kbit < FAST_KBIT:
            return False, f"slow way to {route['gateway_name']} ({way}, {kbit / 1000:.1f} Mbit/s): internet stays in BYTE"
        return True, f"fast way to {route['gateway_name']} ({way}, {kbit / 1000:.0f} Mbit/s): the whole device"

    def apply(self, manual=False):
        """Brings the adapter in line with the setting. manual: the user just chose «Whole device» (confirm window)."""
        p = self.pref()
        if not p["use"]:
            self.why = "Internet over BYTE is switched off on this device"
            if self.on:
                self.stop("internet over BYTE switched off")
            return
        if p["mode"] == "app":
            self.why = "only the BYTE app goes online through a BYTE gateway, the rest of the device uses its own internet"   # the words of the Home card («BYTE app only»), no «position «…»» (task 4c8f, P16/M16)
            if self.on:
                self.stop("set to «BYTE app only»")
            return
        if p["mode"] == "whole":
            self.why = "position «Whole device»"
            if not self.on and (manual or not self._tried):   # chosen now, or kept from before a restart
                self._tried = True
                self.start(confirm=True)
            elif not self.on and self.error and "gateway" in self.error.lower():
                self.start(confirm=False)   # it was on and lost its gateway: retry, no new confirm window
            return
        want, why = self.judge()
        last, n = self._verdict
        n = n + 1 if last == want else 1
        self._verdict = (want, n)
        self.why = "Automatic: " + why
        if n < AUTO_STEADY:
            return
        if want and not self.on:
            self.start(confirm=False)
        elif not want and self.on:
            self.stop("Automatic: " + why)

    # -- gateway choice and requests
    def _choose(self):
        if not self.pref()["use"]:
            raise StreamError("Internet over BYTE is switched off on this device")
        r = self.node.routes_for("browse", {"type": "web"}, 64 * 1024)
        if not r.get("chosen"):
            raise StreamError(r.get("note") or "No gateway in reach: nobody shares an internet right now")
        w = r["chosen"]
        # what the gateway itself gets, in units like the browser (node.browse): the route's rate minus each relay's rate.
        # Before, the price in BYTE (about 1.01, a float) minus the relays' unit prices: the promise came out about 100 times
        # too low and every gateway that is not free answered «Promise below my exit price» (task 0f63, 1.1.2027)
        from . import route_selection
        dest_price = w["rate"] - sum(route_selection.relay_rates({**getattr(self.node, "known_offers", {}), **self.node.topo},
                                                                 self.node.signing_key.id, w["hops"]))
        gw = w["hops"][-1]
        return {"hops": list(w["hops"]), "dest_price": dest_price, "price_per_byte": w["price_per_byte"],
                "gateway": gw, "gateway_name": self.node.name_of(gw), "names": w.get("names"),
                "kinds": w.get("kinds"), "kbit": w.get("bottleneck_kbit")}

    def _call(self, route, req, max_reply):
        head, content, stat = self.node.request(route["hops"], route["dest_price"], req, max_reply,
                                                time_limit=REQ_TIMEOUT_S)
        with self.lock:
            self.cost += stat.get("cost", 0)
        if not head.get("ok"):
            raise StreamError(head.get("text", "gateway error"))
        return head, content

    def _meter(self, up, down):
        with self.lock:
            self.bytes_up += up
            self.bytes_down += down

    def _open(self, host, port):
        route = self.route
        if route is None or route["gateway"] not in self.node.topo:
            try:
                route = self.route = self._choose()
            except StreamError as e:
                self.error = f"no gateway: {e}"
                raise
        try:
            head, _ = self._call(route, {"kind": "tcp", "op": "open", "host": host, "port": port}, 4096)
        except Exception as e:   # noqa: BLE001
            with self.lock:
                self.failed += 1
            if "not connected" in str(e) or "no reply" in str(e):
                self.route = None   # next connection picks a gateway again
            raise
        with self.lock:
            self.streams += 1
            self.error = None
        return ClientStream(lambda q: self._call(route, q, DOWN_MAX + 4096), head["sid"], self._meter)

    # -- switching
    def _bypass(self):
        """Addresses of this node's own BYTE links: they keep their way (a link over the internet would otherwise run
        into its own tunnel). Links over the local network keep their way anyway (more specific routes)."""
        out = []
        for l in list(self.node.links.values()):
            try:
                ip = l.sock.getpeername()[0]
            except (OSError, AttributeError):
                continue
            try:
                a = ipaddress.ip_address(ip.split("%")[0])
            except ValueError:
                continue
            if not a.is_loopback and str(a) not in out:
                out.append(str(a))
        return out + [b for b in self.node.cfg.get("whole_device_keep", []) if b not in out]   # test hook only

    def set(self, on):
        """Old interface ({"on": bool}): on = position «Whole device», off = «Internet only in BYTE»."""
        return self.set_pref(mode="whole" if on else "app")

    def start(self, confirm=True):
        with self.lock:
            if self.on:
                return self.state()
        if not self.helper.installed():
            self.error = "The network adapter helper is not set up on this device yet (one-time setup)"
            raise StreamError(self.error)
        try:
            route = self._choose()
        except StreamError as e:
            self.error = f"no gateway: {e}"
            raise
        self.route = route
        self.socks = Socks(self._open)
        self.bytes_up = self.bytes_down = self.cost = self.streams = self.failed = 0
        self.error = self.reason = None
        self.on = True
        self.since = time.time()
        confirm_s = CONFIRM_S if confirm else 0
        self.confirm_until = time.time() + confirm_s if confirm_s else None
        threading.Thread(target=self._lease_loop, daemon=True).start()
        self.helper.on(self.socks.port, self._bypass(), confirm_s)
        self.node.event("whole_device", f"Whole device over BYTE: on, gateway {route['gateway_name']}, "
                        f"price {route['price_per_byte']} per byte"
                        + (f" (confirm within {CONFIRM_S} s)" if confirm_s else ""))
        return self.state()

    def confirm(self):
        if self.on:
            self.helper.confirm()
            self.confirm_until = None
        return self.state()

    def stop(self, reason):
        was = self.on
        self.on = False
        self.reason = reason
        try:
            self.helper.off()
        except OSError as e:
            self.error = f"helper: {e}"
        t = time.time() + 15
        while was and time.time() < t and self.helper.state().get("phase") not in ("off", None):
            time.sleep(0.2)
        if self.socks:
            self.socks.stop()
            self.socks = None
        if was:
            self.node.event("whole_device", f"Whole device over BYTE: off ({reason}), normal network back")
        return self.state()

    def _lease_loop(self):
        while self.on:
            try:
                self.helper.lease()
            except OSError:
                pass
            h = self.helper.state()
            if h.get("phase") == "off" and h.get("t", 0) > self.since + 1 and time.time() - self.since > 3:
                # the helper switched back by itself (not confirmed, tunnel ended, node lease, could not start)
                self.on = False
                if isinstance(self.helper, AppHelper):   # else a restarted app would act on the old «on» wish again
                    self.helper.off()                     # (Phone C 12.12. 00:15: wish stayed on after «not confirmed»)
                self.reason = h.get("reason") or "helper switched off"
                if h.get("error"):
                    self.error = h["error"]
                if self.socks:
                    self.socks.stop()
                    self.socks = None
                if self.reason.startswith("not confirmed") and self.pref()["mode"] == "whole":
                    p = self.pref()
                    p["mode"] = "app"   # like a display dialog: not confirmed = back to the previous position
                    self.node.cfg["internet_via_byte"] = p
                    self.node.save_config()
                self.node.event("whole_device", f"Whole device over BYTE: off ({self.reason}), normal network back")
                return
            time.sleep(LEASE_EVERY_S if not isinstance(self.helper, AppHelper) else 1)

    def state(self):
        h = self.helper.state() if self.helper.installed() else {"phase": "off"}
        r = self.route or {}
        p = self.pref()
        left = max(0, round(self.confirm_until - time.time())) if self.on and self.confirm_until else None
        effective = "none" if not p["use"] else ("whole" if self.on else "app")
        out = {"supported": sys.platform in ("win32", "linux") or isinstance(self.helper, AppHelper),
               "installed": self.helper.installed(), "use": p["use"], "mode": p["mode"], "effective": effective,
               "why": self.why or ("Internet over BYTE is switched off on this device" if not p["use"] else
                                   "position «Internet only in BYTE»"),
               "on": self.on, "phase": h.get("phase", "off") if self.on else "off",
               "confirm_left_s": left, "gateway": r.get("gateway_name") if self.on else None,
               "gateway_node": r.get("gateway") if self.on else None, "route": r.get("names") if self.on else None,
               "way": r.get("kinds") if self.on else None, "kbit": r.get("kbit") if self.on else None,
               "price_per_byte": r.get("price_per_byte") if self.on else None,
               "since_s": round(time.time() - self.since) if self.on and self.since else None,
               "bytes_up": self.bytes_up, "bytes_down": self.bytes_down, "cost": self.cost,
               "streams": self.streams, "failed": self.failed, "error": self.error or h.get("error"),
               "reason": self.reason, "adapter": h.get("adapter")}
        if isinstance(self.helper, AppHelper):
            out["helper_wish"] = self.helper.wish
        return out
