"""Surroundings scan: finds other BYTE nodes nearby over every route the owner allowed and connects to the best ones.

- A route ("way") is one of: wifi, lan, bluetooth, sound, radio, esp32, mobile, laser (planned). Only routes in `allowed`
  are scanned or used; rights for a route are asked by the platform when the owner switches it on (Ways to connect).
- Discovery per way is a driver: `LanDriver` (Wi-Fi / LAN: signed UDP beacons and probes, no pairing code needed),
  `BootstrapDriver` (internet seed nodes, cost: mobile data) and `ExternalDriver` (Bluetooth LE, sound, radio, ESP32:
  the platform scans and reports through POST /api/nearby/report).
- Automatic: keeps up to `target` links (best score first: latency, bandwidth, stability, cost; mobile data only as fallback
  while no free route is connected), re-dials the next best one when a link drops, scans again at an interval that gets
  longer when the links are stable and in the background (battery).
- Manual: link/unlink one node; an unlinked node is not dialed again by the automatic for a while.
"""
import json
import math
import os
import socket
import threading
import time

from .crypto import canonical, sha, verify

WAYS = {
    # id: (title, link kind in the mesh, cost 0..1 (0 = free), typical rtt ms, typical kbit, scan interval factor)
    "wifi": ("Wi-Fi", "wifi", 0.0, 8, 50000, 1),
    "lan": ("Cable (LAN)", "wifi", 0.0, 2, 200000, 1),
    "bluetooth": ("Bluetooth", "bluetooth", 0.1, 90, 800, 1),
    "sound": ("Sound", "nearby", 0.1, 400, 1, 3),
    "radio": ("Radio module", "radio", 0.1, 300, 50, 2),
    "esp32": ("ESP32", "radio", 0.1, 120, 200, 2),
    "mobile": ("Mobile data", "internet", 0.8, 80, 20000, 1),
    "sms": ("Text message (SMS)", "sms", 0.9, 30000, 1, 6),   # no internet needed, store and forward, costs per segment
    "laser": ("Laser / light (planned)", "nearby", 0.1, 20, 10000, 2),
    # voice line (docs/PHONE_CALL.md): a few hundred bit/s through a phone call; needs a headset bridge (HFP) on Laptop/PC
    "call": ("Phone call", "call", 0.9, 2000, 1, 6),
}
PORT = 8477                # UDP port of the beacons
TARGET_LINKS = 3
BEACON_EVERY = 12          # seconds, only while the scan is on
FRESH = 40                 # a node not heard for this long is no longer "nearby"
MUTE_AFTER_UNLINK = 600
MB = 1048576
SAVE_USAGE_EVERY = 15      # seconds between writes of the mobile data counter
SOUND_LAST_RESORT_S = 600  # sound searches only when no other way had a link or a find for this long (last way out)
SOUND_QUIET_EVERY = 600    # while a link is open, the sound way (a platform sound modem, if one reports) is scanned at most every 10 min
MOBILE_RELEASE = 20         # seconds a free route must run before mobile data is let go


def net_tag(join_key: bytes) -> str:
    return sha(b"BYTE-near-net", join_key).hex()[:12]


_HOST = {"t": 0.0, "ok": True, "infos": []}
HOST_KEEP_S = 30            # addresses of the own host name, asked again after this
HOST_SLOW_KEEP_S = 600      # the lookup failed or was slow: not asked again for this long


def host_addresses() -> list:
    """getaddrinfo(own host name), cached. Without a name server (the Phone B: «phone_b» is in no hosts file, the DNS sits
    behind a dead route) every lookup hung 5 s, and the status asked it five times: 30 s per /api/status (task cab7)."""
    now = time.time()
    if now - _HOST["t"] < (HOST_KEEP_S if _HOST["ok"] else HOST_SLOW_KEEP_S):
        return _HOST["infos"]
    t0, infos, ok = time.time(), [], True
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None)
    except OSError:
        ok = False
    _HOST.update(t=now, ok=ok and time.time() - t0 < 1, infos=infos)
    return infos


def local_ips() -> list:
    """Own IPv4 addresses: the host name's, the one the default route uses and (0.142) every address an interface
    carries (`_iface_addresses`). A phone alone on USB tethering has no default route at all (its only route is the
    tethering subnet), so the first two found nothing, `LanDriver.present()` was False, the scanner never started (no
    beacon socket) and the phone stayed an island next to its own PC for a whole day (29.12.2026, task 77c5)."""
    ips = set()
    for a in host_addresses():
        if a[0] == socket.AF_INET:
            ips.add(a[4][0])
    # The route trick: a UDP socket pointed at an address tells which own address the system would send from; no packet
    # leaves. Several targets, because each route answers only for its own prefix (a tethering subnet, a private net, the
    # internet). SO_BROADCAST is set first: on the Moto g77 (Android 16, 31.12.2026, task 8d59) the mobile interface
    # carried 10.44.53.106/8, so 10.255.255.255 was that link's own broadcast address and connect() failed with EACCES;
    # with `ip` denied too (below) the phone had no own address at all, the scanner never started and the phone was an
    # island next to the PC's own hotspot for two days.
    for target in ROUTE_PROBES:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            try:
                u.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError:
                pass
            u.connect(target)
            ips.add(u.getsockname()[0])
        except OSError:
            pass
        finally:
            u.close()
    ips.update(_iface_addresses())
    return sorted(i for i in ips if not i.startswith("127.") and not i.startswith("169.254.") and not i.startswith("0."))


# Targets of the route trick in local_ips(): a private /8, /12 and /16 address and one on the internet. connect() on a
# UDP socket sends nothing; it only picks the route and with it the own address.
ROUTE_PROBES = (("10.255.255.255", 1), ("10.254.254.254", 1), ("172.31.254.254", 1), ("192.168.254.254", 1), ("1.1.1.1", 80))


_IFACES = {"t": 0, "map": {}, "ip_dead": False}
SIOCGIFADDR = 0x8915   # Linux: the IPv4 address of a named interface, asked on any UDP socket


def _ioctl_addresses() -> dict:
    """Linux without a usable `ip`: the interface names from if_nameindex (the C library asks netlink without binding a
    socket) and each one's IPv4 address by ioctl SIOCGIFADDR on a UDP socket. Android 11 and newer deny an app the netlink
    bind the `ip` tool needs (SELinux `netlink_route_socket bind`, seen on the Moto g77 with Android 16, 31.12.2026), so
    `ip -o -4 addr` printed nothing there and the phone knew none of its interfaces."""
    m = {}
    try:
        import fcntl   # noqa: PLC0415  Linux only
        import struct   # noqa: PLC0415
        names = [n for _, n in socket.if_nameindex()]
    except (ImportError, OSError, AttributeError):
        return m
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for n in names:
            try:
                r = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", n.encode()[:15]))
                m[socket.inet_ntoa(r[20:24])] = n
            except OSError:   # no IPv4 address on this interface (or not allowed): the next one
                pass
    finally:
        s.close()
    return m


def _iface_addresses() -> dict:
    """Local IPv4 address -> interface name (psutil when there, else `ip -o -4 addr` on Linux, else ioctl SIOCGIFADDR per
    interface, `_ioctl_addresses`). Cached 10 s. `ip` that fails once (exit code, no output) is not spawned again: on
    Android 11+ every try was a denied process and a line in the audit log."""
    if time.time() - _IFACES["t"] < 10:
        return _IFACES["map"]
    m = {}
    try:
        import psutil   # noqa: PLC0415  optional
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET:
                    m[a.address] = name
    except Exception:   # noqa: BLE001
        if os.name != "nt" and not _IFACES.get("ip_dead"):
            try:
                import subprocess   # noqa: PLC0415
                r = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=3)
                for line in (r.stdout or "").splitlines():
                    f = line.split()
                    if len(f) > 3 and f[2] == "inet":
                        m[f[3].split("/")[0]] = f[1]
                if r.returncode != 0 or not m:
                    _IFACES["ip_dead"] = True
            except Exception:   # noqa: BLE001
                _IFACES["ip_dead"] = True
        if not m and os.name != "nt":
            m = _ioctl_addresses()
    _IFACES.update(t=time.time(), map=m)
    return m


# VPN and tunnel interfaces: a link that arrives over one of them travels over the internet (the owner's private device
# net, WireGuard, a VPN), not over a cable. Before 0.86 such a link counted as «cable» and a phone, which has no cable
# switch, refused it at once (21.12.2026: the phone on mobile data reset every link from the laptop over the device net).
TUNNEL_IFACES = ("tun", "tap", "wg", "utun", "ppp", "ipsec", "vpn", "zt", "tailscale", "nordlynx", "proton", "wintun")

# The phone's own cellular data interfaces (Qualcomm rmnet*, MediaTek ccmni*, wwan*, 464xlat clat*): a link over them runs
# over the internet (mobile data). Before this such an address counted as «cable» and the phone beaconed to the mobile
# link's broadcast address (bytes on the data plan, never an answer).
CELL_IFACES = ("rmnet", "ccmni", "wwan", "clat", "pdp")


# Interface names of a Wi-Fi radio: stations (wlan0, wlp3s0, «Wi-Fi»), soft APs (ap0, softap0, swlan0 on MIUI / monitor) and
# Wi-Fi Direct groups (p2p0, p2p-wlan0-0): the own BYTE hotspot of a phone without root is such a group (docs/HOTSPOT.md).
# Before 0.167 only wl*/wlan*/ap* counted and `/sys/class/net/<name>/wireless` is not readable by an Android app, so the
# phone B classed its own group interface p2p0 as cable, had no cable switch on and closed every guest's link without a word
# (listener and scanner dial alike; 31.12.2026, release watch run 19).
AP_IFACES = ("wl", "wi-fi", "wifi", "wlan", "ap", "p2p", "swlan", "softap")


def way_of_ip(local_ip):
    """Which way an own address belongs to: "wifi" or "lan" (the two ways sharing the link kind "wifi"), "internet" for a
    VPN / tunnel interface, None (loopback, unknown). A soft-AP or Wi-Fi Direct group interface is "wifi" (AP_IFACES)."""
    if not local_ip or local_ip.startswith("127."):
        return None
    name = _iface_addresses().get(local_ip)
    if not name:
        return None
    n = name.lower()
    if os.name != "nt" and os.path.isdir(f"/sys/class/net/{name}/wireless"):
        return "wifi"
    if n.startswith(AP_IFACES) or "wireless" in n or "p2p-" in n:
        return "wifi"
    if "bluetooth" in n or n.startswith(("bnep", "pan")):
        return None
    if n.startswith(TUNNEL_IFACES) or "tunnel" in n or "wireguard" in n or "vpn" in n:
        return "internet"
    if n.startswith(CELL_IFACES):   # the phone's own mobile data: the internet way, never a LAN to flood with beacons
        return "internet"
    return "lan"


MOBILE_IFACES = ("rmnet", "wwan", "ppp", "ccmni", "rndis", "usb", "mobil", "cellular", "wwlan")


def uplink_way():
    """Which way this device's own default route (its normal internet) runs over: "wifi", "cable", "mobile" or None.
    No packet is sent: a UDP socket is only pointed at a public address to read the own address the system picks."""
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.connect(("1.1.1.1", 80))
            ip = u.getsockname()[0]
        finally:
            u.close()
    except OSError:
        return None
    name = (_iface_addresses().get(ip) or "").lower()
    if name.startswith(MOBILE_IFACES) or any(m in name for m in ("mobil", "cellular")):
        return "mobile"
    w = way_of_ip(ip)
    return {"wifi": "wifi", "lan": "cable"}.get(w)


def route_local_ip(host, port):
    """The own address the system would send from to reach host:port, or None. No packet leaves the device: a UDP socket is
    only pointed at the address (like uplink_way). Before a fixed address is dialed this tells the way it would run over
    (0.185: a switched-off cable way kept dialing its fixed address every 10 s and only closed the socket after connecting)."""
    try:
        infos = socket.getaddrinfo(str(host), int(port), socket.AF_INET, socket.SOCK_DGRAM)
    except (OSError, UnicodeError, ValueError, TypeError):
        return None
    for info in infos[:1]:
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                u.connect(info[4])
                return u.getsockname()[0]
            finally:
                u.close()
        except OSError:
            return None
    return None


def way_of_sock(sock):
    try:
        return way_of_ip(sock.getsockname()[0])
    except (OSError, AttributeError, IndexError, TypeError):
        return None


def bars(signal: int) -> int:
    return 0 if signal <= 0 else 1 if signal < 30 else 2 if signal < 55 else 3 if signal < 80 else 4


def signal_from_rtt(rtt_ms: float) -> int:
    """Wi-Fi and cable give no signal strength to a normal program; the round trip of the probe stands in for it."""
    return max(5, min(100, round(100 - 22 * math.log10(max(rtt_ms, 1)) * 1.6)))


class Driver:
    id = ""
    present_ = True

    def present(self) -> bool:
        return self.present_

    def state(self) -> str:
        return "ready" if self.present() else "absent"

    def start(self):
        pass

    def stop(self):
        pass

    def announce(self):
        """Tell the surroundings that I am here (only called while the scan is on)."""

    def scan(self) -> list:
        """List of {id?, name, host?, port?, signal, rtt_ms?, kbit?}."""
        return []


class LanDriver(Driver):
    """Wi-Fi / LAN: UDP probe + signed beacon. Only nodes of the same network (join key) answer, nobody has to be paired."""
    id = "wifi"

    def __init__(self, node, port=PORT, extra=()):
        self.node = node
        self.port = port
        self.extra = list(extra)          # more unicast targets (host, port): tests, known addresses
        self.sock = None
        self.seen = {}                    # node id -> candidate
        self.sent = {}                    # nonce -> time
        self.last_reply = {}
        self.lock = threading.Lock()
        self.tag = net_tag(node.join_key)

    def present(self):
        return bool(local_ips()) or bool(self.extra)

    def start(self):
        if self.sock:
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            if os.name != "nt":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", self.port))
        except OSError:
            s.close()
            return
        self.sock = s
        threading.Thread(target=self._recv, daemon=True).start()

    def stop(self):
        s, self.sock = self.sock, None
        if s:
            try:
                s.close()
            except OSError:
                pass

    def _targets(self):
        nb = getattr(self.node, "nearby", None)
        ok = (lambda ip: nb.allows_way_of_ip(ip)) if nb else (lambda ip: True)
        both = not nb or {"wifi", "lan"} <= nb.allowed
        t = [("255.255.255.255", self.port)] if both else []   # only one of Wi-Fi / cable on: only its own networks
        for ip in local_ips():
            # a tunnel / VPN subnet is no LAN: its hub forwards no broadcast, and on mobile data every byte costs (0.142)
            if ok(ip) and way_of_ip(ip) != "internet":
                t.append((ip.rsplit(".", 1)[0] + ".255", self.port))
        return t + self.extra

    def _beacon(self, nonce=None):
        port = next((h["port"] for h in self.node.cfg.get("listen", []) if h.get("kind") in ("wifi", "lan")), None)
        if port is None:
            return None
        b = {"b": "BYTE-near", "k": "beacon", "net": self.tag, "id": self.node.signing_key.id, "name": self.node.name,
             "port": port, "t": int(time.time())}
        if nonce:
            b["re"] = nonce
        b["sig"] = self.node.signing_key.sign(b"BYTE-near|" + canonical(b))
        return json.dumps(b, separators=(",", ":")).encode()

    def _send(self, data, targets):
        s = self.sock
        if not s or not data:
            return
        for t in targets:
            try:
                s.sendto(data, t)
            except OSError:
                pass

    def announce(self):
        self._send(self._beacon(), self._targets())

    def scan(self):
        nonce = os.urandom(4).hex()
        with self.lock:
            self.sent[nonce] = time.time()
            for k in [k for k, t in self.sent.items() if time.time() - t > 30]:
                del self.sent[k]
        self._send(json.dumps({"b": "BYTE-near", "k": "probe", "net": self.tag, "n": nonce}).encode(), self._targets())
        time.sleep(1.2)
        return self.found()

    def found(self):
        t = time.time()
        with self.lock:
            for k in [k for k, c in self.seen.items() if t - c["seen"] > FRESH * 3]:
                del self.seen[k]
            return [dict(c) for c in self.seen.values() if t - c["seen"] <= FRESH]

    def _recv(self):
        while self.sock:
            try:
                data, src = self.sock.recvfrom(2048)
                m = json.loads(data)
            except (OSError, ValueError):
                if not self.sock:
                    return
                continue
            try:
                self._take(m, src)
            except Exception:   # noqa: BLE001  garbage from the network must never stop the listener
                pass

    def _take(self, m, src):
        if m.get("b") != "BYTE-near" or m.get("net") != self.tag or not self.node.nearby.on:
            return
        if not self.node.nearby.allows_kind("wifi"):   # Wi-Fi switched off by the owner: invisible there, no half links
            return
        if m.get("k") == "probe":
            if time.time() - self.last_reply.get(src[0], 0) < 0.4:
                return
            self.last_reply[src[0]] = time.time()
            self._send(self._beacon(m.get("n")), [(src[0], src[1])])
            return
        if m.get("k") != "beacon" or m.get("id") == self.node.signing_key.id:
            return
        sig = m.get("sig", "")
        body = {k: v for k, v in m.items() if k != "sig"}
        if abs(time.time() - int(m.get("t", 0))) > 300 or not verify(m["id"], b"BYTE-near|" + canonical(body), sig):
            return
        rtt = None
        with self.lock:
            t0 = self.sent.get(m.get("re"))
            if t0:
                rtt = round((time.time() - t0) * 1000, 1)
            old = self.seen.get(m["id"], {})
            rtt = rtt if rtt is not None else old.get("rtt_ms")
            self.seen[m["id"]] = {"id": m["id"], "name": str(m.get("name", ""))[:40], "host": src[0], "port": int(m["port"]),
                                  "rtt_ms": rtt, "signal": signal_from_rtt(rtt) if rtt is not None else old.get("signal", 50),
                                  "seen": time.time(), "scanner": True}


class BootstrapDriver(Driver):
    """Internet seed nodes (cfg nearby.bootstrap): the way back when nothing is nearby. Costs mobile data."""
    id = "mobile"

    def __init__(self, node, seeds=None):
        self.node = node
        self.seeds = seeds

    def _list(self):
        return self.seeds if self.seeds is not None else (self.node.cfg.get("nearby", {}).get("bootstrap") or [])

    def present(self):
        return bool(self._list()) and getattr(self.node, "internet_transport", True) is not False

    def scan(self):
        out = []
        if getattr(self.node, "internet_transport", True) is False:   # "Internet as a transport" off: no seed is touched
            return out
        for s in self._list():
            t0 = time.time()
            try:
                socket.create_connection((s["host"], int(s["port"])), timeout=3).close()
            except OSError:
                continue
            rtt = round((time.time() - t0) * 1000, 1)
            out.append({"id": s.get("id"), "name": s.get("name") or s["host"], "host": s["host"], "port": int(s["port"]),
                        "rtt_ms": rtt, "signal": signal_from_rtt(rtt), "seen": time.time()})
        return out


class ExternalDriver(Driver):
    """Routes scanned by the platform (Bluetooth LE on Android, ultrasound, radio or ESP32 module): it reports here."""

    def __init__(self, way):
        self.id = way
        self.present_ = False
        self.status = "absent"          # absent | needs_permission | ready
        self.items = {}

    def present(self):
        return self.present_

    def state(self):
        return self.status if self.present_ else "absent"

    def report(self, present, status, found):
        self.present_ = bool(present)
        self.status = status or ("ready" if present else "absent")
        t = time.time()
        for f in found or []:
            key = f.get("id") or f"{f.get('host')}:{f.get('port')}" or f.get("name")
            self.items[key] = {**f, "seen": t}

    def scan(self):
        t = time.time()
        self.items = {k: v for k, v in self.items.items() if t - v["seen"] <= FRESH * 2}
        return [dict(v) for v in self.items.values() if t - v["seen"] <= FRESH]


def score(way: str, rtt_ms, kbit, stability: float, signal: int) -> float:
    """0..1: latency 40 %, bandwidth 25 %, stability 25 %, signal 10 %; cost is applied by the ranking (mobile data last)."""
    _, _, cost, rtt0, kbit0, _ = WAYS[way]
    rtt = rtt_ms if rtt_ms else rtt0
    kb = kbit if kbit else kbit0
    lat = 1 / (1 + rtt / 60)
    bw = min(1.0, math.log10(max(kb, 1) + 1) / 5)
    return round(0.40 * lat + 0.25 * bw + 0.25 * stability + 0.10 * max(0, min(100, signal)) / 100, 4)


class Nearby:
    def __init__(self, node, drivers=None):
        self.node = node
        self.lock = threading.RLock()
        self.path = os.path.join(node.data_dir, "nearby.json")
        st = {}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    st = json.load(f)
            except (OSError, ValueError):
                st = {}
        cfg = node.cfg.get("nearby", {})
        self.on = bool(st.get("on", cfg.get("on", False)))
        # mobile data is on from the start too: the internet is a full way (owner 21.12.2026 18:35), the monthly limit
        # (mobile_limit_mb) guards the data plan; the owner's switches (set_allowed) always win
        self.allowed = set(st.get("allowed", cfg.get("allowed", ["wifi", "lan", "mobile"])))
        self.owner_set = "allowed" in st   # the owner switched ways himself: his switches also cover the fixed addresses of the config
        self.internet = bool(st.get("internet", True))   # "Internet" switch of the app: links of kind "internet" (seeds, tunnels)
        # Mobile data budget: bytes of links BYTE opened over the way "mobile", per calendar month; limit 0 = no limit
        self.clock = time.time
        self.limit_mb = max(0, int(st.get("mobile_limit_mb", 0) or 0))
        u = st.get("mobile_used") or {}
        self.used_month = u.get("month") or self.month_key()
        self.used_bytes = max(0, int(u.get("bytes", 0) or 0))
        self._meter = {}         # id(link) -> [link, bytes already counted]
        self._usage_saved = 0
        self._was_paused = False
        self.background = False
        self.saver = False       # the app's battery saver (node.set_power, task 5194): rarer beacons and scans, no sound search
        self.target = int(cfg.get("target", TARGET_LINKS))
        self.interval = float(cfg.get("interval", 10))         # active scan interval; background and stable = longer
        self.drivers = drivers if drivers is not None else self._default_drivers(cfg)
        self.table = {}          # key -> entry (see _merge)
        self.mine = {}           # node id -> way id of links this scanner opened
        self.mute = {}           # node id -> until
        self.pin = set()         # manually linked
        self.last_scan = {}      # way -> time
        self.scans = 0
        self.last_scan_time = 0
        self.scanning = False
        self.wake = threading.Event()
        self.started = False

    def _default_drivers(self, cfg):
        d = {"wifi": LanDriver(self.node, int(cfg.get("port", PORT)), [tuple(x) for x in cfg.get("probe", [])]),
             "mobile": BootstrapDriver(self.node)}
        for w in ("bluetooth", "sound", "radio", "esp32", "laser", "call"):
            d[w] = ExternalDriver(w)
        d["call"].status = "needs_bridge"   # present only when a headset bridge reports in (/api/nearby/report way call)
        return d

    def _save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump({"on": self.on, "allowed": sorted(self.allowed), "internet": self.internet, "mobile_limit_mb": self.limit_mb,
                           "mobile_used": {"month": self.used_month, "bytes": self.used_bytes}}, f)
        except OSError:
            pass

    # ---------- control ----------
    def start(self):
        if self.started:
            return
        self.started = True
        threading.Thread(target=self._loop, daemon=True).start()
        self._ble_sync()

    def _ble_sync(self):
        """The Bluetooth LE bridge to BYTE phones (mesh/ble_auto.py) runs exactly while Bluetooth is allowed."""
        if getattr(self.node, "data_dir", None) is None:
            return
        if not hasattr(self, "ble"):
            from mesh.ble_auto import BleAuto
            from mesh.ble_lookup import Lookup
            self.ble = BleAuto(getattr(self.node, "name", "PC"), lambda t: self.node.event("nearby", t), lookup=Lookup(self.node))
        threading.Thread(target=self.ble.sync, args=("bluetooth" in self.allowed and self.started,), daemon=True).start()
        if not hasattr(self, "rfcomm"):   # classic Bluetooth between computers (mesh/bt_rfcomm.py), same switch
            from mesh.bt_rfcomm import Rfcomm
            self.rfcomm = Rfcomm(self.node, lambda t: self.node.event("nearby", t))
        self.rfcomm.sync("bluetooth" in self.allowed and self.started)

    def set_on(self, on: bool):
        with self.lock:
            self.on = bool(on)
            self._save()
        if on:
            self.node.event("nearby", "Surroundings scan on")
            self.wake.set()
        else:
            self.node.event("nearby", "Surroundings scan off")
            for nid in list(self.mine):
                self._drop(nid, "the surroundings scan was switched off")
            with self.lock:
                self.table.clear()
        return self.state()

    def set_allowed(self, ways, limit_mb=None):
        """The owner's switches (Ways to connect). A way switched off is really off at once: its links close (also fixed
        addresses from the config), its scanner stops, what was found over it is forgotten; switched on, it scans again now."""
        with self.lock:
            before = set(self.allowed)
            ways = list(ways)
            self.owner_set = True
            self.internet = "internet" in ways or "mobile" in ways
            # the way «Phone call» has its own switch in the node (cfg phone_way, mesh/phone/way.py): the app's list of
            # device routes can neither switch it on nor off
            self.allowed = {w for w in ways if w in WAYS and w != "call"}
            if getattr(self.node, "cfg", {}).get("phone_way"):
                self.allowed.add("call")
            if limit_mb is not None:
                self.limit_mb = max(0, int(limit_mb))
            self._save()
            off = before - self.allowed
            on = self.allowed - before
            for e in self.table.values():   # found over a way that is off now: not "nearby over it" anymore
                e["ways"] = {w: v for w, v in e["ways"].items() if self._way_allowed(w)}
        closed = self._enforce()
        for w, d in self.drivers.items():
            if not self._way_allowed(w):
                d.stop()
                if isinstance(d, ExternalDriver):
                    d.items = {}
        for w in sorted(off):
            n = sum(1 for k in closed if k == w or (k in self._kinds(w) and k not in WAYS))
            self.node.event("nearby", f"{WAYS[w][0]} switched off" + (f": {n} link{'s' if n != 1 else ''} closed" if n else ""))
        for w in sorted(on):
            self.node.event("nearby", f"{WAYS[w][0]} switched on")
        if "bluetooth" in off | on and self.started:
            self._ble_sync()
        self.wake.set()
        return self.state()

    def _way_allowed(self, w):
        """Is the way (also a found entry's label) allowed? Wi-Fi and cable share one scanner and one link kind."""
        if w in ("wifi", "lan"):
            return bool(self.allowed & {"wifi", "lan"})
        return w in self.allowed

    @staticmethod
    def _kinds(way):
        return {WAYS[way][1]}

    def way_links(self, way):
        """Open links that run over this way (by link kind)."""
        k = WAYS[way][1]
        return [l for l in self._links_total() if l.kind == k and (k != "wifi" or getattr(l, "way", None) in (None, way))]

    def own_hotspot_ip(self):
        """The address of the own open BYTE hotspot (the app's group / soft AP, or the driver's AP), or None."""
        f = getattr(getattr(self.node, "hotspot", None), "own_addr", None)
        try:
            return f() if f else None
        except Exception:   # noqa: BLE001
            return None

    def allows_way_of_ip(self, local_ip):
        """Wi-Fi and cable share the link kind "wifi": the own address of the link tells which one it really runs over.
        A tunnel / VPN address means the internet: the Internet switch (and the node's internet_transport) decide.
        The address of the own open hotspot is always allowed: the owner opened it so that others link here (0.167;
        before, a Wi-Fi Direct group interface named p2p0 counted as cable and the host refused its own guests)."""
        if local_ip and local_ip == self.own_hotspot_ip():
            return True
        w = way_of_ip(local_ip)
        if w == "internet":
            return self.allows_kind("internet")
        return w in self.allowed if w else bool(self.allowed & {"wifi", "lan"})

    def allows_route(self, host, port, kind):
        """May a fixed address of the config be DIALED at all (before any packet)? Only the owner's own switches stop it
        (like allows_fixed). Kind "wifi" is Wi-Fi or cable by the own address the route would use (route_local_ip); an
        unknown route is left to the check after connecting (allows_fixed)."""
        if not self.owner_set:
            return True
        if not self.allows_kind(kind):
            return False
        if kind != "wifi":
            return True
        local = route_local_ip(host, port)
        if not local:
            return True
        if local == self.own_hotspot_ip():
            return True
        return self.allows_way_of_ip(local)

    def allows_fixed(self, sock, kind):
        """Fixed address of the config (node._connect): only the owner's own switches stop it (tests and old setups keep it)."""
        return not self.owner_set or self.allows_sock(sock, kind)

    def allows_sock(self, sock, kind):
        """May a link of this kind over this socket run (kind "wifi": by the interface it really uses)? A socket on the
        address of the own open hotspot always may: the owner opened it so that others link here (0.167)."""
        local = None
        if kind == "wifi":
            try:
                local = sock.getsockname()[0]
            except (OSError, AttributeError, IndexError, TypeError):
                local = None
            if local and local == self.own_hotspot_ip():
                return True
        if not self.allows_kind(kind):
            return False
        if kind != "wifi":
            return True
        return self.allows_way_of_ip(local) if local else True

    def allows_link(self, l):
        if l.kind == "wifi" and not hasattr(l, "way"):
            l.way = way_of_sock(l.sock)   # fixed for the life of the link
            try:
                l.local_ip = l.sock.getsockname()[0]
            except (OSError, AttributeError, IndexError, TypeError):
                l.local_ip = None
        if l.kind == "wifi" and getattr(l, "local_ip", None) and l.local_ip == self.own_hotspot_ip():
            return True   # a guest of the own open hotspot (0.167)
        if l.kind == "wifi" and getattr(l, "way", None):
            return self.allows_kind("internet") if l.way == "internet" else l.way in self.allowed
        return self.allows_kind(l.kind)

    def allows_kind(self, kind):
        """May a link of this kind (wifi, bluetooth, ...) run? Wi-Fi and cable share the kind "wifi"."""
        if kind == "internet" and getattr(self.node, "internet_transport", True) is False:
            return False   # the node setting "Internet as a transport" is off: hard, whatever the way switches say
        if kind == "internet" and self.internet:
            return True
        ways = [w for w, d in WAYS.items() if d[1] == kind]
        return not ways or any(w in self.allowed for w in ways)

    def set_background(self, b):
        self.background = bool(b)
        if not b:
            self.wake.set()
        return self.state()

    def set_saver(self, b):
        """Battery saver on: scans twice as rare, beacons three times as rare, no sound search (task 5194)."""
        self.saver = bool(b)
        if not b:
            self.wake.set()
        return self.state()

    def report(self, way, present, status, found):
        d = self.drivers.get(way)
        if not isinstance(d, ExternalDriver):
            raise ValueError("this route is not scanned by the platform")
        d.report(present, status, found)
        self.wake.set()
        return self.state()

    def link(self, key, on):
        with self.lock:
            e = self.table.get(key) or next((e for e in self.table.values() if e.get("id") == key), None)
        if e is None:
            raise ValueError("unknown node")
        nid = e.get("id")
        if on:
            self.mute.pop(nid or key, None)
            self.pin.add(e["key"])
            self.wake.set()
        else:
            self.pin.discard(e["key"])
            self.mute[nid or key] = time.time() + MUTE_AFTER_UNLINK
            if nid:
                self._drop(nid, "unlinked by the owner")
        return self.state()

    # ---------- mobile data budget ----------
    def month_key(self, t=None):
        return time.strftime("%Y-%m", time.localtime(self.clock() if t is None else t))

    def _roll(self):
        """A new calendar month starts a new count (and lifts a pause)."""
        k = self.month_key()
        if k != self.used_month:
            self.used_month, self.used_bytes = k, 0
            self._save()

    def mobile_paused(self):
        """True when a limit is set and this month's mobile data use has reached it. No limit (0) never blocks."""
        with self.lock:
            self._roll()
            return self.limit_mb > 0 and self.used_bytes >= self.limit_mb * MB

    def paused_until(self):
        """Local date (YYYY-MM-DD) of the first day of next month, when the count starts again."""
        t = time.localtime(self.clock())
        y, m = (t.tm_year + 1, 1) if t.tm_mon == 12 else (t.tm_year, t.tm_mon + 1)
        return f"{y:04d}-{m:02d}-01"

    def count_mobile(self):
        """Add the bytes (sent + received) of our mobile data links since the last call; pause the route at the limit."""
        with self.lock:
            self._roll()
            for nid, way in list(self.mine.items()):
                l = self.node.links.get(nid)
                if way == "mobile" and l is not None and id(l) not in self._meter:
                    self._meter[id(l)] = [l, 0]
            added = 0
            for k, m in list(self._meter.items()):
                total = m[0].bytes_in + m[0].bytes_out
                added += max(0, total - m[1])
                m[1] = total
                if not m[0].open:
                    del self._meter[k]
            if added:
                self.used_bytes += added
            if added and self.clock() - self._usage_saved > SAVE_USAGE_EVERY:
                self._usage_saved = self.clock()
                self._save()
            paused = self.limit_mb > 0 and self.used_bytes >= self.limit_mb * MB
            if paused != self._was_paused:
                self._was_paused = paused
                self._save()
                if paused:
                    self.node.event("nearby", f"Mobile data limit reached ({self.limit_mb} MB): route paused until {self.paused_until()}")
                    self.wake.set()
            return paused

    def mobile_state(self):
        paused = self.mobile_paused()
        return {"limit_mb": self.limit_mb, "used_mb": round(self.used_bytes / MB, 1), "month": self.used_month,
                "paused": paused, "until": self.paused_until() if paused else None}

    def _enforce(self):
        """Close open links (also incoming ones) whose route the owner does not allow; fixed links from the config stay."""
        if self.mobile_paused():
            for nid, way in list(self.mine.items()):
                if way == "mobile":
                    self._drop(nid, "the mobile data limit of this month is reached")
        closed = []
        fixed = set() if self.owner_set else {f"{v['host']}:{v['port']}" for v in self.node.cfg.get("connect", [])}
        for l in self._links_total():   # fixed addresses too once the owner switched: his switch wins (node._connect does not redial)
            if not self.allows_link(l) and l.address not in fixed:
                w = getattr(l, "way", None) or l.kind
                self._drop(l.id, f"the way {WAYS.get(w, (w,))[0] if w in WAYS else w} is switched off on this device")
                closed.append(w)
        return closed

    def _drop(self, nid, reason=None):
        """Close the link to this node. `reason` is logged by the reader of the link (node._read_loop: «connection to X
        lost: <reason>»): before 0.176 a link closed by a switch, the data limit or the owner's unlink ended without a
        word, and the PC log of 31.12.2026 showed «connected to …» three times in a row with no end in between (task b5a3)."""
        self.count_mobile()
        self.mine.pop(nid, None)
        l = self.node.links.get(nid)
        if l and l.open:
            if reason and not getattr(l, "close_reason", None):
                l.close_reason = reason
            l.close()

    # ---------- scanning ----------
    def _active_ways(self):
        a = set(self.allowed)
        if self.mobile_paused():
            a.discard("mobile")
        if a & {"wifi", "lan"}:
            a |= {"wifi"}
        # Sound is loud or at least disturbing: while a link already exists no sound search, at most a rare one
        if "sound" in a and self._links_total() and time.time() - self.last_scan.get("sound", 0) < SOUND_QUIET_EVERY:
            a.discard("sound")
        # Sound only as the last way out (owner 15.12.2026 11:15: the Phone A tried sound while Wi-Fi, hotspot and
        # Bluetooth were there, its links just kept breaking): no sound search while another way had a link or found a
        # BYTE device in the last SOUND_LAST_RESORT_S
        if "sound" in a and time.time() - self._other_way_t() < SOUND_LAST_RESORT_S:
            a.discard("sound")
        if "sound" in a and self.saver:   # battery saver (task 5194): the sound way (microphone + speaker) rests
            a.discard("sound")
        return [w for w in self.drivers if w in a and self.drivers[w].present()]

    def _other_way_t(self):
        """Last time a way other than sound had an open link or found a BYTE device."""
        t = self.__dict__.setdefault("_other_t", time.time())   # from the start: sound waits for the other ways first
        if any(l.kind != WAYS["sound"][1] for l in self._links_total()):
            t = self._other_t = time.time()
        return t

    def scan_now(self):
        """One round over all allowed ways (also called by the loop)."""
        self.scanning = True
        try:
            found = {}
            threads = []

            def one(w):
                d = self.drivers[w]
                try:
                    d.start()
                    d.announce()
                    found[w] = d.scan()
                except Exception as e:   # noqa: BLE001
                    self.node.event("error", f"scan over {w} failed: {e}")
                    found[w] = []
            ways = self._active_ways()
            for w in ways:
                t = threading.Thread(target=one, args=(w,), daemon=True)
                t.start()
                threads.append(t)
                self.last_scan[w] = time.time()
            for t in threads:
                t.join(15)
            if any(items for w, items in found.items() if w != "sound"):
                self._other_t = time.time()
            self._merge(found)
            self.scans += 1
            self.last_scan_time = time.time()
        finally:
            self.scanning = False

    def _way_label(self, w):
        if w == "wifi" and "wifi" not in self.allowed and "lan" in self.allowed:
            return "lan"
        return w

    def _merge(self, found):
        t = time.time()
        with self.lock:
            for e in self.table.values():
                gone = set(found) | {self._way_label(w) for w in found}
                e["ways"] = {w: v for w, v in e["ways"].items() if w not in gone}   # refreshed ways start empty
            for w, items in found.items():
                label = self._way_label(w)
                for c in items:
                    nid = c.get("id")
                    if nid == self.node.signing_key.id:
                        continue
                    key = nid or f"{c.get('host')}:{c.get('port')}"
                    e = self.table.setdefault(key, {"key": key, "id": nid, "name": c.get("name") or "BYTE node", "ways": {},
                                                    "first": t, "attempts": 0, "fails": 0, "last_fail": 0, "last_ok": 0,
                                                    "wfail": {}, "wretry": {}})
                    if nid and not e["id"]:
                        e["id"] = nid
                    if c.get("name"):
                        e["name"] = c["name"]
                    e["ways"][label] = {"host": c.get("host"), "port": c.get("port"), "signal": int(c.get("signal", 50)),
                                        "rtt_ms": c.get("rtt_ms"), "kbit": c.get("kbit"), "seen": c.get("seen", t),
                                        "scanner": bool(c.get("scanner"))}
                    e["seen"] = t
            # entries from the bootstrap seed without id get an id after the first link: join them
            for k in [k for k, e in self.table.items() if not e["ways"] and k not in self.node.links
                      and t - e.get("seen", 0) > FRESH * 3]:
                del self.table[k]

    # ---------- choosing ----------
    def _stability(self, e, way=None):
        a, f = e["attempts"], e["fails"]
        s = (a - f + 1) / (a + 2)
        w = e.get("wfail", {}).get(way)
        if w and time.time() - w[1] < 300:
            s *= 0.5 ** min(w[0], 3)
        return s

    def _best_way(self, e):
        """The best usable way of one node: (score, way, entry of the way). Only allowed ways."""
        best = None
        for w, v in e["ways"].items():
            if w not in self.allowed and not (w == "wifi" and "lan" in self.allowed):
                continue
            if w == "mobile" and self.mobile_paused():
                continue
            if not v.get("host") or not v.get("port"):
                continue
            if time.time() - v["seen"] > FRESH * 2 or time.time() < e.get("wretry", {}).get(w, 0):
                continue
            s = score(w, v.get("rtt_ms"), v.get("kbit"), self._stability(e, w), v.get("signal", 50))
            if best is None or s > best[0]:
                best = (s, w, v)
        return best

    def ranking(self):
        """Candidates in dialing order: free ways first by score, mobile data after them."""
        out = []
        for e in list(self.table.values()):
            b = self._best_way(e)
            if b:
                out.append((WAYS[b[1]][2] >= 0.5, -b[0], e, b))
        out.sort(key=lambda x: (x[0], x[1]))
        return [(e, b) for _, _, e, b in out]

    def _linked(self, e):
        return bool(e["id"] and e["id"] in self.node.links and self.node.links[e["id"]].open)

    def _dial(self, e, b):
        s, way, v = b
        e["attempts"] += 1
        c = None
        try:
            c = socket.create_connection((v["host"], int(v["port"])), timeout=6)
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            self._failed(e, way, min(60, 4 * 2 ** min(e["wfail"].get(way, (0,))[0], 4)))
            return False
        if not self.allows_sock(c, WAYS[way][1]):   # e.g. cable on, Wi-Fi off, and this address is only reachable over Wi-Fi
            c.close()
            self._failed(e, way, 60)
            return False
        before = set(self.node.links)
        self.node._new_link(c, True, WAYS[way][1], f"{v['host']}:{v['port']}")
        new = [i for i in self.node.links if i not in before]
        if new or (e["id"] and e["id"] in self.node.links):
            nid = new[0] if new else e["id"]
            e["id"] = e["id"] or nid
            e["last_ok"] = time.time()
            e["fails"] = 0
            e["wfail"].pop(way, None)
            self.mine[nid] = way
            if e["key"] != nid:   # an entry found by address gets its id
                with self.lock:
                    self.table.pop(e["key"], None)
                    self.pin = {nid if p == e["key"] else p for p in self.pin}
                    e["key"] = nid
                    self.table[nid] = e
            e["name"] = self.node.links[nid].peer["name"]
            return True
        self._failed(e, way, 15)
        return False

    def _failed(self, e, way, wait_s):
        e["fails"] += 1
        e["last_fail"] = time.time()
        n = e["wfail"].get(way, (0, 0))[0] + 1
        e["wfail"][way] = (n, time.time())
        e["wretry"][way] = time.time() + wait_s

    def connect_tick(self):
        """One automatic step: forget dead links, fill up to `target`, release mobile data when a free route runs."""
        if not self.on:
            return
        for nid in list(self.mine):
            l = self.node.links.get(nid)
            if not l or not l.open:
                way = self.mine.pop(nid)
                self.node.event("nearby", f"Link over {WAYS[way][0]} lost, looking for the next best one")
        self._enforce()
        rank = self.ranking()
        open_links = self._links_total()
        free = [l for l in open_links if self.mine.get(l.id) != "mobile"]
        if free:   # mobile data is only the fallback: let it go as soon as a free route has run for a while
            for l in open_links:
                if self.mine.get(l.id) == "mobile" and time.time() - l.since > MOBILE_RELEASE:
                    self._drop(l.id, "mobile data let go: a free way carries the links now")
        have = len(self._links_total())
        for e, b in rank:
            if have >= self.target and e["key"] not in self.pin:
                break
            if self._linked(e) or e["key"] in self.mute or (e["id"] and e["id"] in self.mute):
                continue
            if b[1] == "mobile" and e["key"] not in self.pin and any(l for l in self._links_total() if self.mine.get(l.id) != "mobile"):
                continue
            if e["id"] and b[2].get("scanner") and self.node.signing_key.id > e["id"]                     and time.time() - e["first"] < 4:
                continue    # both see each other: the lower id dials first, the other one waits a moment
            if self._dial(e, b):
                self.node.event("nearby", f"Connected to {e['name']} over {WAYS[b[1]][0]}", neighbor=e["name"])
                have += 1
        for k in [k for k, t in self.mute.items() if t < time.time()]:
            del self.mute[k]

    def _links_total(self):
        return [l for l in list(self.node.links.values()) if l.open]

    def _interval(self):
        base = self.interval
        stable = len(self._links_total()) >= self.target
        if self.background:
            base *= 6
        if self.saver:
            base *= 2
        if stable:
            base *= 3
        if time.time() - getattr(self, "turned_on", 0) < 60:
            base = min(base, 10)
        return base

    def _loop(self):
        beacon_t = 0
        while self.node.running:
            try:
                self.count_mobile()
                if self.on:
                    if not getattr(self, "_was_on", False):
                        self.turned_on = time.time()
                    self._was_on = True
                    t = time.time()
                    if t - self.last_scan_time >= self._interval() or self.wake.is_set():
                        self.wake.clear()
                        self.scan_now()
                    elif t - beacon_t > BEACON_EVERY * (6 if self.background else 1) * (3 if self.saver else 1):
                        beacon_t = t
                        for w in self._active_ways():
                            self.drivers[w].announce()
                    self.connect_tick()
                else:
                    self._was_on = False
                    for d in self.drivers.values():
                        d.stop()
            except Exception as e:   # noqa: BLE001
                self.node.event("error", f"surroundings scan: {e}")
            self.wake.wait(2)
            if not self.on:
                self.wake.clear()

    # ---------- display ----------
    def state(self):
        t = time.time()
        with self.lock:
            nodes = []
            for e in self.table.values():
                links = self.node.links
                l = links.get(e["id"]) if e["id"] else None
                linked = bool(l and l.open)
                ways = [{"way": w, "title": WAYS[w][0], "signal": v["signal"], "bars": bars(v["signal"]),
                         "rtt_ms": v.get("rtt_ms"), "kbit": v.get("kbit")}
                        for w, v in e["ways"].items() if t - v["seen"] <= FRESH * 2]
                gone = getattr(self.node, "last_seen", {}).get(e["id"]) if e["id"] and not linked else None
                if not ways and not linked and not gone:
                    continue
                ways.sort(key=lambda x: -x["signal"])
                b = self._best_way(e)
                cur = (self.mine.get(e["id"]) or (b[1] if b else None)) if linked else (b[1] if b else None)
                prim = next((w for w in ways if w["way"] == cur), ways[0] if ways else None)
                nodes.append({"key": e["key"], "id": e["id"], "name": e["name"], "connected": linked,
                              "way": prim["way"] if prim else None, "way_title": prim["title"] if prim else None,
                              "signal": prim["signal"] if prim else 0, "bars": prim["bars"] if prim else 0,
                              "ways": ways, "rtt_ms": (l.rtt_ms if linked and l.rtt_ms else (prim or {}).get("rtt_ms")),
                              "kbit": (l.kbit if linked and l.kbit else (prim or {}).get("kbit")),
                              "since": int(t - l.since) if linked else None,
                              "via": l.kind if linked else None,   # the way it is reachable over right now (link kind)
                              "last_seen": round(t - l.last_rx, 1) if linked else (int(t - gone["t"]) if gone else None),
                              "cost": "mobile data" if cur == "mobile" else "free",
                              "score": b[0] if b else None, "pinned": e["key"] in self.pin,
                              "auto": bool(e["id"] and e["id"] in self.mine), "muted": e["key"] in self.mute})
            nodes.sort(key=lambda n: (not n["connected"], -(n["score"] or 0)))
        ways = []
        for w, d in self.drivers.items():
            n = len(self.way_links(w)) if w in WAYS else 0
            allowed = w in self.allowed
            # the real state of the way, never a remembered one: off (owner) / connected (open links now) / driver state
            ways.append({"id": w, "title": WAYS[w][0], "allowed": allowed, "present": d.present(), "state": d.state(),
                         "status": "off" if not allowed else "connected" if n else d.state(), "links": n,
                         "planned": w == "laser"})
        hint = None
        if self.on and not nodes:
            hint = "Nobody nearby yet." + (" Switch on Bluetooth or another route in Ways to connect."
                                           if len(self.allowed) <= 2 else "")
        ble = self.ble.state() if hasattr(self, "ble") else None
        for w in ways:   # Bluetooth: the LE bridge to phones is part of the way (the RFCOMM driver alone says "absent")
            if w["id"] == "bluetooth" and ble and w["allowed"]:
                w["line"], w["line_state"] = ble["line"], ble["line_state"]
                if ble["running"]:
                    w["present"] = True
                    if ble["line_state"] == "on" and w["status"] != "connected":
                        w["status"] = "connected"
        return {"on": self.on, "scanning": self.scanning, "background": self.background, "saver": self.saver, "target": self.target, "ble": ble,
                "scans": self.scans, "last_scan": int(t - self.last_scan_time) if self.last_scan_time else None,
                "next_scan": max(0, int(self.interval and self._interval() - (t - self.last_scan_time))),
                "ways": ways, "nodes": nodes, "links": len(self._links_total()),
                "empty": hint, "bootstrap": bool(self.drivers["mobile"].present()),
                "bootstrap_allowed": "mobile" in self.allowed, "mobile": self.mobile_state(),
                "rfcomm": self.rfcomm.state() if hasattr(self, "rfcomm") else None}
