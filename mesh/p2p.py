"""Internet as a way between own devices: a direct peer-to-peer link over UDP, through home routers and mobile NATs
(owner 12.12.2026: "Internet as a further transport path ... peer-to-peer, without our own central server, for now only
between my own devices").

How two own devices find each other:
- Every node keeps ONE UDP socket (data_dir/p2p.json "port"), so the address its router or the mobile network gives it to
  the outside stays the same for every partner (endpoint-independent mapping).
- Own devices tell each other their addresses over any BYTE link they already share (Wi-Fi, Bluetooth, cable ...), in the
  free control channel ("p2p_sync", only to members of the own-device group, docs/INTERNET-P2P.md). With that a device
  that is reachable (public IPv4/IPv6, a port forward) is dialed directly later, without anything else.
- Behind a mobile or home NAT nobody can know its own outside address. Then a meeting point helps: a tiny UDP service
  (mesh/meet.py) that tells a device the address it came from and introduces the members of the same group to each
  other. It only ever sees addresses, never data, runs on the owner's own infrastructure only (cfg
  internet_p2p.meet), answers nothing but well-formed requests with an allowed group tag and is listed nowhere.
- Both sides then send small signed "hello" packets to each other at the same time; each packet opens the way out in its
  own NAT, so the other side's packets come in (UDP hole punching). Once a hello came through, the link handshake of
  BYTE (mesh/link.py, encrypted, signed) runs on a reliable stream over the same UDP socket (UdpStream) and the link has
  kind "internet": the switch "Internet as a transport" closes it, the route prices are the same as on every way.

Meeting points everywhere (owner 15.12.2026 13:34, task d4bd: "if a device has any internet, BYTE uses it to
connect and relay"; no server of ours, nothing run publicly):
- Every node answers meeting-point registrations on its own internet socket (mesh/meet.Meet inside the node, cfg
  internet_p2p.meet_serve, default on). A node whose connection is reachable from outside (public IPv4/IPv6 or a port
  forward, `reach`) tells this to its direct neighbours ("p2p_meet") and its own devices ("p2p_sync"), so devices learn
  meeting points by themselves; they register at up to MEET_USE of them at once and move on when one stops answering.
  Signalling at a meeting point is free of charge, always (free control channel, docs/LAYERS.md).
- With two or more meeting points a node also learns how its NAT behaves (`nat`): "open" (no NAT), "easy" (same outside
  port toward everybody: punching works), "hard" (a new port per destination, like a mobile carrier's CGNAT: punching
  cannot work when the other side is hard too).
- Relay when punching fails: a node keeps a BYTE link to up to RELAY_LINKS meeting-point nodes ("open hello", the BYTE
  handshake proves who it is), so two devices that cannot reach each other directly still meet through that node with
  the normal routing and the normal relay price (which can be 0). Own devices on the same LAN or private net also try
  their local addresses first (host candidates, own devices only).

Only own devices: a hello carries an HMAC with the group secret (data_dir/p2p.json "secret", handed only to verified
members of the own-device group); a stranger's packet is dropped without an answer, and a stream is opened only to an
address that sent a valid hello. Nothing here relays data for anyone: no gateway, no tunnel, no server in the middle.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import random
import socket
import struct
import threading
import time

from . import meet as meetmod
from .keystore import write_private

MAGIC_PEER = b"BYTP"
MAGIC_MEET = b"BYTM"
CHUNK = 1100               # payload per data packet: fits the 1400 MTU of mobile networks with room for headers
WINDOW = 96                # packets in flight per stream
RTO_MIN, RTO_MAX = 0.15, 3.0
HELLO_FAST_S = 1.0         # hello every second while a fresh address is tried ...
HELLO_SLOW_S = 15.0        # ... and every 15 s after FAST_FOR seconds without an answer
FAST_FOR = 45
MEET_EVERY_S = 20          # registration at the meeting point (also keeps the NAT mapping alive)
PEER_FRESH_S = 7 * 86400   # addresses of own devices are tried this long after they were learned
MAX_EPS = 10
MEET_USE = 4               # meeting points registered at, at once
MEET_LEARNED_MAX = 12      # meeting points remembered (from neighbours and own devices)
MEET_DEAD_S = 70           # no answer for this long after a registration: try the next meeting point
RELAY_LINKS = 2            # BYTE links kept to meeting-point nodes, so a relay is there when punching fails


def _now():
    return time.time()


def public(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return a.is_global and not (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"))


def usable(ip):
    """An address worth trying between own devices: public ones and private LAN/VPN ones, never loopback/link-local."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def ep_text(addr):
    h, p = addr[0], addr[1]
    return f"[{h}]:{p}" if ":" in h else f"{h}:{p}"


def ep_parse(text):
    try:
        h, _, p = str(text).rpartition(":")
        h = h.strip("[]")
        ipaddress.ip_address(h)
        return h, int(p)
    except (ValueError, TypeError):
        return None


def local_addresses():
    """Addresses of this device without asking anybody: the source address the system would use toward a public
    address (no packet is sent) for IPv4 and IPv6. Behind a NAT the IPv4 one is private and of no use outside."""
    out = []
    for fam, probe in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            try:
                s.connect(probe)
                out.append(s.getsockname()[0])
            finally:
                s.close()
        except OSError:
            pass
    from .nearby import host_addresses   # noqa: PLC0415  cached: the lookup hangs 5 s without a name server (task cab7)
    for info in host_addresses():   # the other interfaces (second Wi-Fi, LAN, VPN): host candidates for own devices on the same network
        ip = info[4][0]
        if ip not in out and usable(ip):
            out.append(ip)
    return out


class UdpStream:
    """A reliable, ordered byte stream to one address over the shared UDP socket, shaped like a socket so that
    mesh.link.handshake and Link run on it unchanged (like mesh.phone.stream.PhoneSocket for a phone call).
    Data packets: MAGIC_PEER "D" sid(4) seq(4) bytes; acks: "A" sid(4) next(4) bitmap(4) of the 32 after next."""

    def __init__(self, mgr, addr, sid):
        self.mgr, self.addr, self.sid = mgr, addr, sid
        self.cv = threading.Condition()
        self.out = {}            # seq -> [bytes, last_sent, tries]
        self.next_seq = 0
        self.base = 0            # lowest seq not yet acked
        self.queue = bytearray()  # written, not yet cut into packets (window full)
        self.rx = {}
        self.rx_next = 0
        self.inbuf = bytearray()
        self.closed = False
        self.timeout = None
        self.srtt = 0.3
        self.bytes_in = self.bytes_out = 0
        self.last_rx = _now()

    # -- socket surface
    def settimeout(self, t):
        self.timeout = t

    def setsockopt(self, *a):
        pass

    def getpeername(self):
        return self.addr

    def getsockname(self):
        return ("0.0.0.0", self.mgr.port)

    def fileno(self):
        return -1

    def sendall(self, data):
        with self.cv:
            if self.closed:
                raise BrokenPipeError("internet link closed")
            self.queue += data
            self.bytes_out += len(data)
            self._pump()
        while True:    # like a socket: block while too much is waiting (the link writes frame by frame)
            with self.cv:
                if self.closed:
                    raise BrokenPipeError("internet link closed")
                if len(self.queue) < CHUNK * WINDOW:
                    return
                self.cv.wait(0.5)

    def recv(self, n):
        end = None if self.timeout is None else _now() + self.timeout
        with self.cv:
            while not self.inbuf:
                if self.closed:
                    return b""
                left = None if end is None else end - _now()
                if left is not None and left <= 0:
                    raise socket.timeout("timed out")
                self.cv.wait(1.0 if left is None else min(left, 1.0))
            out = bytes(self.inbuf[:n])
            del self.inbuf[:n]
            return out

    def shutdown(self, how=None):
        self.close()

    def close(self):
        with self.cv:
            if self.closed:
                return
            self.closed = True
            self.cv.notify_all()
        self.mgr._send(MAGIC_PEER + b"F" + struct.pack(">I", self.sid), self.addr)
        self.mgr._drop_stream(self)

    # -- packets
    def _pump(self):
        """Cut waiting bytes into packets while the window has room, send them (lock held)."""
        while self.queue and self.next_seq - self.base < WINDOW:
            part = bytes(self.queue[:CHUNK])
            del self.queue[:CHUNK]
            seq = self.next_seq
            self.next_seq += 1
            self.out[seq] = [part, _now(), 1]
            self.mgr._send(MAGIC_PEER + b"D" + struct.pack(">II", self.sid, seq) + part, self.addr)

    def _rto(self):
        return min(RTO_MAX, max(RTO_MIN, self.srtt * 2.5 + 0.05))

    def tick(self):
        """Send again what was not acked in time (called by the manager every 50 ms)."""
        with self.cv:
            if self.closed:
                return
            t, rto = _now(), self._rto()
            again = 0
            for seq in sorted(self.out)[:WINDOW]:
                e = self.out[seq]
                if t - e[1] >= rto * min(4, e[2]):
                    e[1], e[2] = t, e[2] + 1
                    self.mgr._send(MAGIC_PEER + b"D" + struct.pack(">II", self.sid, seq) + e[0], self.addr)
                    again += 1
                    if again >= 16:
                        break

    def on_data(self, seq, part):
        with self.cv:
            self.last_rx = _now()
            if seq >= self.rx_next and seq not in self.rx and seq < self.rx_next + 4 * WINDOW:
                self.rx[seq] = part
            while self.rx_next in self.rx:
                p = self.rx.pop(self.rx_next)
                self.inbuf += p
                self.bytes_in += len(p)
                self.rx_next += 1
            bits = 0
            for k in range(32):
                if self.rx_next + 1 + k in self.rx:
                    bits |= 1 << k
            self.cv.notify_all()
            ack = MAGIC_PEER + b"A" + struct.pack(">III", self.sid, self.rx_next, bits)
        self.mgr._send(ack, self.addr)

    def on_ack(self, nxt, bits):
        with self.cv:
            self.last_rx = _now()
            t = _now()
            for seq in [s for s in self.out if s < nxt or (nxt < s <= nxt + 32 and (bits >> (s - nxt - 1)) & 1)]:
                e = self.out.pop(seq)
                if e[2] == 1:
                    self.srtt = 0.875 * self.srtt + 0.125 * (t - e[1])
            self.base = min(self.out) if self.out else self.next_seq
            self._pump()
            self.cv.notify_all()


class P2P:
    """The internet way of one node (see module text). State in data_dir/p2p.json: port, secret, peers (own devices)."""

    def __init__(self, node, cfg=None):
        self.node = node
        self.cfg = cfg if cfg is not None else (node.cfg.get("internet_p2p") or {})
        self.path = os.path.join(node.data_dir, "p2p.json")
        self.lock = threading.RLock()
        st = {}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    st = json.load(f)
            except (OSError, ValueError):
                st = {}
        self.port = int(self.cfg.get("port") or st.get("port") or random.randint(20000, 60000))
        self.secret = self.cfg.get("secret") or st.get("secret")
        self.secret_t = float(st.get("secret_t") or 0)
        self.gen = int(st.get("gen") or 0)     # +1 at every rotation (a device left the group): the higher one wins
        self.peers = st.get("peers") or {}      # device id -> {"name", "eps": [text], "t"}
        self.meets = [m for m in (ep_parse(x) for x in (self.cfg.get("meet") or [])) if m]   # configured, always used
        self.learned_meets = {k: v for k, v in (st.get("meets") or {}).items() if ep_parse(k)}   # ep -> {"t", "node"}
        self.serve = self.cfg.get("meet_serve", True) is not False
        self.reach_cfg = [x for x in (self.cfg.get("reach") or []) if ep_parse(x)]   # port forwards set by the owner
        self.meet_srv = meetmod.Meet(None)   # the meeting point inside this node (answers anybody's group, free)
        self.meet_nodes = {}     # meeting point text -> node id it named in its answer
        self.meet_tried = {}     # meeting point text -> time of my first registration without an answer yet
        self.allow_private = bool(self.cfg.get("allow_private"))   # tests on one machine (127.0.0.1)
        self.sock = None
        self.streams = {}        # (addr, sid) -> UdpStream
        self.valid = {}          # addr -> (device id, time of the last valid hello)
        self.nonces = {}         # nonce -> time: every hello counts once
        self.closed_sids = {}    # (addr, stream id) -> time it ended: late packets do not open a new stream
        self.tries = {}          # device id -> {"since", "last", "eps"}
        self.reflexive = {}      # meeting point text -> my address as it saw me
        self.meet_seen = {}      # meeting point text -> time of its last answer
        self.stats = {"hello_out": 0, "hello_in": 0, "refused": 0, "links": 0, "meet_out": 0, "meet_in": 0, "data_in": 0,
                      "meet_served": 0, "relay_links": 0}
        self.last_error = ""
        self.running = False

    # ---------- switch and state
    @property
    def on(self):
        return self.cfg.get("on", True) is not False and self.node.internet_transport and self._way_allowed()

    def _way_allowed(self):
        nb = getattr(self.node, "nearby", None)
        return not (nb and nb.owner_set and not nb.allows_kind("internet"))

    def save(self):
        with self.lock:
            d = {"port": self.port, "secret": self.secret, "secret_t": self.secret_t, "gen": self.gen, "peers": self.peers,
                 "meets": self.learned_meets}
            # under the lock: two threads saving at once collided on Windows (WinError 32); the file holds the group secret,
            # so only the owner may read it (0600, task dc24); a virus scanner or reader holding it a moment is retried
            try:
                write_private(self.path, json.dumps(d))
            except PermissionError:
                pass

    def ensure_secret(self):
        """The group secret: made by the first own device that has a group, then handed to the others (p2p_sync)."""
        with self.lock:
            if not self.secret:
                self.secret, self.secret_t = os.urandom(32).hex(), _now()
                self.save()
            return self.secret

    def rotate(self):
        """A device was removed from the group: a new secret, so it can neither punch nor be introduced any more."""
        with self.lock:
            if not self.secret:
                return False
            self.secret, self.secret_t, self.gen = os.urandom(32).hex(), _now(), self.gen + 1
            self.save()
            return True

    def tag(self):
        return hmac.new(bytes.fromhex(self.secret), b"BYTE-meet-tag", hashlib.sha256).hexdigest()[:32] if self.secret else ""

    def _mac(self, *parts):
        m = hmac.new(bytes.fromhex(self.secret), b"BYTE-p2p", hashlib.sha256)
        for p in parts:
            m.update(b"|" + str(p).encode())
        return m.hexdigest()[:32]

    def endpoints(self):
        """My addresses that are worth trying from outside: public local addresses and what the meeting points saw."""
        eps = []
        local = local_addresses()
        for ip in local:
            if public(ip) or self.allow_private:
                eps.append(ep_text((ip, self.port)))
        for v in list(self.reflexive.values()) + self.reach_cfg:
            if v not in eps:
                eps.append(v)
        for ip in local:   # host candidates last: an own device on the same LAN / private net reaches these
            e = ep_text((ip, self.port))
            if usable(ip) and not public(ip) and e not in eps:
                eps.append(e)
        return eps[:MAX_EPS]

    def reach(self):
        """My addresses that others can reach without me sending first: a public local address (no NAT) or a port
        forward the owner set. Only then this node is worth announcing as a meeting point."""
        if not self.serve:
            return []
        out = [ep_text((ip, self.port)) for ip in local_addresses() if public(ip)]
        return (out + [x for x in self.reach_cfg if x not in out])[:MAX_EPS]

    def nat(self):
        """How my NAT behaves, from what the meeting points saw: open / easy / hard / unknown."""
        if self.reach():
            return "open"
        seen = {}
        for m, you in list(self.reflexive.items()):
            mp, yp = ep_parse(m), ep_parse(you)
            if mp and yp and _now() - self.meet_seen.get(m, 0) < 3 * MEET_EVERY_S:
                seen[mp] = yp
        if len(seen) < 2:
            return "unknown"
        return "easy" if len({p for _h, p in seen.values()}) == 1 else "hard"

    def learn_meet(self, eps, node_id=""):
        """A reachable node told me where it is (p2p_meet from a neighbour, reach in p2p_sync): a meeting point."""
        changed = False
        with self.lock:
            for e in (eps or [])[:MAX_EPS]:
                a = ep_parse(e) if isinstance(e, str) else None
                if not (a and (public(a[0]) or self.allow_private)):
                    continue
                old = self.learned_meets.get(e)
                self.learned_meets[e] = {"t": _now(), "node": str(node_id or (old or {}).get("node", ""))[:64]}
                changed |= old is None
            if len(self.learned_meets) > MEET_LEARNED_MAX:
                for k in sorted(self.learned_meets, key=lambda k: self.learned_meets[k]["t"])[:-MEET_LEARNED_MAX]:
                    del self.learned_meets[k]
        if changed:
            self.save()
        return changed

    def meet_points(self):
        """Meeting points to register at now: the configured ones, then learned ones that answer, then untried ones;
        one that stopped answering goes to the back, so no single device is needed."""
        mine = set(self.reach()) | {ep_text((ip, self.port)) for ip in local_addresses()}
        t = _now()

        def rank(e):
            ok = t - self.meet_seen.get(e, 0) < 3 * MEET_EVERY_S
            dead = not ok and t - self.meet_tried.get(e, t) > MEET_DEAD_S
            return (0 if ok else 2 if dead else 1, -self.learned_meets[e]["t"])
        out = list(self.meets)
        for e in sorted((e for e in list(self.learned_meets) if e not in mine), key=rank):
            if len(out) >= max(MEET_USE, len(self.meets)):
                break
            a = ep_parse(e)
            if a and a not in out:
                out.append(a)
        return out

    def state(self):
        with self.lock:
            linked = {l.id for l in self.node.internet_links()} if hasattr(self.node, "internet_links") else set()
            peers = []
            for pid, p in self.peers.items():
                tr = self.tries.get(pid, {})
                peers.append({"id": pid[:16], "name": p.get("name", ""), "eps": p.get("eps", [])[:MAX_EPS],
                              "learned": int(p.get("t", 0)), "linked": pid in linked,
                              "trying_since": int(tr.get("since", 0)) or None})
            return {"on": self.on, "port": self.port, "group": bool(self.secret), "endpoints": self.endpoints(),
                    "meet": [ep_text(m) for m in self.meet_points()], "meet_ok": {k: int(v) for k, v in self.meet_seen.items()},
                    "reach": self.reach(), "nat": self.nat(), "serving": self.serve,
                    "peers": peers, "stats": dict(self.stats), "error": self.last_error}

    # ---------- start / stop
    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._loop, daemon=True, name="p2p").start()

    def stop(self):
        self.running = False
        self._close_socket()

    def _open_socket(self):
        if self.sock is not None:
            return True
        try:
            s, self.fam = self.make_socket(self.port)
        except OSError as e:
            self.last_error = f"UDP port {self.port}: {e}"
            return False
        self.sock = s
        threading.Thread(target=self._rx_loop, args=(s,), daemon=True, name="p2p-rx").start()
        self.save()
        return True

    @staticmethod
    def make_socket(port):
        """One UDP socket for IPv4 and IPv6 where the system allows it (tests put a simulated NAT here)."""
        err = None
        for fam, host in ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0")):
            s = None
            try:
                s = socket.socket(fam, socket.SOCK_DGRAM)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind((host, port))
                s.settimeout(0.05)
                return s, fam
            except OSError as e:
                err = e
                if s is not None:      # a socket whose bind failed is closed here, not by the garbage collector
                    s.close()
        raise err

    def _close_socket(self):
        s, self.sock = self.sock, None
        for st in list(self.streams.values()):
            st.close()
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def _send(self, data, addr):
        s = self.sock
        if s is None:
            return
        try:
            if self.fam == socket.AF_INET6 and ":" not in addr[0]:
                addr = ("::ffff:" + addr[0], addr[1])
            s.sendto(data, addr)
        except OSError as e:
            self.last_error = f"send to {ep_text(addr)}: {e}"

    @staticmethod
    def _plain(addr):
        h = addr[0]
        if h.startswith("::ffff:"):
            h = h[7:]
        return (h, addr[1])

    # ---------- the loop: meeting points, hellos, retransmissions
    def _loop(self):
        last_meet = 0.0
        last_hello = {}
        while self.running:
            if not self.on:
                if self.sock is not None:
                    self._close_socket()   # switched off: not one packet more, every internet stream is closed
                time.sleep(0.5)
                continue
            if not self._open_socket():
                time.sleep(5)
                continue
            t = _now()
            if self.secret and t - last_meet > MEET_EVERY_S:
                last_meet = t
                for m in self.meet_points():
                    self._meet_register(m)
                self._keep_relay_links()
            for pid in list(self.peers):
                if self._linked(pid) or not self.secret:
                    self.tries.pop(pid, None)
                    continue
                tr = self.tries.setdefault(pid, {"since": t})
                every = HELLO_FAST_S if t - tr["since"] < FAST_FOR else HELLO_SLOW_S
                if t - last_hello.get(pid, 0) >= every:
                    last_hello[pid] = t
                    self._hello_all(pid)
            for st in list(self.streams.values()):
                st.tick()
            time.sleep(0.05)

    def _linked(self, pid):
        l = self.node.links.get(pid)
        return bool(l and l.open)

    def _peer_eps(self, pid):
        p = self.peers.get(pid) or {}
        if _now() - p.get("t", 0) > PEER_FRESH_S:
            return []
        out = []
        for e in p.get("eps", [])[:MAX_EPS]:
            a = ep_parse(e)
            if a and (usable(a[0]) or self.allow_private):   # own device: public, LAN and private-net addresses
                out.append(a)
        return out

    def _hello(self, addr, kind=b"H"):
        n = os.urandom(6).hex()
        t = int(_now())
        me = self.node.signing_key.id
        body = {"id": me, "n": n, "t": t, "mac": self._mac(kind.decode(), me, n, t)}
        self.stats["hello_out"] += 1
        self._send(MAGIC_PEER + kind + json.dumps(body).encode(), addr)

    def _hello_all(self, pid):
        for a in self._peer_eps(pid):
            self._hello(a)

    def _open_hello(self, addr, kind=b"O"):
        """Hello to a meeting-point node (anybody's): no group secret; the BYTE handshake then proves who answers."""
        me = self.node.signing_key.id
        self.stats["hello_out"] += 1
        self._send(MAGIC_PEER + kind + json.dumps({"id": me, "n": os.urandom(6).hex(), "t": int(_now())}).encode(), addr)

    def _keep_relay_links(self):
        """Keep a BYTE link to up to RELAY_LINKS meeting-point nodes that answered: when two devices cannot punch
        through (both behind a hard NAT), the data goes through such a node, at its relay price, like any route."""
        if not self.peers:
            return
        t = _now()
        live = [(m, n) for m, n in list(self.meet_nodes.items())
                if n and n != self.node.signing_key.id and t - self.meet_seen.get(m, 0) < 3 * MEET_EVERY_S]
        have = sum(1 for _m, n in live if self._linked(n))
        for m, n in live:
            if have >= RELAY_LINKS:
                break
            if self._linked(n):
                continue
            a = ep_parse(m)
            if a:
                self._open_hello(a)
                have += 1

    # ---------- meeting point
    def _meet_register(self, m):
        me = self.node.signing_key.id
        t = int(_now())
        body = {"tag": self.tag(), "id": me, "t": t, "name": self.node.name[:32], "mac": self._mac("M", me, t)}
        self.stats["meet_out"] += 1
        self.meet_tried.setdefault(ep_text(m), _now())
        self._send(MAGIC_MEET + b"R" + json.dumps(body).encode(), m)

    def _meet_answer(self, data, src):
        try:
            d = json.loads(data.decode())
        except (ValueError, UnicodeDecodeError):
            return
        mtext = ep_text(src)
        self.stats["meet_in"] += 1
        self.meet_seen[mtext] = _now()
        self.meet_tried.pop(mtext, None)
        nid = d.get("node")
        if isinstance(nid, str) and len(nid) == 64:
            self.meet_nodes[mtext] = nid
        you = d.get("you")
        if isinstance(you, str) and ep_parse(you):
            self.reflexive[mtext] = you
        changed = False
        for p in d.get("peers", [])[:32]:
            pid, addr, t, mac = p.get("id"), p.get("addr"), p.get("t"), p.get("mac")
            if not (isinstance(pid, str) and len(pid) == 64 and pid != self.node.signing_key.id and ep_parse(addr)):
                continue
            try:
                fresh = abs(_now() - int(t)) <= 180
            except (TypeError, ValueError):
                fresh = False
            if not fresh or not hmac.compare_digest(str(mac), self._mac("M", pid, t)):
                continue   # not signed with our group secret, or an old copy: the meeting point cannot introduce a stranger
            changed |= self.learn(pid, [addr], p.get("name", ""))
        if changed:
            self.save()

    # ---------- learning addresses (from own devices over the mesh, or from a meeting point)
    def learn(self, pid, eps, name=""):
        with self.lock:
            p = self.peers.setdefault(pid, {"name": name, "eps": [], "t": 0})
            new = [e for e in eps if isinstance(e, str) and ep_parse(e) and e not in p["eps"]]
            p["eps"] = (new + p["eps"])[:MAX_EPS]
            p["t"] = _now()
            if name:
                p["name"] = str(name)[:32]
            if new:
                self.tries.pop(pid, None)   # a fresh address: try fast again
            return bool(new)

    def sync_message(self):
        """What an own device tells another own device over an existing link (free control channel)."""
        good = [e for e in list(self.learned_meets) if _now() - self.meet_seen.get(e, 0) < 3 * MEET_EVERY_S]
        return {"type": "p2p_sync", "secret": self.ensure_secret(), "secret_t": self.secret_t, "gen": self.gen,
                "eps": self.endpoints(), "name": self.node.name, "reach": self.reach(), "meets": good[:MAX_EPS]}

    def meet_offer(self):
        """What a reachable node tells every direct neighbour (free control channel): "I am a meeting point here"."""
        r = self.reach()
        return {"type": "p2p_meet", "eps": r} if r and self.on else None

    def on_sync(self, l, header, is_member):
        """p2p_sync from a neighbour: only members of my own-device group are believed."""
        if not is_member:
            return False
        sec, st = header.get("secret"), header.get("secret_t") or 0
        try:
            gen = int(header.get("gen") or 0)
        except (TypeError, ValueError):
            return False
        adopt = False
        with self.lock:
            if isinstance(sec, str) and len(sec) == 64 and sec != self.secret:
                try:
                    bytes.fromhex(sec)
                except ValueError:
                    return False
                # a newer generation (rotation after a removal) wins; two devices that made a secret on their own
                # keep the older one (then the hex order), so all agree
                if (not self.secret or gen > self.gen or
                        (gen == self.gen and (float(st), sec) < (self.secret_t or float("inf"), self.secret))):
                    self.secret, self.secret_t, self.gen, adopt = sec, float(st), gen, True
        self.learn(l.id, header.get("eps") or [], header.get("name", ""))
        self.learn_meet(header.get("reach") or [], l.id)
        self.learn_meet(header.get("meets") or [])
        self.save()
        return adopt

    # ---------- receiving
    def _rx_loop(self, s):
        while self.running and self.sock is s:
            try:
                data, src = s.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                if self.sock is not s:
                    return
                time.sleep(0.05)
                continue
            if not self.on:
                continue
            src = self._plain(src)
            try:
                self._packet(data, src)
            except Exception as e:   # noqa: BLE001
                self.last_error = f"packet from {ep_text(src)}: {e}"

    def _packet(self, data, src):
        if data[:4] == MAGIC_MEET:
            if data[4:5] == b"r":
                if src in self.meets or ep_text(src) in self.learned_meets or ep_text(src) in self.meet_tried:
                    self._meet_answer(data[5:], src)
            elif data[4:5] == b"R" and self.serve:   # I am a meeting point for anybody's devices (free, addresses only)
                for pkt, to in self.meet_srv.handle(data, src, me=self.node.signing_key.id):
                    self._send(pkt, to)
                self.stats["meet_served"] += 1
            return
        if data[:4] != MAGIC_PEER:
            return
        typ = data[4:5]
        if typ in (b"O", b"o"):
            self._on_open_hello(typ, data[5:], src)
            return
        if typ in (b"H", b"h"):
            if self.secret:   # own-device hellos need the group secret; a meeting-point node without one still serves
                self._on_hello(typ, data[5:], src)
            return
        if typ == b"D" and len(data) >= 13:
            sid, seq = struct.unpack(">II", data[5:13])
            st = self.streams.get((src, sid))
            if st is None:
                st = self._incoming_stream(src, sid, seq)
                if st is None:
                    return
            self.stats["data_in"] += 1
            st.on_data(seq, data[13:])
        elif typ == b"A" and len(data) >= 17:
            sid, nxt, bits = struct.unpack(">III", data[5:17])
            st = self.streams.get((src, sid))
            if st:
                st.on_ack(nxt, bits)
        elif typ == b"F" and len(data) >= 9:
            st = self.streams.get((src, struct.unpack(">I", data[5:9])[0]))
            if st:
                with st.cv:
                    st.closed = True
                    st.cv.notify_all()
                self._drop_stream(st)

    def _on_hello(self, typ, raw, src):
        try:
            d = json.loads(raw.decode())
            pid, n, t, mac = d["id"], d["n"], int(d["t"]), d["mac"]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError, OverflowError):   # OverflowError: int(inf) (fuzzing 29.12.2026)
            return
        if (pid == self.node.signing_key.id or abs(_now() - t) > 600
                or not hmac.compare_digest(str(mac), self._mac(typ.decode(), pid, n, t))):
            self.stats["refused"] += 1   # a stranger (no group secret) or an old copy: no answer at all
            return
        if n in self.nonces:
            self.stats["refused"] += 1   # a copy of a hello seen before (replayed from elsewhere)
            return
        self.nonces[n] = _now()
        if len(self.nonces) > 4000:
            for k in [k for k, v in self.nonces.items() if _now() - v > 700]:
                del self.nonces[k]
        self.stats["hello_in"] += 1
        self.valid[src] = (pid, _now())   # the address is learned only after the BYTE handshake proved pid (confirm)
        if typ == b"H":
            self._hello(src, b"h")
        if self._linked(pid) or any(k[0] == src and not s.closed for k, s in list(self.streams.items())):
            return
        if self.node.signing_key.id < pid:   # the smaller id opens the stream and starts the BYTE handshake
            self._open_stream(src, pid)

    def _on_open_hello(self, typ, raw, src):
        """O: a device wants a BYTE link to me as meeting point / relay (only if I serve); o: the node answered."""
        try:
            d = json.loads(raw.decode())
            pid, n, t = str(d["id"]), str(d["n"]), int(d["t"])
        except (ValueError, KeyError, TypeError, UnicodeDecodeError, OverflowError):   # OverflowError: int(inf) (fuzzing 29.12.2026)
            return
        if len(pid) != 64 or pid == self.node.signing_key.id or abs(_now() - t) > 600 or n in self.nonces:
            self.stats["refused"] += 1
            return
        self.nonces[n] = _now()
        if typ == b"O":
            if not self.serve:
                self.stats["refused"] += 1
                return
            self.valid[src] = (pid, _now(), True)
            self._open_hello(src, b"o")
            return
        # the meeting-point node answered: I open the stream (only to a node one of my meeting points named)
        if pid not in self.meet_nodes.values() or self._linked(pid):
            return
        if any(k[0] == src and not s.closed for k, s in list(self.streams.items())):
            return
        self.stats["relay_links"] += 1
        self._open_stream(src, pid, open_=True)

    def _open_stream(self, addr, pid, open_=False):
        sid = random.getrandbits(32)
        st = UdpStream(self, addr, sid)
        st.p2p_pid = pid   # node._new_link closes the link unless the handshake proves exactly this own device
        st.p2p_open = open_   # a link to a meeting-point node: any BYTE node, but exactly the one it named
        self.streams[(addr, sid)] = st
        self.stats["links"] += 1
        self.tries.pop(pid, None)
        self.node.attach_stream(st, True, "internet", f"{ep_text(addr)} (internet, direct)")

    def _incoming_stream(self, src, sid, seq):
        v = self.valid.get(src)
        if not v or _now() - v[1] > 120:
            return None   # only an address that just sent a valid hello may open a stream
        if seq != 0 or (src, sid) in self.closed_sids:
            return None   # a late packet of a stream that already ended
        if any(k[0] == src and not s.closed for k, s in list(self.streams.items())):
            return None
        st = UdpStream(self, src, sid)
        st.p2p_pid = v[0]
        st.p2p_open = len(v) > 2 and v[2]   # opened after an open hello: a device using me as meeting point / relay
        self.streams[(src, sid)] = st
        self.stats["links"] += 1
        self.node.attach_stream(st, False, "internet", f"{ep_text(src)} (internet, direct)")
        return st

    def _drop_stream(self, st):
        self.streams.pop((st.addr, st.sid), None)
        self.closed_sids[(st.addr, st.sid)] = _now()
        if len(self.closed_sids) > 500:
            for k in sorted(self.closed_sids, key=self.closed_sids.get)[:250]:
                del self.closed_sids[k]

    def confirm(self, pid, addr):
        """The BYTE handshake over the internet proved this own device at this address: remember it for next time."""
        if self.learn(pid, [ep_text(addr)]):
            self.save()
