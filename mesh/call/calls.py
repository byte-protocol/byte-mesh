"""BYTE calls: voice calls between devices over whatever way links them (Wi-Fi/LAN, hotspot, Bluetooth, cable, ESP32 ...).

Signalling (free control channel, like offers and pings; never priced):
  call_inv  caller -> callee, hop by hop along the best route; every relay notes the call (call id -> both neighbours).
            The content is sealed to the callee's node key: relays see only the callee id and a random call id.
            Inside: caller id + name, a one-time X25519 key, the codecs, signed with the caller's node key.
  call_rng  callee -> caller along the noted path, sealed to the caller's one-time key: the callee's one-time key and
            the chosen codec, signed with the callee's node key ("it rings"). Both ends now share a fresh call key.
  call_ctl  end to end encrypted with the call key: accept, decline, hangup, mute, ping/pong (delay measurement).
  call_med  voice, end to end encrypted with the call key (relays forward bytes they cannot read).

Privacy slider (mesh/privacy.py, docs/PRIVACY.md): with 1 or more relays chosen, the caller picks the chain itself and
sends the invitation as an onion (call_inv with "hop"): every relay opens only its own layer, learns only the next hop,
notes the call and passes the rest on; only the last relay sees the callee id. The call never falls back to a direct
link while relays are chosen. With 0 relays the invitation travels as before (callee id in the open, best route).

Media take the noted path; with a direct neighbour that is one hop, device to device. Every frame is sent on the link
that exists right now to the next hop: if Wi-Fi drops and the same neighbour comes back over Bluetooth, the call goes on
over Bluetooth. The caller re-plans the route every second (first hop gone, or the callee became a direct neighbour) by
sending the same invitation again; the callee recognises it and answers on the new path.
The sender picks the codec profile from the slowest hop (codec.profile_for). Delay: end-to-end ping every 2 s.
"""
import base64
import heapq
import json
import os
import threading
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from ..crypto import RAW, CryptoError, canonical, hkdf, seal, sym_decrypt, sym_encrypt, verify
from . import audio as audiomod
from . import codec
from .jitter import Jitter

RING_TIMEOUT_S = 45        # nobody answers: "no answer"
REACH_TIMEOUT_S = 10       # no ringing from the callee: "not reachable"
LOST_AFTER_S = 20          # no route and no voice for this long: "connection lost"
CIRCUIT_IDLE_S = 30        # a relay forgets a call after this much silence
ENDED_REPLY_S = 0.5        # an ended call answers a late voice/control frame with "hangup" at most this often
TTL = 8                    # at most this many hops
TOO_SLOW = ("call",)       # a phone voice line carries a few hundred bit/s: no BYTE call over it
HISTORY = 20


def _b64(b):
    return base64.b64encode(b).decode()


def _unb64(s):
    return base64.b64decode(s)


def _now_ms():
    return time.perf_counter() * 1000   # fine resolution (monotonic ticks in 15.6 ms on Windows)


class Session:
    def __init__(self, calls, cid, peer, role, audio):
        self.calls, self.node = calls, calls.node
        self.cid, self.peer, self.role = cid, peer, role
        self.peer_name = self.node.name_of(peer)
        self.state = "calling" if role == "out" else "incoming"
        self.reason = ""
        self.eph = X25519PrivateKey.generate()
        self.eph_pub = self.eph.public_key().public_bytes(*RAW).hex()
        self.peer_eph = None
        self.k_tx = self.k_rx = None
        self.codec = None
        self.enc = self.dec = None
        self.audio = audio
        self.muted = False
        self.peer_muted = False
        self.created = time.time()
        self.started = None
        self.ended = None
        self.n_tx = 0
        self.rx_max, self.rx_seen = 0, set()
        self.jitter = Jitter()
        self.rtt_ms = None
        self.profile = "wide"
        self.hop = None            # next hop id (neighbour) toward the peer
        self.route = []            # planned route (ids after me), for display
        self.way = None            # kind of the link to the next hop right now
        self.kbit = None           # slowest hop of the route (measured kbit/s), None = unknown
        self.box = None            # caller: the sealed invitation (sent again to re-plan)
        self.last_rx = time.time()
        self.tx_packets = self.tx_bytes = self.rx_bytes = 0
        self.lock = threading.Lock()
        self._cache = (None, b"")
        self.told_ended = 0        # last "hangup" sent in answer to a frame that came after the end

    # ----- keys -----
    def set_keys(self, peer_eph_hex, codec_name):
        self.peer_eph = peer_eph_hex
        shared = self.eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(peer_eph_hex)))
        a, b = (self.eph_pub, peer_eph_hex) if self.role == "out" else (peer_eph_hex, self.eph_pub)
        k = hkdf(shared, b"BYTE-call|" + self.cid.encode() + bytes.fromhex(a) + bytes.fromhex(b), 64)
        self.k_tx, self.k_rx = (k[:32], k[32:]) if self.role == "out" else (k[32:], k[:32])
        self.codec = codec_name
        self.enc, self.dec = codec.encoder(codec_name), codec.decoder(codec_name)

    def seal_e2e(self, kind, data):
        with self.lock:
            self.n_tx += 1
            n = self.n_tx
        return n.to_bytes(8, "big") + sym_encrypt(self.k_tx, n, data, b"BYTE-call-" + kind.encode())

    def open_e2e(self, kind, raw):
        n = int.from_bytes(raw[:8], "big")
        if n in self.rx_seen or n + 512 < self.rx_max:
            raise CryptoError("old call frame (replay)")
        data = sym_decrypt(self.k_rx, n, raw[8:], b"BYTE-call-" + kind.encode())
        self.rx_seen.add(n)
        self.rx_max = max(self.rx_max, n)
        if len(self.rx_seen) > 1024:
            self.rx_seen = {x for x in self.rx_seen if x + 512 >= self.rx_max}
        return data

    # ----- sending -----
    def send(self, header, raw=b""):
        header = dict(header, k=self.cid)
        l = self.node.links.get(self.hop) if self.hop else None
        if not l or not l.open:
            return False
        try:
            l.send(header, raw)
            self.way = self.node.link_way(l) if hasattr(self.node, "link_way") else l.kind   # hotspot / wifi / bluetooth
            return True
        except OSError:
            return False

    def ctl(self, op, **kw):
        if self.k_tx is None:
            return False
        return self.send({"type": "call_ctl"}, self.seal_e2e("ctl", json.dumps(dict(kw, op=op)).encode()))

    def info(self):
        j = self.jitter.stats()
        return {"id": self.cid, "peer": self.peer, "peer_name": self.peer_name, "direction": self.role, "state": self.state,
                "reason": self.reason, "muted": self.muted, "peer_muted": self.peer_muted,
                "since": self.started, "seconds": round(time.time() - self.started) if self.started and not self.ended else
                (round(self.ended - self.started) if self.started and self.ended else 0),
                "way": self.way, "hops": len(self.route) or (1 if self.hop else 0),
                "route": [self.node.name_of(h) for h in self.route], "kbit": self.kbit, "codec": self.codec,
                "profile": self.profile, "rtt_ms": self.rtt_ms,
                "delay_ms": round(self.rtt_ms / 2 + j["buffer_ms"] + self.jitter.packet_ms) if self.rtt_ms is not None else None,
                "jitter": j, "sent_packets": self.tx_packets, "sent_bytes": self.tx_bytes, "received_bytes": self.rx_bytes}

    # ----- media loops (only while active) -----
    def start_media(self):
        self.started = time.time()
        self.state = "active"
        threading.Thread(target=self._sender, daemon=True).start()
        threading.Thread(target=self._player, daemon=True).start()
        threading.Thread(target=self._pinger, daemon=True).start()

    def _sender(self):
        try:
            self._send_loop()
        finally:
            self.enc.close()   # only this thread uses the encoder: freeing it elsewhere crashed libopus mid-encode

    def _send_loop(self):
        step_s = codec.STEP_MS / 1000
        t_next = time.perf_counter()
        seq, pcm, first = 0, b"", 0
        silence = b"\0" * (codec.STEP * 2)
        while self.state == "active":
            t_next += step_s
            d = t_next - time.perf_counter()
            if d > 0:
                time.sleep(d)
            elif d < -0.5:   # the machine stalled: do not burst-send the backlog
                t_next = time.perf_counter()
            b = self.audio.read()
            if b is None or self.muted:
                b = silence
            if not pcm:
                first = seq
            pcm += b
            seq += 1
            steps = codec.PROFILES[self.profile]["packet_ms"] // codec.STEP_MS
            if len(pcm) < steps * codec.STEP * 2:
                continue
            try:
                payload = self.enc.encode(pcm, self.profile)
            except Exception as e:   # noqa: BLE001
                self.node.event("error", f"call: encoder failed ({e})")
                payload = b""
            pcm_steps = len(pcm) // (codec.STEP * 2)
            pcm = b""
            if not payload:
                continue
            head = first.to_bytes(4, "big") + bytes([pcm_steps]) + (int(_now_ms()) & 0xFFFFFFFF).to_bytes(4, "big")
            raw = self.seal_e2e("med", head + payload)
            if self.send({"type": "call_med"}, raw):
                self.tx_packets += 1
                self.tx_bytes += len(raw)

    def on_media(self, raw):
        data = self.open_e2e("med", raw)
        self.rx_bytes += len(raw)
        self.last_rx = time.time()
        seq, steps, sent = int.from_bytes(data[:4], "big"), data[4], int.from_bytes(data[5:9], "big")
        self.jitter.put(seq, steps, sent, data[9:])   # sender's clock: only differences count (jitter)

    def _player(self):
        try:
            self._play_loop()
        finally:
            self.dec.close()

    def _play_loop(self):
        step_s = codec.STEP_MS / 1000
        t_next = time.perf_counter()
        silence = b"\0" * (codec.STEP * 2)
        while self.state == "active":
            t_next += step_s
            d = t_next - time.perf_counter()
            if d > 0:
                time.sleep(d)
            elif d < -0.5:
                t_next = time.perf_counter()
            f = self.jitter.pop()
            if f == "wait":
                self.audio.write(silence)
                continue
            try:
                if f is None:
                    pcm = self.dec.decode(None, codec.STEP)
                else:
                    payload, steps, off = f
                    if self._cache[0] is not payload:
                        data = payload[1:] if payload[:1] == bytes([codec.OPUS]) else payload
                        self._cache = (payload, self.dec.decode(data, steps * codec.STEP))
                    pcm = self._cache[1][off * codec.STEP * 2:(off + 1) * codec.STEP * 2]
            except Exception:   # noqa: BLE001
                pcm = silence
            self.audio.write(pcm.ljust(codec.STEP * 2, b"\0"))

    def _pinger(self):
        while self.state == "active":
            self.ctl("ping", t=_now_ms())
            for _ in range(20):
                if self.state != "active":
                    return
                time.sleep(0.1)

    def close(self):
        """The media threads free the codec themselves when they see the state change; audio files are closed after them."""
        if self.started:
            time.sleep(0.1)
        for x in ((self.audio,) if self.started else (self.enc, self.dec, self.audio)):
            try:
                if x:
                    x.close()
            except Exception:   # noqa: BLE001
                pass


class Calls:
    def __init__(self, node, audio_factory=None):
        self.node = node
        self.audio_factory = audio_factory or (lambda role: audiomod.make(node.cfg.get("call_audio", "app")))
        self.lock = threading.RLock()
        self.call = None           # the one call of this device (a second invitation gets "busy")
        self.last = None           # the call that just ended (shown for a few seconds)
        self.refused = 0           # invitations of non-contacts the core dropped
        self.history = []
        self.circuits = {}         # call id -> {"a", "b", "t"}: calls I only relay
        self.running = True
        threading.Thread(target=self._watch, daemon=True).start()

    # ---------- routes ----------
    def route_to(self, to):
        """Best route [hop1, ..., to] over the live topology (Dijkstra on the measured delay), or None.
        Ways too slow for voice are left out, so are relays whose owner paused relaying."""
        k = self.node
        l = k.links.get(to)
        if l and l.open and l.kind not in TOO_SLOW:
            return [to]
        me = k.signing_key.id
        topo = dict(k.topo)
        edges = {me: [(x.id, x.kind, x.rtt_ms, x.kbit) for x in list(k.links.values()) if x.open]}
        for nid, a in topo.items():
            if nid != me:
                edges[nid] = [(e.get("to"), e.get("kind"), e.get("rtt_ms"), e.get("kbit")) for e in a.get("links") or []]
        dist, prev, heap = {me: 0}, {}, [(0, me)]
        while heap:
            d, u = heapq.heappop(heap)
            if u == to:
                break
            if d > dist.get(u, 1e18) or (u != me and (topo.get(u) or {}).get("relay_paused")):
                continue
            for v, kind, rtt, _ in edges.get(u, []):
                if not v or kind in TOO_SLOW:
                    continue
                nd = d + (rtt if isinstance(rtt, (int, float)) and rtt > 0 else 20) + 5
                if nd < dist.get(v, 1e18):
                    dist[v], prev[v] = nd, u
                    heapq.heappush(heap, (nd, v))
        if to not in dist:
            return None
        path, x = [], to
        while x != me:
            path.append(x)
            x = prev[x]
        path.reverse()
        return path if len(path) <= TTL else None

    def _bottleneck(self, path):
        """kbit of the slowest known hop and the kinds of all hops."""
        k, me = self.node, self.node.signing_key.id
        speeds, kinds = [], []
        prev = me
        for i, h in enumerate(path):
            if prev == me:
                l = k.links.get(h)
                kind, kbit = (l.kind, l.kbit) if l else (None, None)
            else:
                e = next((e for e in (k.topo.get(prev) or {}).get("links") or [] if e.get("to") == h), {})
                kind, kbit = e.get("kind"), e.get("kbit")
            kinds.append(kind)
            if kbit:
                speeds.append(kbit)
            prev = h
        return (min(speeds) if speeds else None), kinds

    def peers(self):
        """Devices I can call right now: name, id, way (direct neighbour) or number of hops."""
        k, me, out = self.node, self.node.signing_key.id, []
        for nid, a in list(k.topo.items()):
            if nid == me:
                continue
            path = self.route_to(nid)
            if not path:
                continue
            l = k.links.get(nid)
            out.append({"id": nid, "name": a.get("name") or k.name_of(nid), "hops": len(path),
                        "way": l.kind if l and l.open else None, "direct": bool(l and l.open)})
        out.sort(key=lambda p: (p["hops"], p["name"].lower()))
        return out

    def _resolve(self, to, name=None):
        """Full node id, a unique id prefix (the app may know only the start) or, failing that, the device name."""
        to = str(to or "").strip().lower()
        if to in self.node.topo:
            return to
        me = self.node.signing_key.id
        for key, match in ((to, lambda nid, a, x: nid.startswith(x)), (str(name or "").strip().lower(),
                                                                        lambda nid, a, x: (a.get("name") or "").lower() == x)):
            hits = [nid for nid, a in self.node.topo.items() if key and nid != me and match(nid, a, key)]
            if len(hits) == 1:
                return hits[0]
            if len(hits) > 1:
                raise ValueError("Several devices match, pick one")
        raise ValueError("Device not found in the network")

    # ---------- user actions ----------
    def start(self, to, name=None, relays=None):
        """`relays`: one-time override of the Relays setting for this call («Continue with X», owner 14.12. 18:19)."""
        to = self._resolve(to, name)
        if to == self.node.signing_key.id:
            raise ValueError("That is this device")
        if hasattr(self.node, "may_talk") and not self.node.may_talk(to):   # only contacts (docs/CONTACTS.md)
            raise ValueError("Only contacts can be called: send a contact request first")
        with self.lock:
            if self.call and self.call.state in ("calling", "ringing", "incoming", "active"):
                raise ValueError("Already in a call")
            plan = self._private_plan(to, relays)
            path = plan["hops"] if plan else self.route_to(to)
            if not path:
                raise ValueError("No way to this device right now")
            offer = self.node.topo.get(to) or {}
            if not offer.get("x"):
                raise ValueError("Device key unknown")
            s = Session(self, os.urandom(8).hex(), to, "out", None)
            s.route, s.hop = path, path[0]
            s.kbit, kind = self._bottleneck(path)
            s.profile = codec.profile_for(s.kbit, kind)
            body = {"cid": s.cid, "from": self.node.signing_key.id, "to": to, "name": self.node.name, "eph": s.eph_pub,
                    "codecs": codec.available(), "t": int(time.time())}
            body["sig"] = self.node.signing_key.sign(b"BYTE-call-invite|" + canonical(body))
            s.box = _b64(seal(offer["x"], json.dumps(body).encode(), b"BYTE-call"))
            s.private = plan
            s.inv = self._invite(path, s.box) if plan else {"type": "call_inv", "to": to, "ttl": TTL, "box": s.box}
            self.call, self.last = s, None
        s.send(s.inv)
        self.node.event("call", f"calling {s.peer_name} over {s.way or 'the mesh'} ({len(path)} hop{'s' if len(path) > 1 else ''})")
        return self.state()

    def _private_plan(self, to, relays=None):
        """Chain of the privacy slider for this call, or None (0 relays or an own device: the normal way)."""
        if not hasattr(self.node, "privacy_path"):
            return None
        from ..route_selection import KINDS
        return self.node.privacy_path(to, tuple(x for x in KINDS if x not in TOO_SLOW), relays)

    def _invite(self, path, box):
        """Invitation as an onion along path (relays + callee): one layer per relay, sealed to its node key."""
        topo = {**getattr(self.node, "known_offers", {}), **self.node.topo}
        inner = None
        for i in range(len(path) - 2, -1, -1):
            layer = {"next": path[i + 1]}
            if inner is None:
                layer["box"] = box
            else:
                layer["hop"] = inner
            x = (topo.get(path[i]) or {}).get("x")
            if not x:
                raise ValueError("Relay key unknown")
            inner = _b64(seal(x, json.dumps(layer).encode(), b"BYTE-call-hop"))
        if inner is None:
            return {"type": "call_inv", "to": path[-1], "ttl": TTL, "box": box}
        return {"type": "call_inv", "ttl": TTL, "hop": inner}

    def _relay_onion(self, l, header, cid):
        """A relay of a private call: open my layer, note the call between the two neighbours, pass the rest on."""
        k = self.node
        if k.cfg.get("pause_relay"):
            return
        try:
            layer = json.loads(k.sealer.open(_unb64(header["hop"]), b"BYTE-call-hop"))
        except (CryptoError, ValueError, KeyError, TypeError):
            return
        nxt, ttl = str(layer.get("next", "")), int(header.get("ttl", 0)) - 1
        nl = k.links.get(nxt)
        if ttl <= 0 or not nl or not nl.open:
            return
        self.circuits[cid] = {"a": l.id, "b": nxt, "t": time.time()}
        out = {"type": "call_inv", "k": cid, "ttl": ttl}
        if "box" in layer:
            out.update(to=nxt, box=layer["box"])
        else:
            out["hop"] = layer["hop"]
        try:
            nl.send(out)
        except OSError:
            pass

    def accept(self):
        s = self.call
        if not s or s.state != "incoming":
            raise ValueError("No incoming call")
        s.audio = self.audio_factory("in")
        s.ctl("accept")
        s.start_media()
        self.node.event("call", f"call with {s.peer_name} accepted")
        return self.state()

    def decline(self):
        s = self.call
        if not s or s.state != "incoming":
            raise ValueError("No incoming call")
        s.ctl("decline")
        self._end(s, "declined")
        return self.state()

    def hangup(self):
        s = self.call
        if s and s.state in ("calling", "ringing", "incoming", "active"):
            s.ctl("hangup")
            self._end(s, "hung up" if s.state == "active" else ("declined" if s.state == "incoming" else "cancelled"))
        return self.state()

    def mute(self, on):
        s = self.call
        if s:
            s.muted = bool(on)
            s.ctl("mute", on=s.muted)
        return self.state()

    def exchange_audio(self, mic_b64):
        """The interface hands in microphone PCM and gets back what to play (only with call_audio "app")."""
        s = self.call
        if not s or s.state != "active" or not isinstance(s.audio, audiomod.AppAudio):
            return {"play": "", "state": s.state if s else "idle"}
        out = s.audio.exchange(_unb64(mic_b64) if mic_b64 else b"")
        return {"play": _b64(out), "state": s.state}

    def state(self):
        s = self.call
        cur = s.info() if s else None
        last = self.last.info() if self.last and time.time() - (self.last.ended or 0) < 8 else None
        return {"call": cur, "last": last, "codecs": codec.available(), "opus": codec.opus_version()}

    def _end(self, s, reason):
        with self.lock:
            if s.state == "ended":
                return
            was = s.state
            s.state, s.reason, s.ended = "ended", reason, time.time()
            if self.call is s:
                self.call, self.last = None, s
            self.history = ([{"peer": s.peer_name, "direction": s.role, "reason": reason,
                              "seconds": round(s.ended - s.started) if s.started else 0,
                              "at": time.strftime("%Y-%m-%d %H:%M:%S")}] + self.history)[:HISTORY]
        s.close()
        self.node.event("call", f"call with {s.peer_name} ended: {reason}" + (f" after {round(s.ended - s.started)} s" if s.started else "")
                        if was != "ended" else "")

    # ---------- messages from the links ----------
    def on_message(self, l, header, raw):
        t = header.get("type")
        cid = str(header.get("k", ""))[:16]
        if not cid:
            return
        s = self.call if self.call and self.call.cid == cid else None
        if t == "call_inv":
            if header.get("hop"):
                return self._relay_onion(l, header, cid)
            if str(header.get("to")) == self.node.signing_key.id:
                return self._invited(l, header)
            return self._relay_invite(l, header, cid)
        if s is None and self.last and self.last.cid == cid and t in ("call_ctl", "call_med"):
            return self._tell_ended(self.last, l, t, raw)
        if s is None:
            c = self.circuits.get(cid)
            if c:
                other = c["b"] if l.id == c["a"] else c["a"] if l.id == c["b"] else None
                nl = self.node.links.get(other) if other else None
                if nl and nl.open:
                    c["t"] = time.time()
                    try:
                        nl.send(header, raw)
                    except OSError:
                        pass
            return
        if t in ("call_ctl", "call_med") and s.k_rx is None:
            return   # no ringing answer yet: nothing to open this with
        try:
            if t == "call_rng" and s.role == "out":
                self._rang(s, header)
            elif t == "call_ctl":
                self._control(s, json.loads(s.open_e2e("ctl", raw)))
            elif t == "call_med" and s.state == "active":
                s.on_media(raw)
        except (CryptoError, ValueError, KeyError) as e:
            self.node.event("error", f"call: bad {t} ({e})")

    def _tell_ended(self, s, l, t, raw):
        """A frame of a call that already ended here: the other side missed the hangup (lost on a way that just changed,
        or the link was down for a moment). Answer with "hangup" again so that both ends stop within a second."""
        if s.k_tx is None or time.time() - s.told_ended < ENDED_REPLY_S:
            return
        if t == "call_ctl":
            try:
                if json.loads(s.open_e2e("ctl", raw)).get("op") in ("hangup", "decline"):
                    return   # the other side ended too: nothing to answer (no hangup ping-pong)
            except (CryptoError, ValueError, KeyError):
                return
        s.told_ended = time.time()
        if l.id != s.hop and l.open:
            s.hop = l.id   # it came over another neighbour: answer there
        s.ctl("decline" if s.role == "in" and not s.started else "hangup")

    def _relay_invite(self, l, header, cid):
        k = self.node
        if k.cfg.get("pause_relay"):
            return
        ttl = int(header.get("ttl", 0)) - 1
        to = str(header.get("to"))
        path = self.route_to(to)
        if ttl <= 0 or not path or path[0] == l.id:
            return
        nl = k.links.get(path[0])
        if not nl:
            return
        self.circuits[cid] = {"a": l.id, "b": path[0], "t": time.time()}
        try:
            nl.send(dict(header, ttl=ttl))
        except OSError:
            pass

    def _invited(self, l, header):
        k = self.node
        try:
            body = json.loads(k.sealer.open(_unb64(header["box"]), b"BYTE-call"))
            sig = body.pop("sig")
            if body.get("to") != k.signing_key.id or not verify(body["from"], b"BYTE-call-invite|" + canonical(body), sig):
                raise ValueError("signature")
            if abs(time.time() - int(body["t"])) > 120:
                raise ValueError("invitation too old")
        except (CryptoError, ValueError, KeyError, TypeError) as e:
            k.event("error", f"call: invitation refused ({e})")
            return
        if hasattr(k, "seen_from"):   # the address this device sees for the caller (privacy slider test)
            k.seen_from(l, "call", body.get("from"))
        if hasattr(k, "may_talk") and not k.may_talk(body["from"]):   # the core refuses calls of non-contacts and blocked
            self.refused += 1
            k.event("call", f"call from {str(body.get('name') or 'unknown')[:40]} refused: not a contact")
            return
        if self.last and self.last.cid == body["cid"]:   # the caller re-planned, but the call ended here: say so, never ring again
            self.last.hop = l.id
            self.last.ctl("decline" if not self.last.started else "hangup")
            return
        s = self.call
        if s and s.cid == body["cid"]:   # the caller re-planned the route: answer on the new path
            if s.peer_eph == body["eph"]:
                s.hop = l.id
                s.route = [l.id] if l.id == s.peer else [l.id, s.peer]
                self._ring(s, busy=False)
            return
        codec_name = codec.choose(body.get("codecs"))
        if s and s.state in ("calling", "ringing", "incoming", "active") or not codec_name:
            busy = Session(self, body["cid"], body["from"], "in", None)
            busy.hop = l.id
            busy.set_keys(body["eph"], codec_name or "adpcm")
            self._ring(busy, busy=True)
            k.event("call", f"{body.get('name') or busy.peer_name} called, but this device is busy")
            return
        s = Session(self, body["cid"], body["from"], "in", None)
        s.peer_name = str(body.get("name") or s.peer_name)[:40]
        s.hop = l.id
        s.route = [l.id] if l.id == s.peer else [l.id, s.peer]
        s.set_keys(body["eph"], codec_name)
        s.kbit, kind = self._bottleneck(s.route)
        s.profile = codec.profile_for(s.kbit, kind)
        with self.lock:   # ring first, then show "incoming": an accept must never overtake the ringing answer
            self._ring(s, busy=False)
            self.call, self.last = s, None
        k.event("call", f"incoming call from {s.peer_name} over {l.kind}")

    def _ring(self, s, busy):
        body = {"cid": s.cid, "eph_a": s.peer_eph, "eph": s.eph_pub, "codec": s.codec, "busy": busy, "name": self.node.name}
        body["sig"] = self.node.signing_key.sign(b"BYTE-call-ring|" + canonical(body))
        s.send({"type": "call_rng", "box": _b64(seal(s.peer_eph, json.dumps(body).encode(), b"BYTE-call-ring"))})

    def _rang(self, s, header):
        priv_open = _open_with(s.eph, _unb64(header["box"]), b"BYTE-call-ring")
        body = json.loads(priv_open)
        sig = body.pop("sig")
        if body.get("cid") != s.cid or body.get("eph_a") != s.eph_pub or \
                not verify(s.peer, b"BYTE-call-ring|" + canonical(body), sig):
            raise ValueError("ringing answer not from the callee")
        if body.get("busy"):
            self._end(s, "busy")
            return
        if s.k_tx is None:
            s.set_keys(body["eph"], body["codec"])
        if s.state == "calling":
            s.state = "ringing"
            s.peer_name = str(body.get("name") or s.peer_name)[:40]
            self.node.event("call", f"{s.peer_name} is ringing")

    def _control(self, s, m):
        op = m.get("op")
        s.last_rx = time.time()
        if op == "accept" and s.role == "out" and s.state == "ringing":
            s.audio = self.audio_factory("out")
            s.start_media()
            self.node.event("call", f"{s.peer_name} answered")
        elif op == "decline":
            self._end(s, "declined")
        elif op == "hangup":
            self._end(s, "the other side hung up" if s.state == "active" else "cancelled")
        elif op == "mute":
            s.peer_muted = bool(m.get("on"))
        elif op == "ping":
            s.ctl("pong", t=m.get("t"))
        elif op == "pong" and isinstance(m.get("t"), (int, float)):
            rtt = _now_ms() - m["t"]
            if 0 <= rtt < 60000:
                s.rtt_ms = round(rtt, 1)

    # ---------- watch: timeouts, re-planning, relay table ----------
    def _watch(self):
        while self.running and getattr(self.node, "running", True):   # the node sets running at the end of its __init__
            try:
                self.watch_once()
            except Exception as e:   # noqa: BLE001
                self.node.event("error", f"call watch: {e}")
            time.sleep(1)

    def watch_once(self):
        t = time.time()
        for cid, c in list(self.circuits.items()):
            if t - c["t"] > CIRCUIT_IDLE_S:
                self.circuits.pop(cid, None)
        s = self.call
        if not s:
            return
        if s.state == "calling" and t - s.created > REACH_TIMEOUT_S:
            return self._end(s, "not reachable")
        if s.state in ("ringing", "incoming") and t - s.created > RING_TIMEOUT_S:
            s.ctl("hangup")
            return self._end(s, "no answer")
        if s.state in ("ringing", "incoming") and int(t - s.created) % 2 == 0:
            s.ctl("ping", t=_now_ms())   # sign of life while it rings: if the other side already ended, it answers "hangup"
        if s.state == "active" and t - s.last_rx > LOST_AFTER_S:
            s.ctl("hangup")
            return self._end(s, "connection lost")
        l = self.node.links.get(s.hop) if s.hop else None
        if l and l.open:
            s.way = l.kind
        if s.role == "in" and s.state == "active" and not s.jitter.received and t - s.started < 10:
            s.ctl("accept")   # no voice from the caller yet: the accept may have been lost on a way that just changed
        if s.role != "out" or s.state not in ("calling", "ringing", "active"):
            return
        direct = self.node.links.get(s.peer)
        private = getattr(s, "private", None)
        if (l and l.open) and (private or not (direct and direct.open and s.hop != s.peer)):
            s.kbit, kind = self._bottleneck(s.route)   # relays chosen: never switch to a direct link
            s.profile = codec.profile_for(s.kbit, kind)
            return
        if private:   # first hop of the private chain gone: a new chain with the same number of relays
            try:
                s.private = self._private_plan(s.peer)
            except ValueError:
                return
            path = s.private["hops"] if s.private else None
            inv = self._invite(path, s.box) if path else None
        else:
            path = self.route_to(s.peer)   # first hop gone, or the callee is now a direct neighbour: re-plan
            inv = {"type": "call_inv", "to": s.peer, "ttl": TTL, "box": s.box}
        if not path:
            return
        s.route, s.hop = path, path[0]
        s.kbit, kind = self._bottleneck(path)
        s.profile = codec.profile_for(s.kbit, kind)
        s.inv = inv
        s.send(inv)
        self.node.event("call", f"call with {s.peer_name} moved to {s.way} ({len(path)} hop{'s' if len(path) > 1 else ''})")

    # ---------- app interface ----------
    def api(self, method, path, d):
        if method == "GET":
            if path == "/api/call/peers":
                return {"peers": self.peers()}
            if path == "/api/call/history":
                return {"history": self.history}
            return self.state()
        if path == "/api/call/start":
            try:
                return self.start(d.get("to"), d.get("name"), d.get("relays"))
            except ValueError as e:   # fewer relays reachable than set: the app asks «Continue with X» / «Wait»
                if hasattr(e, "info"):
                    return {"error": str(e), "privacy": e.info, "call": None}
                raise
        if path == "/api/call/accept":
            return self.accept()
        if path == "/api/call/decline":
            return self.decline()
        if path == "/api/call/hangup":
            return self.hangup()
        if path == "/api/call/mute":
            return self.mute(d.get("on"))
        if path == "/api/call/audio":
            return self.exchange_audio(d.get("mic", ""))
        raise ValueError("unknown call action")


def _open_with(priv, envelope, purpose):
    """Opens an envelope sealed to a one-time key (same format as crypto.seal)."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    if len(envelope) < 48:
        raise CryptoError("envelope too short")
    eph = envelope[:32]
    me = priv.public_key().public_bytes(*RAW)
    k = hkdf(priv.exchange(X25519PublicKey.from_public_bytes(eph)), b"BYTE-envelope|" + purpose + eph + me)
    try:
        return ChaCha20Poly1305(k).decrypt(b"\0" * 12, envelope[32:], purpose)
    except InvalidTag as e:
        raise CryptoError("ringing answer tampered with") from e
