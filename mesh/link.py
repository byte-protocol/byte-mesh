"""Encrypted neighbor connection over a byte stream (TCP over Wi-Fi or Bluetooth PAN), after byte/src/link.rs.

Handshake in the SIGMA style: both sides use one-time X25519 keys, identities travel only encrypted and sign the
transcript. In addition, a join key of the test network goes into the key derivation: whoever does not have it
cannot get past the handshake (no public access).
After that there is one ChaCha20-Poly1305 key per direction and a strictly increasing frame counter (replays are rejected).

Message = 4 bytes header length + JSON header + raw data.
"""
import json
import socket
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import codebook
from .crypto import RAW, CryptoError, canonical, hkdf, sha, sym_decrypt, sym_encrypt, verify


class UpdateRequired(Exception):
    """This device is below the minimum version of the update manifest: no network connection until it is updated.
    Defined here (layer 2, the handshake raises it) and re-exported by mesh/update.py, so the link needs no service."""

    def __init__(self, manifest_body):
        super().__init__("update required")
        self.body = manifest_body


class PeerOutdated(Exception):
    """The neighbour is below the minimum version: connection refused."""


FRAME_MAX = 4 * 1024 * 1024
SLOW_KINDS = ("call",)   # ways with a few hundred bit/s: compact codebook form of the messages (mesh/codebook.py)


def _read(s: socket.socket, n: int, alive=None) -> bytes:
    parts, rest = [], n
    while rest:
        b = s.recv(min(rest, 65536))
        if not b:
            raise ConnectionError("connection closed")
        parts.append(b)
        rest -= len(b)
        if alive:
            alive()
    return b"".join(parts)


def _read_frame(s, alive=None) -> bytes:
    n = struct.unpack(">I", _read(s, 4, alive))[0]
    if n > FRAME_MAX:
        raise ConnectionError("frame too large")
    return _read(s, n, alive)


SOON_MAX = 32            # frames waiting for a busy link (send_soon); older ones are dropped, gossip comes again
SEND_PIECE = 16 * 1024   # a big frame leaves in pieces of this size; each piece of it that leaves is a sign of life of the link


def _write_frame(s, data: bytes, sent=None):
    buf = memoryview(struct.pack(">I", len(data)) + data)
    if sent is None or len(buf) <= SEND_PIECE:   # a small frame (a ping) proves nothing: the socket buffer takes it also
        s.sendall(buf)                            # when the other side is gone (Wi-Fi off without FIN)
    else:
        for i in range(0, len(buf), SEND_PIECE):
            s.sendall(buf[i:i + SEND_PIECE])
            sent()


def pack(header: dict, raw: bytes = b"") -> bytes:
    try:
        k = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode()
    except UnicodeEncodeError:   # a lone surrogate in a text (a neighbour's chat line): escaped, never a failed send
        k = json.dumps(header, separators=(",", ":")).encode()
    return struct.pack(">I", len(k)) + k + raw


def unpack(data: bytes):
    """Header dict and raw part of a decrypted frame. Raises ValueError for every malformed frame (too short, header
    length beyond the data, no JSON, a header that is no dict); fuzzing of 29.12.2026 (release checklist R10)."""
    if len(data) < 4:
        raise ValueError("frame too short")
    n = struct.unpack(">I", data[:4])[0]
    if 4 + n > len(data):
        raise ValueError("frame header length beyond the frame")
    try:
        header = json.loads(data[4:4 + n])
    except UnicodeDecodeError as e:
        raise ValueError(f"frame header: {e}") from e
    if not isinstance(header, dict):
        raise ValueError("frame header is no object")
    return header, data[4 + n:]


SEND_TIMEOUT = 15   # seconds a frame may take to leave; a neighbour that stops reading must never stall the sender


def set_send_timeout(sock, secs=SEND_TIMEOUT):
    """Reads stay blocking (the read loop waits for frames), but a send gives up after `secs` (SO_SNDTIMEO). Before 0.45 a
    neighbour whose Wi-Fi hung (the Phone A hotspot dropping clients, 15.12.) stalled sendall for ever: the tick of the node
    stood still with it (no offers, no retries of chat or friend requests). Sockets without the option are left alone.
    The timeval differs per system: 32-bit Linux with a 64-bit time_t (the Phone B, armv7 musl: SO_SNDTIMEO = 67) wants
    two 64-bit fields and refused "ll" with EINVAL, silently: one dead hotspot link held its send lock for ever, every
    reader waiting for it counted as busy, and the Phone B kept all its links «connected» for 15 min with nothing heard
    (15.12.2026 21:03, task cab7). Returns True when the option took."""
    try:
        if sys.platform == "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, int(secs * 1000))
            return True
    except (OSError, AttributeError, TypeError, ValueError):
        return False
    for fmt in ("ll", "qq"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack(fmt, int(secs), 0))
            return True
        except (OSError, AttributeError, TypeError, ValueError, struct.error):
            continue
    return False


class Link:
    """One neighbor connection after a successful handshake."""

    def __init__(self, sock, kind, peer, k_out, k_in, address, version=None):
        self.version = version or {}
        self.sock, self.kind, self.peer, self.address = sock, kind, peer, address
        self.id = peer["id"]
        self._k_out, self._k_in = k_out, k_in
        self._n_out = self._n_in = 0
        self._lock = threading.Lock()
        self.bytes_out = self.bytes_in = 0
        self.types_out, self.types_in = {}, {}   # bytes per message type (traffic profile of a link, release watch run 4)
        self.kbit = None
        self.rtt_ms = None
        self.since = time.time()
        self.last_rx = self.since   # last bytes received (also part of a frame): a link silent past its limit is dead
        self.last_tx = 0.0          # last piece of a big own frame that left: the other side is reading, the way is alive
        self.open = True
        self._soon, self._soon_lock, self._soon_busy = [], threading.Lock(), False   # send_soon queue

    def send(self, header: dict, raw: bytes = b"", wait=True):
        """wait=False: if another frame is leaving right now, give up at once and return False (the heartbeat: a link that
        is busy sending shows life anyway, and one slow link must never hold the ping of every other link, 15.12.)."""
        if not self._lock.acquire(blocking=wait):
            return False
        try:
            return self._send(header, raw)
        finally:
            self._lock.release()

    def _send(self, header, raw):
        if not self.open:
            raise OSError("link closed")
        self._n_out += 1
        c = sym_encrypt(self._k_out, self._n_out, (codebook.pack if self.kind in SLOW_KINDS else pack)(header, raw), b"BYTE-link")
        try:
            _write_frame(self.sock, self._n_out.to_bytes(8, "big") + c, self._sent)
        except OSError as e:
            # a frame that did not leave whole (timeout, reset) leaves the stream broken: the link is gone
            if self.open:   # the reader logs it: no link ends without a word (task cab7); closed already = said already
                self.close_reason = f"sending failed ({e})"
            self.open = False
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            raise
        self.bytes_out += len(c) + 12
        self._count(self.types_out, header, len(c) + 12)
        return True

    @staticmethod
    def _count(table, header, n):
        """Bytes of one frame on the account of its message type ("?" when the header names none)."""
        t = header.get("type") if isinstance(header, dict) else None
        t = t if isinstance(t, str) and t else "?"
        table[t] = table.get(t, 0) + n

    def traffic(self, top=8):
        """Bytes per message type since the handshake, the `top` biggest of each direction and the rest as "other":
        what a link over a phone's mobile data really carries (offers, heads, pages, rounds, probes ...), for the status
        API and `tools/`. Counted whole frames (header + body + seal), so the sums equal bytes_out / bytes_in."""
        def fold(table):
            items = sorted(table.items(), key=lambda kv: -kv[1])
            out = dict(items[:top])
            rest = sum(v for _, v in items[top:])
            if rest:
                out["other"] = rest
            return out
        return {"out": fold(self.types_out), "in": fold(self.types_in)}

    def _alive(self):
        self.last_rx = time.time()

    def _sent(self):
        self.last_tx = time.time()

    def last_life(self):
        """Newest sign of life: bytes in, or a piece of an own frame that left. 15.12. (task f678): the PC sent a 192 KB
        update piece to the Phone A over Bluetooth (~13 kB/s); its reader thread waited for that send, read nothing for
        15 s and closed the link as silent, every time, so the phone stood at «Loading over BYTE 0%»."""
        return max(self.last_rx, self.last_tx)

    def send_soon(self, header: dict, raw: bytes = b""):
        """Sends now if the link is free, else queues it for ONE sender thread per link that sends once the leaving frame
        is out: gossip (new file cards) must never hold the reader thread of another link behind one slow link. The queue
        keeps the newest SOON_MAX frames. 0.58 started a thread per waiting frame: behind one link that hung, ~3000 threads
        piled up within 30 minutes and the PC node stopped answering (15.12. 18:56, task f678)."""
        if self.send(header, raw, wait=False):
            return
        with self._soon_lock:
            self._soon.append((header, raw))
            del self._soon[:-SOON_MAX]
            if self._soon_busy:
                return
            self._soon_busy = True
        threading.Thread(target=self._flush_soon, daemon=True).start()

    def _flush_soon(self):
        while True:
            with self._soon_lock:
                if not self._soon or not self.open:
                    self._soon.clear()
                    self._soon_busy = False
                    return
                header, raw = self._soon.pop(0)
            try:
                self.send(header, raw)
            except OSError:
                pass

    def receive(self):
        # every piece counts as a sign of life, not only whole frames: a big frame over a slow way (a ledger page over
        # Bluetooth, 15.12.: 1-2 MB at ~50 kB/s) takes longer than the silence limit and closed the link before it arrived
        r = _read_frame(self.sock, self._alive)
        n = int.from_bytes(r[:8], "big")
        if n <= self._n_in:
            raise CryptoError("old frame (replay)")
        clear = sym_decrypt(self._k_in, n, r[8:], b"BYTE-link")
        self._n_in = n
        self.bytes_in += len(r) + 4
        self.last_rx = time.time()
        try:
            header, raw = (codebook.unpack if self.kind in SLOW_KINDS else unpack)(clear)
        except ValueError as e:   # an authenticated neighbour sent a malformed frame: the link ends like a tampered one
            raise CryptoError(f"malformed frame: {str(e)[:80]}") from e
        self._count(self.types_in, header, len(r) + 4)
        return header, raw

    def close(self):
        self.open = False
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


TCP_KINDS = ("wifi", "internet")   # what a plain TCP listener (kind "wifi") can carry: the dialer says which one it dialed


def handshake(sock, me, join_key: bytes, initiator: bool, kind: str, address: str) -> Link:
    """me = node (signing_key, sealer, profile(), optionally updates). Returns a Link or raises.

    The dialer names the kind it dialed (`kind` in its hello: a fixed address with kind "internet" over the owner's tunnel,
    a seed, a neighbour on the Wi-Fi); a TCP listener (kind "wifi", one socket for every TCP way) takes that name for the
    link. Before 0.88 the listener called every link "wifi" while the dialer called the tunnel link "internet", the two
    offers disagreed and the route choice (route_selection.edges) dropped the link: the phone on mobile data saw the
    laptop's internet gateway and had «No route to this device» (owner 21.12.2026 20:05, task ccd0). An older dialer
    sends no kind: the listener's kind stays, as before.

    Protocol and app version travel signed inside the encrypted hello, together with the newest signed release
    manifest. Below the minimum: UpdateRequired (we are too old) or PeerOutdated (the neighbour is). A hello without
    version counts as version 0."""
    upd = getattr(me, "updates", None)
    sock.settimeout(20)
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(*RAW)
    if initiator:
        _write_frame(sock, b"BYTE1" + eph_pub)
        r = _read_frame(sock)
        other = r[:32]
        transcript = sha(b"BYTE-link", eph_pub, other)
    else:
        n = struct.unpack(">I", _read(sock, 4))[0]
        if n != 37:   # the length first (security audit 6373): a stranger announced 4 MB and the listener read it all
            raise CryptoError("not a BYTE handshake")
        r = _read(sock, n)
        if r[:5] != b"BYTE1":
            raise CryptoError("not a BYTE handshake")
        other = r[5:]
        transcript = sha(b"BYTE-link", other, eph_pub)
    try:
        secret = eph.exchange(X25519PublicKey.from_public_bytes(other))
    except ValueError as e:   # not 32 bytes, or a point of small order (an all-zero secret): a stranger, not an error
        raise CryptoError("handshake: invalid key") from e
    base = hkdf(secret + join_key, b"BYTE-link|" + transcript, 64)
    k_ini, k_res = base[:32], base[32:]
    k_out, k_in = (k_ini, k_res) if initiator else (k_res, k_ini)

    def own_credentials():
        sb = me.profile()
        role = b"ini" if initiator else b"res"
        c = {"sb": sb}
        if initiator:
            c["kind"] = kind   # the way I dialed: the listener names the link the same (TCP_KINDS)
            ports = getattr(me, "dialback_ports", None)
            ports = ports() if callable(ports) else None
            if ports:   # where I listen myself: the other side may dial me back after its restart (task 4616)
                c["listen"] = ports
        if upd:
            ver = upd.version()
            c["v"] = ver
            c["sig"] = me.signing_key.sign(b"BYTE-link-self|" + role + transcript + canonical(ver))
            if upd.manifest:
                c["man"] = upd.manifest
        else:
            c["sig"] = me.signing_key.sign(b"BYTE-link-self|" + role + transcript)
        return canonical(c)

    def peer_credentials(c, role):
        try:
            a = json.loads(sym_decrypt(k_in, 0, c, b"BYTE-hello"))
        except (CryptoError, ValueError) as e:
            raise CryptoError("handshake: wrong join key or tampered with") from e
        sb = a["sb"]
        ver = a.get("v")
        signed = b"BYTE-link-self|" + role + transcript + (canonical(ver) if ver is not None else b"")
        if not me.profile_valid(sb) or not verify(sb["id"], signed, a["sig"]):
            raise CryptoError("handshake: invalid signature")
        if ver is not None and not (isinstance(ver, dict) and type(ver.get("app")) is int
                                    and type(ver.get("proto")) is int):
            raise CryptoError("handshake: invalid version")
        if upd and a.get("man"):
            upd.offer(a["man"])
        ports = a.get("listen")
        ports = [p for p in ports if type(p) is int and 0 < p < 65536][:4] if isinstance(ports, list) else []
        return sb, (ver or {"app": 0, "proto": 0}), a.get("kind"), ports

    def check_versions(peer_ver):
        """No version lock since 0.59 (owner 15.12.2026 18:23): old and new versions talk side by side, no manifest of
        anybody can cut a device off the network. Kept as the one place a future protocol choice would go."""
        return

    peer_listen = []
    if initiator:
        peer, pv, _pk, _pl = peer_credentials(r[32:], b"res")
        _write_frame(sock, sym_encrypt(k_out, 0, own_credentials(), b"BYTE-hello"))   # first reply, then check
    else:
        _write_frame(sock, eph_pub + sym_encrypt(k_out, 0, own_credentials(), b"BYTE-hello"))
        peer, pv, pk, peer_listen = peer_credentials(_read_frame(sock), b"ini")
        if kind == "wifi" and pk in TCP_KINDS:
            kind = pk   # the dialer knows what it dialed; both sides name the link alike (task ccd0)
    check_versions(pv)
    if peer["id"] == me.signing_key.id:
        raise CryptoError("connection to myself")
    sock.settimeout(None)
    set_send_timeout(sock)
    l = Link(sock, kind, peer, k_out, k_in, address, pv)
    l.peer_listen = peer_listen   # the dialer's own listening ports (dial-back after a restart, node._remember_dialback)
    return l
