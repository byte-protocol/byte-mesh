"""BYTE over SMS: any normal phone without internet carries sealed BYTE messages from person to person (relay chain).

Only the carrier network is used. Two encodings, same frame:
- data SMS (binary, 140 byte limit, to an app port): `sendDataMessage` on Android, 133 bytes of frame per segment
- text SMS (fallback, GSM 7-bit alphabet): the frame as base64, 160 chars = 119 bytes per segment

Frame = tag(4) + message id(2) + index(1) + total(1) + payload. The tag is derived from the recipient's BYTE key, so a
phone recognises its own frames without anybody learning who is meant; a relay forwards frames whose tag belongs to
a known next hop. Content is sealed end to end (X25519 + ChaCha20-Poly1305) and signed by the sender inside the seal.
One XOR parity segment per message repairs one lost segment (SMS is not guaranteed). The phone number lives only on the
device (SmsBook), never in the mesh. Cost guard: daily limit, and the owner confirms the cost before the first send.
"""
import base64
import json
import os
import re
import time

from . import numberplan
from .crypto import CryptoError, Sealer, hkdf, seal, verify

PORT = 9477                 # data SMS port (destination port in the SMS user data header)
SEG_DATA = 124              # payload bytes per segment (parity frame 8 + 1 + 124 = 133 = 140 - 7 byte port header)
SEG_TEXT = 110              # payload bytes per text segment (frame 118 -> 160 base64 chars incl. parity length byte)
HEADER = 8
MAX_SEGMENTS = 12           # payload up to ~1.4 kB (receipts, chat, small data), no files over SMS
PURPOSE = b"BYTE-sms"
RELAY_MAX = 200             # frames for other phones kept for forwarding (strangers can text this number)


def tag_for(pub_hex: str) -> bytes:
    return hkdf(bytes.fromhex(pub_hex), b"BYTE-sms-tag", 4)


def pack_message(sender_signing, to_pub_hex: str, body: bytes) -> bytes:
    """Sealed message: only the recipient can read it and see who wrote it."""
    sig = bytes.fromhex(sender_signing.sign(b"BYTE-sms|" + bytes.fromhex(to_pub_hex) + body))
    return seal(to_pub_hex, bytes.fromhex(sender_signing.id) + sig + body, PURPOSE)


def open_message(sealer: Sealer, data: bytes):
    """-> (sender id hex, body). Raises CryptoError when not for us, tampered with or wrongly signed."""
    clear = sealer.open(data, PURPOSE)
    if len(clear) < 96:
        raise CryptoError("message too short")
    sender, sig, body = clear[:32].hex(), clear[32:96], clear[96:]
    if not verify(sender, b"BYTE-sms|" + bytes.fromhex(sealer.pub) + body, sig.hex()):
        raise CryptoError("invalid signature")
    return sender, body


def split(sealed: bytes, to_pub_hex: str, seg: int = SEG_DATA, mid: bytes | None = None) -> list:
    """Segments of one message; the last frame is the parity (length of the last data segment + XOR of all)."""
    parts = [sealed[i:i + seg] for i in range(0, len(sealed), seg)] or [b""]
    if len(parts) > MAX_SEGMENTS:
        raise ValueError("too big for SMS (max %d segments)" % MAX_SEGMENTS)
    mid = mid or os.urandom(2)
    tag, n = tag_for(to_pub_hex), len(parts)
    parity = bytearray(seg)
    for p in parts:
        for i, b in enumerate(p):
            parity[i] ^= b
    frames = [tag + mid + bytes([i, n]) + p for i, p in enumerate(parts)]
    frames.append(tag + mid + bytes([n, n]) + bytes([len(parts[-1])]) + bytes(parity))
    return frames


def to_text(frame: bytes) -> str:
    return base64.b64encode(frame).decode()


def from_text(text: str) -> bytes:
    return base64.b64decode(text.strip(), validate=True)


class Reassembly:
    """Collects segments per message id; returns the sealed message once complete (repairs one lost segment)."""

    def __init__(self, my_pub_hex: str, hold: int = 6 * 3600):
        self.tag, self.hold, self.parts = tag_for(my_pub_hex), hold, {}

    def add(self, frame: bytes, now: float | None = None):
        """-> sealed bytes when complete, 'forward' when the tag is not ours, else None."""
        now = now or time.time()
        for k in [k for k, v in self.parts.items() if now - v["t"] > self.hold]:
            del self.parts[k]
        if len(frame) < HEADER:
            return None
        if frame[:4] != self.tag:
            return "forward"
        mid, i, n = frame[4:6], frame[6], frame[7]
        if n < 1 or n > MAX_SEGMENTS or i > n:
            return None
        e = self.parts.setdefault(mid, {"t": now, "n": n, "seg": {}})
        if e["n"] != n:
            return None
        e["seg"][i] = frame[HEADER:]
        seg = e["seg"]
        missing = [j for j in range(n) if j not in seg]
        if len(missing) == 1 and n in seg:
            if not seg[n]:
                del self.parts[mid]   # an empty parity frame: not one of our messages
                return None
            last_len, par = seg[n][0], bytearray(seg[n][1:])
            if any(len(seg[j]) > len(par) for j in seg if j != n) or last_len > len(par):
                del self.parts[mid]   # a data segment longer than the parity: not one of our messages (fuzzing 29.12.2026)
                return None
            for j in range(n):
                for x, b in enumerate(seg.get(j, b"")):
                    par[x] ^= b
            seg[missing[0]] = bytes(par[:last_len] if missing[0] == n - 1 else par)
        elif missing:
            return None
        del self.parts[mid]
        return b"".join(seg[j] for j in range(n))


def check_number(number, home=None) -> str:
    """-> E.164 for an ordinary number of the home country, otherwise ValueError (mesh/numberplan.py). No home country
    chosen = no number at all: there is no factory home country."""
    return numberplan.check(number, home)


class SmsBook:
    """BYTE key -> phone number of a neighbour. Only on this device, never sent into the mesh."""

    def __init__(self, path: str):
        self.path = path
        try:
            with open(path) as f:
                self.d = json.load(f)
        except (OSError, ValueError):
            self.d = {"numbers": {}, "confirmed": False, "log": {}}

    def _save(self):
        with open(self.path, "w") as f:
            json.dump(self.d, f)

    @property
    def home(self):
        """The home country this device's user picked (ISO code), None = not chosen yet."""
        return self.d.get("home") or None

    def set_home(self, iso):
        """None/"" = no home country; numbers saved for another country stay saved but are never used (outbox checks)."""
        self.d["home"] = numberplan.home_ok(iso) if iso else None
        self._save()

    def set_number(self, pub_hex: str, number: str):
        self.d["numbers"][pub_hex] = check_number(number, self.home)
        self._save()

    def number(self, pub_hex: str):
        return self.d["numbers"].get(pub_hex)

    def confirm_cost(self):
        self.d["confirmed"] = True
        self._save()


class CostGuard:
    """Per-day segment limit and cost confirmation: nothing is sent before the owner has accepted that SMS may cost."""

    def __init__(self, book: SmsBook, per_day: int = 20):
        self.book, self.per_day = book, per_day

    def allow(self, segments: int, today: str | None = None) -> bool:
        today = today or time.strftime("%Y-%m-%d")
        if not self.book.d["confirmed"]:
            return False
        used = self.book.d["log"].get(today, 0)
        if used + segments > self.per_day:
            return False
        self.book.d["log"] = {today: used + segments}
        self.book._save()
        return True


class SmsWay:
    """Node side of the way: outbox (number, frame) pairs for the phone app, inbox from the frames the app received."""

    def __init__(self, signing, sealer: Sealer, book: SmsBook, guard: CostGuard):
        self.signing, self.sealer, self.book, self.guard = signing, sealer, book, guard
        self.re = Reassembly(sealer.pub)
        self.relay = []          # frames for other tags: forwarded when a number is known for the next hop

    def outbox(self, to_pub_hex: str, body: bytes):
        """-> list of (number, frame) or None when no number, cost not confirmed or daily limit reached."""
        number = self.book.number(to_pub_hex)
        try:
            number = check_number(number, self.book.home) if number else None    # also numbers saved before the check or the home
        except ValueError:
            number = None
        if not number:
            return None
        frames = split(pack_message(self.signing, to_pub_hex, body), to_pub_hex)
        return [(number, f) for f in frames] if self.guard.allow(len(frames)) else None

    def inbox(self, frame_b64: str):
        """One received data SMS (base64 as the app spools it) -> (sender id, body) when a message is complete."""
        try:
            r = self.re.add(base64.b64decode(frame_b64, validate=True))
        except ValueError:
            return None
        if r == "forward":
            self.relay.append(frame_b64)
            del self.relay[:-RELAY_MAX]          # anybody can text this phone: keep only the newest frames
            return None
        if isinstance(r, bytes):
            try:
                return open_message(self.sealer, r)
            except CryptoError:
                return None
        return None
