"""One transfer layer for everything bigger than one packet (owner 15.12.2026 10:02/10:03).

«Load in pieces with a checksum per piece, resume after a break instead of from zero, several sources in turn,
total signature at the end» - for updates, shared files, and every later service that loads a file over BYTE (docs/TRANSFER.md).

- PieceFile: the receiving side. A file of known size and SHA-256 lands piece by piece in `<final>.part`; the pieces that
  arrived and passed their check are listed in `<final>.part.json`. A link that breaks, a source that goes away, an app
  restart: the next attempt asks only for the missing pieces. Each piece is checked on arrival (length, and its SHA-256 when
  the source sends one); at the end the whole file is checked against the SHA-256 the caller trusts (the signed release
  manifest, the signed file card). A file that fails the end check is deleted, never handed on.
- Sources: several sources take turns. A source that fails is rested for a while (2, 4, 8 ... up to 300 s) and the next
  one continues at the same piece; one that delivers is asked first next time. A source whose pieces passed their own
  checksum but broke the whole file (the piece hash comes from the same source) rests BAD_SOURCE_REST_S (task dc24: before,
  the download failed, started again and paid the relays again, and the source was never marked).
- piece_reply: the serving side, one piece plus its SHA-256 (the receiver checks it before writing).

The layer knows nothing about links, onions or prices: the caller passes a `fetch(source, index)` that returns
(bytes, sha256 hex or None) or raises / returns None when the source does not have it.
"""
import hashlib
import json
import os
import threading
import time


BAD_SOURCE_REST_S = 3600   # a source that delivered pieces of a file that failed the whole-file check rests this long


def piece_count(size, piece):
    return max(1, -(-int(size) // int(piece))) if size else 0


def piece_reply(path, index, piece):
    """(bytes, sha256 hex) of one piece of a file, or None when the index lies outside it."""
    size = os.path.getsize(path)
    if index < 0 or index * piece > size or (index * piece == size and size):
        return None
    with open(path, "rb") as f:
        f.seek(index * piece)
        raw = f.read(piece)
    return raw, hashlib.sha256(raw).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class PieceFile:
    """A file that arrives in pieces and survives breaks and restarts. Thread-safe."""

    def __init__(self, final, size, sha256, piece):
        self.final, self.size, self.sha, self.piece = final, int(size), str(sha256), int(piece)
        self.part, self.meta = final + ".part", final + ".part.json"
        self.n = piece_count(self.size, self.piece)
        self.lock = threading.Lock()
        self.have = set()
        self.by = {}       # piece index -> the source key that delivered it (kept in the list file; finish() needs it)
        self._unsaved = 0
        os.makedirs(os.path.dirname(final) or ".", exist_ok=True)
        try:
            with open(self.meta, encoding="utf-8") as f:
                m = json.load(f)
            if (m.get("size"), m.get("sha256"), m.get("piece")) == (self.size, self.sha, self.piece) \
                    and os.path.isfile(self.part) and os.path.getsize(self.part) == self.size:
                self.have = {int(i) for i in m.get("have", []) if 0 <= int(i) < self.n}
                self.by = {int(i): (tuple(k) if isinstance(k, list) else k) for i, k in (m.get("by") or {}).items()
                           if int(i) in self.have}
        except (OSError, ValueError, TypeError):
            pass
        if not self.have:   # nothing kept (new, other file, damaged list): start a fresh part of the full size
            with open(self.part, "wb") as f:
                f.truncate(self.size)
            self._save()

    def expected_len(self, i):
        return min(self.piece, self.size - i * self.piece)

    def missing(self):
        with self.lock:
            return [i for i in range(self.n) if i not in self.have]

    def got(self):
        with self.lock:
            return sum(self.expected_len(i) for i in self.have)

    def done(self):
        with self.lock:
            return len(self.have) == self.n

    def put(self, i, raw, piece_sha=None, source=None):
        """Writes one piece after its check. False = damaged (wrong length or checksum), nothing written. `source`: who
        delivered it (remembered for finish())."""
        if not 0 <= i < self.n or len(raw) != self.expected_len(i):
            return False
        if piece_sha and hashlib.sha256(raw).hexdigest() != piece_sha:
            return False
        with self.lock:
            with open(self.part, "r+b") as f:
                f.seek(i * self.piece)
                f.write(raw)
            self.have.add(i)
            if source is not None:
                self.by[i] = source
            self._unsaved += 1
            if self._unsaved >= 8 or len(self.have) == self.n:
                self._save()
        return True

    def _save(self):
        self._unsaved = 0
        tmp = self.meta + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"size": self.size, "sha256": self.sha, "piece": self.piece, "have": sorted(self.have),
                       "by": {str(i): k for i, k in self.by.items()}}, f)
        os.replace(tmp, self.meta)

    def save(self):
        with self.lock:
            if os.path.exists(self.part):   # dropped or finished: no list without its part
                self._save()

    def finish(self, sources=None):
        """All pieces here: the whole file against the trusted SHA-256. Returns the final path, or None (part deleted).
        `sources`: on a mismatch every source that delivered a piece is rested for BAD_SOURCE_REST_S there, so the next
        round takes the others (direct links) first."""
        if not self.done():
            return None
        if file_sha(self.part) != self.sha:
            with self.lock:
                bad = set(self.by.values())
            if sources is not None:
                for k in bad:
                    sources.fail(k, rest=BAD_SOURCE_REST_S)
            self.drop()
            return None
        os.replace(self.part, self.final)
        try:
            os.remove(self.meta)
        except OSError:
            pass
        return self.final

    def drop(self):
        with self.lock:
            self.have = set()
            self.by = {}
            for p in (self.part, self.meta):
                try:
                    os.remove(p)
                except OSError:
                    pass


class Sources:
    """Which source to ask next: the last good one first, failed ones rest (2 s doubling up to 300 s)."""

    def __init__(self, rest_max=300):
        self.rest_max = rest_max
        self.fails = {}    # source key -> (count, until)
        self.good = None
        self.lock = threading.Lock()

    def order(self, keys):
        now = time.time()
        with self.lock:
            ready = [k for k in keys if self.fails.get(k, (0, 0))[1] <= now]
        return sorted(ready, key=lambda k: (k != self.good, self.fails.get(k, (0, 0))[0]))

    def rest_left(self, keys):
        """Seconds until the first of `keys` may be asked again (0 = one is ready), None without keys."""
        now = time.time()
        with self.lock:
            left = [max(0.0, self.fails.get(k, (0, 0))[1] - now) for k in keys]
        return min(left) if left else None

    def ok(self, key):
        with self.lock:
            self.fails.pop(key, None)
            self.good = key

    def fail(self, key, rest=None):
        """`rest`: a fixed rest in seconds (a source that broke the whole file) instead of the doubling one."""
        with self.lock:
            c = self.fails.get(key, (0, 0))[0] + 1
            self.fails[key] = (c, time.time() + (float(rest) if rest else min(self.rest_max, 2 ** c)))
            if self.good == key:
                self.good = None


def pull(pf, sources, keys, fetch, on_piece=None, stop=None, rest_wait=30):
    """Loads the missing pieces of `pf` from the sources `keys` (in the order Sources picks), switching source on every
    failure and continuing at the same piece. fetch(key, i) -> (raw, sha or None) or None/raise = this source failed.
    When every source rests for a short while (at most `rest_wait` s), the round waits for the first one instead of ending:
    one neighbour over a slow way (the Phone A behind Bluetooth, 15.12.) otherwise stopped the round after its first
    miss and was asked again only a minute later.
    Returns True when every piece is here (the caller then calls pf.finish()), False when all sources failed this round."""
    try:
        for i in pf.missing():
            while True:
                if stop and stop():
                    return False
                ks = keys()
                order = sources.order(ks)
                if not order:
                    left = sources.rest_left(ks)
                    if left is None or left > rest_wait:
                        return False
                    time.sleep(min(1.0, left + 0.05))
                    continue
                k = order[0]
                try:
                    r = fetch(k, i)
                except Exception:   # noqa: BLE001 - link gone, timeout, refused: the next source continues
                    r = None
                if r and pf.put(i, r[0], r[1], k):
                    sources.ok(k)
                    if on_piece:
                        on_piece(k, i)
                    break
                sources.fail(k)
    finally:
        pf.save()   # the list of pieces that arrived, also when this round ends early
    return pf.done()
