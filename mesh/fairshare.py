"""Fair share per link: the one spam rule of BYTE (docs/FAIRSHARE.md).

Every node splits its forwarding capacity evenly among its direct neighbours. No fees, no proof of work, no account age,
no reputation: an account costs nothing, a link is what counts. Whoever floods only fills its own share.

- Capacity: `cfg["relay_capacity"]` bytes/s (default 4 MB/s, 0 = rule off). Every link (or gateway session) that sent
  something within the last ACTIVE_S seconds is "active" and gets capacity / active links. A link that uses less than
  that (idle, a bit of control chatter) leaves the rest to the busy ones (max-min fair, nothing reserved for silence).
- Each share is a token bucket. A frame over the share is not dropped but delayed in the reader thread of THAT link:
  TCP pushes back to the sender, the other links are not touched (their reader threads never wait).
- Counted: every frame a neighbour sends me (onions, replies it relays back, control frames: offers, ledger, names,
  ping ...) and the replies I produce for it as a destination (pages, internet exit). Not counted: replies to my own
  requests (my own downloads are not forwarding).
- Held onions (store and forward for an offline next hop): at most `cfg["held_cap"]` bytes in total (default 8 MB),
  of it at most held_cap / open links per origin link. Held onions whose return path expired (24 h) are dropped.
  Relays keep nothing else; files and messages live at the receiver (Republish is a deliberate choice, not here).
- Gateways (internet exit, web gateway) use the same buckets with their own key per incoming session:
  `node.fair.take(("web", session_id), nbytes)` before handling / after producing nbytes, `node.fair.forget(key)` at the end.
"""
import math
import threading
import time

ACTIVE_S = 2.0              # a link counts as active this long after its last frame
WINDOW_S = 1.0              # recent use of a link: bytes of about the last second (decaying)
BURST_S = 0.25              # a share may run ahead by this many seconds of its rate
MIN_BURST = 64 * 1024       # ... but at least this many bytes (one onion part always fits)
MAX_WAIT_S = 5.0            # longest single delay of a reader thread (the debt stays and is paid by the next frames)
DEFAULT_CAPACITY = 4_000_000
DEFAULT_HELD_CAP = 8_000_000


class FairShare:
    def __init__(self, node):
        self.node = node
        self.lock = threading.Lock()
        self.buckets = {}   # key -> [tokens, last refill, last seen, recent bytes (decaying)]
        self.delayed = {}   # key -> seconds this key had to wait (status, load test)

    def capacity(self):
        return int(self.node.cfg.get("relay_capacity", DEFAULT_CAPACITY))

    def _rate(self, b, t):
        return b[3] * math.exp(-(t - b[2]) / WINDOW_S) / WINDOW_S

    def _share(self, key, t):
        """Equal split, but a link using less than half of its equal part leaves the rest to the others: control
        chatter of quiet neighbours does not cut the share of a neighbour that really forwards. Busy links always
        split evenly (no matter how fast each one happens to be right now)."""
        left = self.capacity()
        others = sorted(self._rate(b, t) for k, b in self.buckets.items() if k != key and t - b[2] < ACTIVE_S)
        n = len(others) + 1
        for r in others:
            if 2 * r * n >= left:
                break
            left, n = left - r, n - 1
        return left / n

    def share(self, key=None):
        """Bytes/s the link `key` may use right now."""
        with self.lock:
            return self._share(key, time.time())

    def take(self, key, n):
        """Charges n bytes to the share of `key`; waits (in the caller's thread) while that share is overdrawn."""
        if self.capacity() <= 0 or n <= 0:
            return 0.0
        t = time.time()
        with self.lock:
            b = self.buckets.setdefault(key, [MIN_BURST, t, t, 0.0])
            rate = self._share(key, t)
            b[3] = b[3] * math.exp(-(t - b[2]) / WINDOW_S) + n
            b[2] = t
            b[0] = min(max(MIN_BURST, rate * BURST_S), b[0] + (t - b[1]) * rate) - n
            b[1] = t
            wait = -b[0] / rate if b[0] < 0 else 0.0
        if wait:
            wait = min(wait, MAX_WAIT_S)
            self.delayed[key] = self.delayed.get(key, 0.0) + wait
            time.sleep(wait)
        return wait

    def on_frame(self, l, header):
        """Called by the reader thread of link l after each frame: charges the wire bytes of the frame to l."""
        n = l.bytes_in - getattr(l, "fair_seen", 0)
        l.fair_seen = l.bytes_in
        if header.get("type") == "reply" and (l.id, header.get("rid")) in self.node.pending:
            return 0.0   # reply to my own request
        return self.take(l.id, n)

    def forget(self, key):
        with self.lock:
            self.buckets.pop(key, None)

    def held_by(self):
        """Held bytes per origin link (the neighbour that handed the onion to me), after dropping expired ones."""
        k, out = self.node, {}
        with k.lock:
            for to in list(k.held):
                keep = [(h, inner) for h, inner in k.held[to] if (to, h["rid"]) in k.circuits]
                if keep:
                    k.held[to] = keep
                else:
                    del k.held[to]
                for h, inner in keep:
                    origin = k.circuits[(to, h["rid"])]["back"]
                    out[origin] = out.get(origin, 0) + len(inner)
        return out

    def may_hold(self, origin, n):
        """May I store n more bytes for an offline next hop on behalf of neighbour `origin`?"""
        cap = int(self.node.cfg.get("held_cap", DEFAULT_HELD_CAP))
        per = self.held_by()
        per_link = cap / max(1, sum(1 for l in list(self.node.links.values()) if l.open))
        return sum(per.values()) + n <= cap and per.get(origin, 0) + n <= per_link

    def state(self):
        t = time.time()
        with self.lock:
            active = {str(k)[:16]: round(self._share(k, t)) for k, b in self.buckets.items() if t - b[2] < ACTIVE_S}
        return {"capacity": self.capacity(), "share": active,
                "held": self.held_by(), "delayed_s": {str(k)[:16]: round(v, 2) for k, v in self.delayed.items()}}
