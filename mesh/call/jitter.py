"""Jitter buffer for BYTE calls: voice frames arrive unevenly (Wi-Fi, Bluetooth, several hops), they are played evenly.

Frames are numbered in 20 ms steps (a 60 ms packet covers three steps). The buffer holds frames until their play time,
which lies `target` ms behind the newest arrival. The target follows the measured jitter (RFC 3550 style estimate):
target = 2 x jitter + one packet, at least 40 ms, at most 400 ms. A gap gets concealment from the decoder. Only a standing
excess is dropped: when even the lowest fill of the last second lay more than one packet over the target (a way that delivers in
bursts, a phone hotspot, fills and empties the buffer all the time; dropping at every peak cut 24 % of the voice).
"""
import threading
import time

from .codec import STEP_MS

MIN_MS, MAX_MS = 40, 400


class Jitter:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.frames = {}          # step number -> (packet payload, steps in the packet, offset in the packet)
        self.next = None          # next step to play
        self.jitter_ms = 0.0
        self.packet_ms = STEP_MS
        self._transit = None
        self.started = False
        self.lost = self.late = self.dropped = self.received = 0
        self._lows = []           # buffer fill (ms) at each of the last 50 plays: the lowest one is the standing excess

    def target_ms(self):
        return max(MIN_MS, min(MAX_MS, 2 * self.jitter_ms + self.packet_ms))

    def depth_ms(self):
        with self.lock:
            if self.next is None or not self.frames:
                return 0
            return (max(self.frames) - self.next + 1) * STEP_MS

    def put(self, seq, steps, sent_ms, payload):
        """seq = first 20 ms step of the packet, steps = how many steps it carries, sent_ms = sender's clock."""
        t = self.clock() * 1000
        with self.lock:
            self.received += 1
            self.packet_ms = steps * STEP_MS
            transit = t - sent_ms
            if self._transit is not None and abs(transit - self._transit) < 10000:   # RFC 3550: J += (|D| - J) / 16
                self.jitter_ms += (abs(transit - self._transit) - self.jitter_ms) / 16   # (a 32-bit stamp wrap is skipped)
            self._transit = transit
            if self.next is not None and seq + steps <= self.next:
                self.late += 1
                return
            for i in range(steps):
                self.frames[seq + i] = (payload, steps, i)
            if self.next is None:
                self.next = seq

    def pop(self):
        """Called every 20 ms by the player: (payload, steps, offset) to play, None = gap (conceal), or "wait"."""
        with self.lock:
            if self.next is None:
                return "wait"
            depth = (max(self.frames) - self.next + 1) * STEP_MS if self.frames else 0
            if not self.started:
                if depth < self.target_ms():
                    return "wait"
                self.started = True
            self._lows = (self._lows + [depth])[-50:]
            excess = min(self._lows) - self.target_ms()
            if len(self._lows) == 50 and excess > self.packet_ms:   # behind for a whole second: catch up once
                n = int(excess // STEP_MS)
                for _ in range(n):
                    if not self.frames:
                        break
                    self.frames.pop(self.next, None)
                    self.next += 1
                    self.dropped += 1
                self._lows = []
            f = self.frames.pop(self.next, None)
            self.next += 1
            if f is None:
                if not self.frames:   # nothing more came: wait again until the buffer is filled (no endless concealment)
                    self.started = False
                    self.next -= 1
                    return "wait"
                self.lost += 1
            return f

    def stats(self):
        return {"jitter_ms": round(self.jitter_ms, 1), "target_ms": round(self.target_ms()), "buffer_ms": self.depth_ms(),
                "received": self.received, "lost": self.lost, "late": self.late, "dropped": self.dropped}
