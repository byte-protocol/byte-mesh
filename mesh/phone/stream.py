"""A reliable byte stream over the voice line, shaped like a socket so that mesh.link.handshake and Link run on it unchanged.

Data frames (type 0) carry a running index and up to DATA bytes; ack frames (type 1) carry the next expected index and a bitmap
of the 16 after it. A burst = up to FRAMES frames (mesh.phone.frames); lost or damaged frames are sent again (selective repeat).
The audio side is any `line` with send(samples) and recv(timeout) -> samples or None: the simulated line below, or the audio layer of
the phone (Bluetooth hands-free, cable). Nothing here opens a speaker or a microphone.
"""
import queue
import socket
import struct
import threading
import time

import numpy as np

from . import frames

DATA = frames.PAYLOAD - 5
WINDOW = 16


class PhoneSocket:
    def __init__(self, line, modem, ack_timeout=6.0):
        self.line, self.modem, self.ack_timeout = line, modem, ack_timeout
        self.cv = threading.Condition()
        self.chunks = []            # outgoing chunks by index
        self.acked = set()          # indexes the other side has
        self.base = 0               # lowest unacked index
        self.rx_parts = {}          # incoming chunks not yet in order
        self.rx_next = 0
        self.inbuf = bytearray()
        self.closed = False
        self.timeout = None
        self.airtime = 0.0          # seconds of audio we sent (virtual on the simulated line)
        self.bytes_in = self.bytes_out = 0
        self._need_ack = False
        for f in (self._rx_loop, self._tx_loop):
            threading.Thread(target=f, daemon=True).start()

    @property
    def rate_bps(self):
        """Payload rate to expect: raw modem rate minus frame overhead and ack turn-around (measured: about 55 %)."""
        return self.modem.rate * 0.55

    # -- socket surface -----------------------------------------------------------------------------------------
    def settimeout(self, t):
        self.timeout = t

    def setsockopt(self, *a):
        pass

    def sendall(self, data):
        with self.cv:
            if self.closed:
                raise BrokenPipeError("call ended")
            for i in range(0, len(data), DATA):
                self.chunks.append(bytes(data[i:i + DATA]))
            self.bytes_out += len(data)
            self.cv.notify_all()

    def recv(self, n):
        end = None if self.timeout is None else time.time() + self.timeout
        with self.cv:
            while not self.inbuf:
                if self.closed:
                    return b""
                left = None if end is None else end - time.time()
                if left is not None and left <= 0:
                    raise socket.timeout("timed out")
                self.cv.wait(left if left is None else min(left, 1.0))
            out = bytes(self.inbuf[:n])
            del self.inbuf[:n]
            return out

    def shutdown(self, how=None):
        self.close()

    def close(self):
        with self.cv:
            self.closed = True
            self.cv.notify_all()

    # -- burst layer ----------------------------------------------------------------------------------------------
    def _send(self, fr):
        x = frames.send_burst(self.modem, fr)
        self.airtime += len(x) / self.modem.fs
        self.line.send(x)

    def _tx_loop(self):
        while True:
            with self.cv:
                while not self.closed and not (self._need_ack or self._pending()):
                    self.cv.wait(0.5)
                if self.closed:
                    return
                ack = self._need_ack
                self._need_ack = False
                todo = self._pending()[:frames.FRAMES - (1 if ack else 0)]   # the ack frame always fits in the burst
                payload = [(0, bytes([0]) + struct.pack(">I", i) + self.chunks[i]) for i in todo]
                if ack:
                    bits = sum(1 << k for k in range(WINDOW) if (self.rx_next + 1 + k) in self.rx_parts)
                    payload.insert(0, (1, bytes([1]) + struct.pack(">IH", self.rx_next, bits)))
            if payload:
                self._send([(i & 255, c) for i, c in payload])
                if todo:
                    with self.cv:  # wait for the ack (or the next burst from the other side) before repeating
                        self.cv.wait(self.ack_timeout if not self._acked_all(todo) else 0)

    def _pending(self):
        return [i for i in range(self.base, min(len(self.chunks), self.base + WINDOW)) if i not in self.acked][:frames.FRAMES] \
            if self.chunks else []

    def _acked_all(self, todo):
        return all(i in self.acked for i in todo)

    def _rx_loop(self):
        while not self.closed:
            x = self.line.recv(1.0)
            if x is None:
                continue
            got, _ = frames.receive_burst(self.modem, np.concatenate([x, np.zeros(int(self.modem.fs * 40), np.float32)]), frames.FRAMES)
            with self.cv:
                for _, c in got:
                    if c[:1] == b"\x00" and len(c) >= 5:
                        i = struct.unpack(">I", c[1:5])[0]
                        # the 8-bit frame number is only a check; the full index is inside the payload
                        if i >= self.rx_next and i not in self.rx_parts:
                            self.rx_parts[i] = c[5:]
                        self._need_ack = True
                    elif c[:1] == b"\x01" and len(c) >= 7:
                        nxt, bits = struct.unpack(">IH", c[1:7])
                        self.acked.update(range(0, nxt))
                        self.acked.update(nxt + 1 + k for k in range(WINDOW) if bits >> k & 1)
                        while self.base in self.acked:
                            self.base += 1
                while self.rx_next in self.rx_parts:
                    d = self.rx_parts.pop(self.rx_next)
                    self.inbuf += d
                    self.bytes_in += len(d)
                    self.rx_next += 1
                self.cv.notify_all()


class SimLine:
    """Two ends of a simulated call: each burst goes through `channel` (samples -> samples, e.g. a speech codec) to the other end."""

    def __init__(self, channel=None, drop=0.0, seed=1):
        self.q = queue.Queue()
        self.peer = None
        self.channel, self.drop = channel or (lambda x: x), drop
        self.rng = np.random.default_rng(seed)

    @classmethod
    def pair(cls, channel=None, drop=0.0):
        a, b = cls(channel, drop, 1), cls(channel, drop, 2)
        a.peer, b.peer = b, a
        return a, b

    def send(self, x):
        if self.drop and self.rng.random() < self.drop:
            return
        pad = np.zeros(800, np.float32)
        self.peer.q.put(self.channel(np.concatenate([pad, x, pad])))

    def recv(self, timeout):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None
