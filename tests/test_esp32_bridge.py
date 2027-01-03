"""ESP32 route: a byte stream through a fake ESP32 (same rules as byte/esp32 ways.rs: serial send/frames, TCP 8481
lines, inbox of 16 frames that drops the oldest, frames cut at 1024 characters), with and without lost frames.

python -m unittest tests.test_esp32_bridge -v
"""
import hashlib
import json
import os
import random
import socket
import sys
import threading
import time
import unittest
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import esp32_bridge as eb  # noqa: E402


class FakeEsp32:
    """TCP 8481 for the device, a pyserial-like port for the PC. `loss` drops that share of frames in each direction."""

    def __init__(self, loss=0.0, seed=1):
        self.inbox, self.rnd, self.loss = deque(), random.Random(seed), loss
        self.lock = threading.Lock()
        self.clients, self.out = [], deque()
        self.dropped = self.overflow = 0
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _lost(self):
        if self.rnd.random() < self.loss:
            self.dropped += 1
            return True
        return False

    def _accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.clients.append(c)
            threading.Thread(target=self._read, args=(c,), daemon=True).start()

    def _read(self, c):
        buf = b""
        while True:
            try:
                d = c.recv(65536)
            except OSError:
                return
            if not d:
                return
            buf += d
            while b"\n" in buf:
                ln, buf = buf.split(b"\n", 1)
                data = json.loads(ln)["frame"][:1024]
                if self._lost():
                    continue
                with self.lock:
                    if len(self.inbox) >= 16:
                        self.inbox.popleft()
                        self.overflow += 1
                    self.inbox.append({"way": "wifi_ap", "from": "tcp:x", "data": data})

    # pyserial-like side
    def write(self, b):
        cmd = json.loads(b)
        if cmd["cmd"] == "send":
            n = 0
            if not self._lost():
                for c in self.clients:
                    c.sendall((json.dumps({"frame": cmd["data"]}) + "\n").encode())
                    n += 1
            self.out.append(json.dumps({"ok": True, "sent": n}))
        elif cmd["cmd"] == "frames":
            with self.lock:
                fr = list(self.inbox)
                self.inbox.clear()
            self.out.append(json.dumps({"ok": True, "frames": fr}))

    def readline(self):
        return (self.out.popleft() + "\n").encode() if self.out else b""

    def close(self):
        self.srv.close()


def sink(stop_after):
    """Local 'node': collects everything, answers with its own bytes; returns (server, result dict)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    res = {"got": bytearray()}

    def run():
        c, _ = srv.accept()
        c.sendall(res["reply"])
        while len(res["got"]) < stop_after:
            d = c.recv(65536)
            if not d:
                break
            res["got"] += d
        res["done"] = time.time()
    threading.Thread(target=run, daemon=True).start()
    return srv, res


class Esp32Bridge(unittest.TestCase):
    def stream(self, loss, size=64 * 1024, limit=60):
        esp = FakeEsp32(loss=loss)
        node, res = sink(size)
        res["reply"] = os.urandom(size // 2)
        pc = eb.Bridge(eb.SerialCarrier(esp), to=node.getsockname(), log=lambda t: None, poll=0.002)
        dev = eb.Bridge(eb.TcpCarrier("127.0.0.1", esp.port), listen=("127.0.0.1", 0), log=lambda t: None, poll=0.002)
        for b in (pc, dev):
            threading.Thread(target=b.run, args=(limit,), daemon=True).start()
        data = os.urandom(size)
        c = socket.create_connection(dev.listen)
        c.sendall(data)
        back, end = bytearray(), time.time() + limit
        c.settimeout(0.5)
        while len(back) < len(res["reply"]) and time.time() < end:
            try:
                back += c.recv(65536)
            except socket.timeout:
                pass
        while "done" not in res and time.time() < end:
            time.sleep(0.05)
        c.close()
        for b in (pc, dev):
            b.stop()
        esp.close()
        self.assertEqual(hashlib.sha256(bytes(res["got"])).hexdigest(), hashlib.sha256(data).hexdigest())
        self.assertEqual(bytes(back), res["reply"])
        self.assertEqual(esp.overflow, 0, "window must keep the 16-frame inbox from overflowing")
        return pc, dev, esp

    def test_64k_both_ways(self):
        pc, dev, _ = self.stream(0.0)
        self.assertEqual(pc.stats["resent"] + dev.stats["resent"], 0)

    def test_64k_with_lost_frames(self):
        old = eb.RTO
        eb.RTO = 0.3
        try:
            pc, dev, esp = self.stream(0.08)
        finally:
            eb.RTO = old
        self.assertGreater(esp.dropped, 0)
        self.assertGreater(pc.stats["resent"] + dev.stats["resent"], 0)

    def test_frames_fit_the_firmware(self):
        t = eb.encode("deadbeef", "D", 123456, 654321, os.urandom(eb.CHUNK))
        self.assertLessEqual(len(json.dumps(t)), 1024)
        self.assertEqual(eb.decode(t)[4].__len__(), eb.CHUNK)
        self.assertIsNone(eb.decode("hello"))


if __name__ == "__main__":
    unittest.main()
