"""Mobile-data links spare the radio (27.12.2026, task 21c9).

Real failure: the Phone A phone (Phone A, mobile data, WireGuard to the VPS and the Laptop) lost 12-18 % battery an hour at
night from the day BYTE ran on it (3.5 % before). The VPS saw 15 kB/s both ways around the clock: a 48 kB throughput probe
every 30 s per link plus a heartbeat every 2 s kept the LTE modem awake. On an internet link the heartbeat is now 5 s (the
link is dead after 15 s) and the 48 kB probe goes once in MEASURE_BULK_INTERNET_S.
"""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import node as nodemod  # noqa: E402


class FakeLink:
    def __init__(self, kind, way=None):
        self.kind, self.way, self.open = kind, way, True
        self.sent, self.rtt_ms, self.kbit = [], None, None
        self.peer = {"name": "P"}
        self.bytes_in = 1
        self.last_rx = time.time()
        self.hb_tx = 0
        self._measure_times = {}
        self._measure_event = threading.Event()

    def last_life(self):
        return time.time()

    def send(self, msg, payload=b"", wait=True):
        self.sent.append((msg, len(payload)))
        if msg.get("nr") in (0, 1):   # the neighbour answers at once
            self._measure_times[msg["nr"]] = time.time()
            self._measure_event.set()
        return True


class N(nodemod.Node):
    internet_transport = True


class Sparing(unittest.TestCase):
    def test_internet_way(self):
        self.assertTrue(nodemod.Node.internet_way(FakeLink("internet")))
        self.assertTrue(nodemod.Node.internet_way(FakeLink("wifi", "internet")))   # WireGuard dialed as wifi
        self.assertFalse(nodemod.Node.internet_way(FakeLink("wifi", "wifi")))
        self.assertFalse(nodemod.Node.internet_way(FakeLink("bluetooth")))

    def beats(self, l, seconds):
        n = N.__new__(N)
        n.links = {1: l}
        n.nearby = None
        n.event = lambda *a, **k: None
        n.silence_limit = lambda x: 1e9
        n.internet_links = lambda: []
        real = time.time
        t = [real()]
        nodemod.time.time = lambda: t[0]
        try:
            for _ in range(seconds * 2):
                n.heartbeat_once()
                t[0] += 0.5
        finally:
            nodemod.time.time = real
        return sum(1 for m, _ in l.sent if m.get("nr") == "hb")

    def test_heartbeat_rate(self):
        self.assertEqual(self.beats(FakeLink("internet"), 20), 4)           # every 5 s
        self.assertEqual(self.beats(FakeLink("wifi", "internet"), 20), 4)
        self.assertEqual(self.beats(FakeLink("wifi", "wifi"), 20), 10)      # a local Wi-Fi keeps its 2 s
        self.assertGreater(nodemod.LINK_DEAD_SLOW["internet"], 2 * nodemod.HEARTBEAT_INTERNET_S)

    def test_bulk_probe_rare(self):
        n = nodemod.Node.__new__(nodemod.Node)
        n.running, n.measurements = True, []
        n._note_measurement = lambda m: None
        sleeps = []
        real = nodemod.time.sleep

        def stop(s):
            sleeps.append(s)
            if len(sleeps) >= nodemod.MEASURE_ECO_S + 29:   # a round of the eco wait (task 5ad1: 300 s), then 29 s of the next
                l.open = False
        l = FakeLink("internet")
        nodemod.time.sleep = stop
        try:
            n._measure(l)
        finally:
            nodemod.time.sleep = real
        big = [x for x in l.sent if x[1]]
        self.assertEqual(len(big), 1)            # the first round probes (nothing measured yet) ...
        self.assertEqual(len(l.sent), 3)         # ... small ping, small ping + probe, and in the second round only the small ping (after MEASURE_ECO_S)
        self.assertIsNotNone(l.kbit)
        self.assertIsNotNone(l.rtt_ms)


if __name__ == "__main__":
    unittest.main()
