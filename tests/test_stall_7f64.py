"""A node that is alive but stuck heals itself (task 7f64, 31.12.2026, mesh/stall.py).

The phone B's node (0.178) stood still at 20:43: readers stuck in a message, every link cut a minute later as silent, each
new link stuck in its first frames, the neighbour's address refused for «8 handshakes in progress», 340 sleeping threads,
no dump, no restart for 17 minutes. Here: the stall watch dumps every thread after DUMP_S and ends the process after
EXIT_S (bounded per hour); the listener frees its per-address handshake count right after the handshake, not after the
first frames; a stray pong no longer kills the measuring thread of a link; the heartbeat names a busy reader of its own.

python -I -X utf8 -m unittest discover -s tests -p test_stall_7f64.py
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # the suite runs with -t .: the helpers of other test modules

from mesh import node as nodemod, stall  # noqa: E402
from test_akku_5ad1 import L, node as beat_node  # noqa: E402
from test_audit_dc24_relay import node as real_node  # noqa: E402


class FakeNode:
    def __init__(self, folder):
        self.data_dir = folder
        self.name = "BYTE-Test01"
        self.links = {}
        self.events = []
        self.saved = 0
        self._event_wake = threading.Event()

    def event(self, type_, text, **kw):
        self.events.append((type_, text))

    def save_ledger(self):
        self.saved += 1


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def link(name, kind="wifi", busy=False):
    l = L(kind, kind, id_=name)
    l.peer = {"name": name}
    l.busy = busy
    return l


class Watch(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-7f64-")
        self.n = FakeNode(self.folder)
        self.clock = Clock()
        self.exits = []
        self.w = stall.StallWatch(self.n, exit_fn=self.exits.append, clock=self.clock)
        stall.FLUSH_WAIT_S, self._flush = 0.0, stall.FLUSH_WAIT_S

    def tearDown(self):
        stall.FLUSH_WAIT_S = self._flush
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_nothing_stuck_nothing_happens(self):
        a = link("A", busy=self.clock() - 5)   # a reader on a message for 5 s: normal
        self.w.reader_begin(a)
        self.assertEqual(self.w.check(), 0.0)
        self.assertEqual(self.w.dumps, 0)
        self.assertFalse(os.path.exists(self.w.path()))
        self.assertEqual(self.exits, [])

    def test_reader_stuck_a_minute_gives_a_dump_once(self):
        a = link("A", busy=self.clock() - stall.DUMP_S - 1)
        self.w.reader_begin(a)
        self.n.links = {"A": a}
        self.assertGreaterEqual(self.w.check(), stall.DUMP_S)
        self.assertEqual(self.w.dumps, 1)
        with open(self.w.path(), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("reader of A (wifi) busy for 61 s", text)
        self.assertIn("--- thread MainThread", text)
        self.assertIn("test_stall_7f64.py", text, "whole stacks, not six frames")
        self.assertIn("A kind=wifi open=True busy=61 s", text)
        self.assertEqual([t for t, _ in self.n.events], ["stall"])
        self.assertIn("thread dump in stall.txt", self.n.events[0][1])
        dated = [x for x in os.listdir(self.folder) if x.startswith("stall-") and x.endswith(".txt") and x != "stall-restarts.json"]
        self.assertEqual(len(dated), 1)
        self.clock.t += 30   # still stuck, half a minute later: no second dump yet (DUMP_EVERY_S)
        self.w.check()
        self.assertEqual(self.w.dumps, 1)
        self.assertEqual(self.exits, [], "a minute is a dump, not a restart")

    def test_sync_stuck_counts_too(self):
        a = link("A")
        self.w.sync_begin(a)
        self.clock.t += stall.DUMP_S + 2
        self.assertEqual([(w, l.peer["name"]) for w, l, _ in self.w.stuck()], [("sync", "A")])
        self.w.sync_end(a)
        self.assertEqual(self.w.stuck(), [])

    def test_three_minutes_restarts_the_node(self):
        a = link("A", busy=self.clock() - stall.EXIT_S)
        self.w.reader_begin(a)
        self.w.note_refused("192.168.137.1")
        self.w.check()
        self.assertEqual(self.exits, [stall.EXIT_CODE])
        self.assertEqual(self.n.saved, 1, "the ledger is saved before the end")
        kinds = [t for t, _ in self.n.events]
        self.assertEqual(kinds, ["stall", "stall"])
        self.assertIn("node restarts itself (exit 4)", self.n.events[1][1])
        self.assertIn("1 connection(s) refused for too many handshakes", self.n.events[0][1])
        self.assertEqual(len(self.w.restarts()), 1)
        self.assertTrue(os.path.exists(self.w.path()))
        self.assertTrue(self.w.exiting)
        self.assertEqual(self.w.check(), 0.0, "after the exit call nothing else happens")

    def test_restarts_are_bounded_per_hour(self):
        with open(os.path.join(self.folder, "stall-restarts.json"), "w", encoding="utf-8") as f:
            json.dump([self.clock() - 100, self.clock() - 200, self.clock() - 300], f)
        a = link("A", busy=self.clock() - stall.EXIT_S - 5)
        self.w.reader_begin(a)
        self.w.check()
        self.assertEqual(self.exits, [], "the fourth restart within an hour does not happen")
        self.assertEqual(self.w.dumps, 1)
        self.assertIn("NOT restarting: 3 self-restarts", self.w.last_why)
        self.clock.t += stall.RESTART_WINDOW_S   # an hour later the count is clear again
        self.w.last_dump = 0
        self.w.check()
        self.assertEqual(self.exits, [stall.EXIT_CODE])

    def test_restart_waits_for_a_hung_save_only_so_long(self):
        hang = threading.Event()
        self.n.save_ledger = hang.wait
        stall.SAVE_WAIT_S, keep = 0.2, stall.SAVE_WAIT_S
        try:
            a = link("A", busy=self.clock() - stall.EXIT_S)
            self.w.reader_begin(a)
            t0 = time.time()
            self.w.check()
            self.assertLess(time.time() - t0, 3)
            self.assertEqual(self.exits, [stall.EXIT_CODE])
        finally:
            stall.SAVE_WAIT_S = keep
            hang.set()

    def test_a_hung_event_lock_does_not_stop_the_restart(self):
        gate = threading.Event()
        self.n.event = lambda *a, **k: gate.wait()   # node.event waits for the stuck lock for ever
        a = link("A", busy=self.clock() - stall.EXIT_S)
        self.w.reader_begin(a)
        t0 = time.time()
        self.w.check()
        gate.set()
        self.assertEqual(self.exits, [stall.EXIT_CODE])
        self.assertLess(time.time() - t0, 10)

    def test_state_and_report(self):
        a = link("A", busy=self.clock() - 70)
        self.w.reader_begin(a)
        st = self.w.state()
        self.assertEqual(st["stuck"], [{"what": "reader", "name": "A", "kind": "wifi", "s": 70}])
        self.assertEqual((st["dumps"], st["restarts_hour"], st["exit_s"]), (0, 0, stall.EXIT_S))
        self.assertIsNone(self.w.report()["text"])
        self.w.check()
        self.assertIn("BYTE node stall dump", self.w.report()["text"])

    def test_old_dumps_are_pruned(self):
        a = link("A", busy=self.clock() - 70)
        self.w.reader_begin(a)
        for i in range(stall.STALL_KEEP + 3):
            with open(os.path.join(self.folder, f"stall-2026010{i}-000000.txt"), "w") as f:
                f.write("old")
        self.w.check()
        dated = [x for x in os.listdir(self.folder) if x.startswith("stall-") and x.endswith(".txt")]
        self.assertEqual(len(dated), stall.STALL_KEEP)


class Heartbeat(unittest.TestCase):
    def test_busy_reader_is_named_and_the_watch_runs(self):
        l = L("wifi", "wifi")
        l.busy = time.time() - nodemod.BUSY_MAX_S - 5   # my reader on one message for over a minute
        l.last_rx = time.time() - 100
        l.close = lambda: setattr(l, "open", False)
        n = beat_node(l)
        n.data_dir = tempfile.mkdtemp(prefix="byte-7f64-hb-")
        self.addCleanup(shutil.rmtree, n.data_dir, True)
        said = []
        n.event = lambda t, text, **k: said.append((t, text))
        n.stall = stall.StallWatch(n, exit_fn=lambda c: None)
        n.stall.reader_begin(l)
        n.heartbeat_once()
        self.assertFalse(l.open)
        self.assertIn("my own reader busy for 65 s: the node, not the way", said[0][1])
        self.assertEqual(n.stall.dumps, 1, "the watch ran from the heartbeat and dumped")


class StrayPong(unittest.TestCase):
    def test_measure_survives_a_stray_pong(self):
        l = L("wifi", "wifi")
        l.sock, l.kbit, l.rtt_ms = None, None, None
        l.peer = {"name": "P"}

        class Fake:
            running = True
            measurements = []

            def _note_measurement(self, m):
                self.measurements.append(m)
        n = Fake()
        n._measure_wait = nodemod.Node._measure_wait

        def pong(nr):
            l._measure_times[nr] = time.time()
            l._measure_event.set()

        def answerer():
            while not hasattr(l, "_measure_event"):
                time.sleep(0.01)
            time.sleep(0.05)
            pong(0)                 # the answer to probe 0
            time.sleep(0.1)
            pong(0)                 # a STRAY pong 0 (the late answer to an earlier probe): no key 1 yet
            time.sleep(0.1)
            pong(1)                 # the real answer to the 48 kB probe
            time.sleep(0.2)
            l.open = False
        threading.Thread(target=answerer, daemon=True).start()
        nodemod.Node._measure(n, l)   # returns once the link closed; before 7f64 it died with KeyError: 1
        self.assertEqual(len(n.measurements), 1)
        self.assertIsNotNone(l.kbit)
        self.assertIsNotNone(l.rtt_ms)

    def test_measure_wait_times_out(self):
        l = L()
        l._measure_times, l._measure_event = {}, threading.Event()
        self.assertFalse(nodemod.Node._measure_wait(l, 1, 0.05))
        l._measure_times[1] = 1.0
        self.assertTrue(nodemod.Node._measure_wait(l, 1, 0.05))


class ListenerCount(unittest.TestCase):
    """The per-address handshake count is free right after the handshake, even when the first frames hang."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-7f64-listen-")
        self.r = real_node(self.folder, "R")

    def tearDown(self):
        self.r.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_count_freed_after_handshake_not_after_sync(self):
        ip = "203.0.113.9"
        gate, synced = threading.Event(), threading.Event()
        hs = []

        class FakeSock:
            def getpeername(self):
                return (ip, 40000)

            def close(self):
                pass

        class FakeLink:
            def __init__(self, i):
                self.id, self.kind, self.open, self.sock = f"{i:02d}" * 32, "wifi", True, FakeSock()
                self.peer, self.version, self.kbit, self.rtt_ms, self.way = {"id": self.id, "name": f"N{i}"}, {}, None, None, "wifi"
                self.bytes_in = self.bytes_out = 0
                self.last_rx = self.since = time.time()

            def receive(self):
                gate.wait()
                raise ConnectionError("test over")

            def send(self, *a, **k):
                return True

            def close(self):
                self.open = False

            def last_life(self):
                return self.last_rx

        def fake_handshake(sock, me, key, initiator, kind, address):
            hs.append(address)
            return FakeLink(len(hs))

        def hanging_sync(l, kind, initiator):
            synced.set()
            gate.wait()   # the stall of the phone B: the first frames never leave

        with mock.patch.object(nodemod, "handshake", fake_handshake), \
                mock.patch.object(self.r, "_link_sync", hanging_sync), \
                mock.patch.object(self.r, "_remember_dialback", lambda l: None), \
                mock.patch.object(self.r.hub, "blocks", lambda *a: None):
            for _ in range(nodemod.HANDSHAKES_PER_IP_MAX + 2):   # more connections than the per-address bound
                self.assertIsNone(self.r._inbound_refused(ip), "the count is free again after each handshake")
                threading.Thread(target=self.r._inbound, args=(FakeSock(), "wifi", (ip, 40000)), daemon=True).start()
                self.assertTrue(synced.wait(5))
                synced.clear()
            self.assertEqual(self.r._handshakes.get(ip, 0), 0)
            self.assertEqual(len(hs), nodemod.HANDSHAKES_PER_IP_MAX + 2)
            self.assertEqual(len(self.r.stall.syncs), nodemod.HANDSHAKES_PER_IP_MAX + 2, "every hanging sync is watched")
            gate.set()
            end = time.time() + 5
            while self.r.stall.syncs and time.time() < end:
                time.sleep(0.05)
            self.assertEqual(self.r.stall.syncs, {})

    def test_failed_handshake_frees_the_count_once(self):
        ip = "203.0.113.10"

        class Sock:
            def close(self):
                pass

        def bad(*a, **k):
            raise ValueError("bad hello")
        with mock.patch.object(nodemod, "handshake", bad):
            self.assertIsNone(self.r._inbound_refused(ip))
            self.r._inbound(Sock(), "wifi", (ip, 1))
        self.assertEqual(self.r._handshakes.get(ip, 0), 0)
        self.assertNotIn(ip, self.r._handshakes)


if __name__ == "__main__":
    unittest.main()
