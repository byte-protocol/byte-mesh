"""Link robustness (task 909d, findings G15 / N13 / N7 of the start check 23.12.2026):
- G15: a fixed address («connect») whose handshake keeps failing (a dead SSH forward accepts the TCP connection and drops
  it) is dialed with a doubling backoff up to 10 min, the log says it once; the next dial after a link is quick again;
- N13: a reply that cannot leave because the link closed meanwhile ends the thread quietly (no «Exception in thread»);
- N7: the neighbours' heartbeats carry their clock; status.clock says how far this clock is off, one event per change.

python -X utf8 -m unittest tests.test_link_robust -v
"""
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.05)
    return False


def stop(*nodes):
    for x in nodes:
        x.running = False
        for l in list(x.links.values()):
            l.close()


class DeadForward:
    """What a local SSH forward does when its far end is gone: accepts the TCP connection, then closes it at once."""

    def __init__(self, port):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(8)
        self.accepted = 0
        self.on = True
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while self.on:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.accepted += 1
            time.sleep(0.05)
            c.close()

    def close(self):
        self.on = False
        self.srv.close()


class Backoff(unittest.TestCase):
    def test_dial_wait_doubles_up_to_the_cap(self):
        self.assertEqual(Node.dial_wait(0), nodemod.DIAL_RETRY_S)
        self.assertEqual(Node.dial_wait(1), 2 * nodemod.DIAL_RETRY_S)
        self.assertEqual(Node.dial_wait(2), 4 * nodemod.DIAL_RETRY_S)
        self.assertEqual(Node.dial_wait(3), 8 * nodemod.DIAL_RETRY_S)
        self.assertEqual(nodemod.DIAL_BACKOFF_MAX_S, 60)   # 1 min since 0.108 (task 5194), 10 min before (0.109 test was stale)
        self.assertEqual(Node.dial_wait(4), nodemod.DIAL_BACKOFF_MAX_S)   # 64 s would be past the cap
        self.assertEqual(Node.dial_wait(8), nodemod.DIAL_BACKOFF_MAX_S)
        self.assertEqual(Node.dial_wait(500), nodemod.DIAL_BACKOFF_MAX_S)   # no overflow for a week of failures

    def test_dead_address_is_dialed_less_and_said_once(self):
        """The PC node dialed two dead forwards every ~3.5 s for hours (2066 «rejected» lines in 2 h). With the backoff a
        dead address gets 1, 2, 4, 8 … s (scaled down here), the log has the first rejection and one backoff line, and
        the moment a real node listens there the link comes up and the counter is back at 0."""
        folder = tempfile.mkdtemp()
        dead = DeadForward(19931)
        k = Node(make_config(folder, "Dialer", 19930, connect=[{"host": "127.0.0.1", "port": 19931, "kind": "internet"}]))
        try:
            with mock.patch.object(nodemod, "DIAL_RETRY_S", 0.5):   # waits 1, 2, 4, 8 s instead of 8, 16, 32, 64
                k.start()
                adr = "127.0.0.1:19931"
                self.assertTrue(wait(lambda: k.dial_state.get(adr, {}).get("fails", 0) >= 4, 12))
                refused = [e["text"] for e in k.events if e["type"] == "refused"]
                self.assertEqual(len(refused), 2, refused)   # the first rejection, then the one backoff line
                self.assertIn("rejected", refused[0])
                self.assertIn("no link after 3 tries", refused[1])
                self.assertLessEqual(dead.accepted, 5)       # 4-5 dials in ~10 s, not 3 per 10 s for ever
                st = k.dial_state[adr]
                self.assertGreater(st["next"], time.time())  # waiting for the next try
                # a real node takes the port: the next dial links, the counter resets, the log says «connected»
                dead.close()
                srv = Node(make_config(folder, "Server", 19932, listen=[{"host": "127.0.0.1", "port": 19931, "kind": "internet"}]))
                srv.start()
                try:
                    self.assertTrue(wait(lambda: srv.signing_key.id in k.links and k.links[srv.signing_key.id].open, 25))
                    self.assertTrue(wait(lambda: k.dial_state[adr]["fails"] == 0, 10))
                    self.assertTrue(any(e["type"] == "connected" for e in k.events))
                    self.assertEqual(len([e for e in k.events if e["type"] == "refused"]), 2)   # nothing more was logged
                finally:
                    stop(srv)
        finally:
            dead.close()
            stop(k)
            shutil.rmtree(folder, ignore_errors=True)


class ClosedLink(unittest.TestCase):
    """N13: `_destination` answers over a link that closed in the meantime: no exception leaves the thread."""

    def test_reply_over_a_closed_link_ends_quietly(self):
        folder = tempfile.mkdtemp()
        k = Node(make_config(folder, "Target", 19933))
        try:
            calls = []

            def send(header, raw=b"", wait=True):
                calls.append(header)
                raise OSError("link closed")

            l = types.SimpleNamespace(id="ab" * 32, open=False, kind="wifi", peer={"name": "Gone"}, sock=None, send=send)
            s = {"request": {"kind": "unknown"}, "reply_key": "00" * 32}
            k._destination(l, {"rid": "r1"}, s, b"", 0, 0)   # raises nothing (before: OSError «link closed» killed the thread)
            self.assertEqual(len(calls), 1)                   # the first reply part was tried, then the thread gave up
            self.assertEqual(calls[0]["type"], "reply")
        finally:
            stop(k)
            shutil.rmtree(folder, ignore_errors=True)


class Clock(unittest.TestCase):
    """N7: the neighbour's heartbeat carries its clock; status.clock shows the median offset and warns past 60 s."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        cls.a = Node(make_config(o, "A", 19934, listen=[{"host": "127.0.0.1", "port": 19935, "kind": "wifi"}]))
        cls.b = Node(make_config(o, "B", 19936, connect=[{"host": "127.0.0.1", "port": 19935, "kind": "wifi"}]))
        cls.a.start()
        cls.b.start()
        assert wait(lambda: cls.b.signing_key.id in cls.a.links and cls.a.links[cls.b.signing_key.id].open, 20)

    @classmethod
    def tearDownClass(cls):
        stop(cls.a, cls.b)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_offset_from_heartbeats_and_one_event_per_change(self):
        a, b = self.a, self.b
        l = a.links[b.signing_key.id]
        # the real heartbeats of B (same machine, same clock): a small offset, no warning
        self.assertTrue(wait(lambda: getattr(l, "clock_off", None) is not None, 10))
        c = a.clock_state()
        self.assertEqual(c["n"], 1)
        self.assertLess(abs(c["drift_s"]), 5)
        self.assertFalse(c["warn"])
        self.assertIn("clock", a.status())
        # B's clock two minutes ahead (its heartbeat says so): the status warns, one event line
        a._message(l, {"type": "ping", "t": time.time() + 120, "nr": "hb"}, b"")
        c = a.clock_state()
        self.assertTrue(c["warn"])
        self.assertGreater(c["drift_s"], 100)
        a.clock_check()
        a.clock_check()
        said = [e["text"] for e in a.events if e["type"] == "clock"]
        self.assertEqual(len(said), 1, said)
        self.assertIn("Check this device's clock", said[0])
        self.assertIn("behind", said[0])
        # the next real heartbeat of B overwrites the offset: the warning ends with one line
        self.assertTrue(wait(lambda: not a.clock_state()["warn"], 10))
        a.clock_check()
        said = [e["text"] for e in a.events if e["type"] == "clock"]
        self.assertEqual(len(said), 2, said)
        self.assertIn("agrees", said[1])
        # B saw A's heartbeats all along and they agree: B never said a word about its clock
        self.assertEqual([e for e in b.events if e["type"] == "clock"], [])


if __name__ == "__main__":
    unittest.main()
