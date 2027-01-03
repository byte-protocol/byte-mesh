"""Ways really off and on, peers that fall silent: the switch closes the links of that way at once and the status says so;
a neighbour without a sign of life is "last seen X ago" after a few seconds, each link names the way it runs over.

python -m unittest discover -s tests -p test_ways_off.py -v
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return time.time() - t0
        time.sleep(0.05)
    return None


def stop(*nodes):
    for x in nodes:
        x.running = False
        for l in list(x.links.values()):
            l.close()


def way(state, w):
    return next(x for x in state["ways"] if x["id"] == w)


class WaysOffOn(unittest.TestCase):
    """A listens over Wi-Fi and Bluetooth; B comes over Wi-Fi, C over Bluetooth (fixed addresses, like bt_bridge on 127.0.0.1)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        cls.a = Node(make_config(o, "A", 19691, listen=[{"host": "127.0.0.1", "port": 19671, "kind": "wifi"},
                                                         {"host": "127.0.0.1", "port": 19672, "kind": "bluetooth"}]))
        cls.b = Node(make_config(o, "B", 19692, connect=[{"host": "127.0.0.1", "port": 19671, "kind": "wifi"}]))
        cls.c = Node(make_config(o, "C", 19693, connect=[{"host": "127.0.0.1", "port": 19672, "kind": "bluetooth"}]))
        cls.a.nearby.set_allowed(["wifi", "bluetooth"])
        for x in (cls.a, cls.b, cls.c):
            x.start()
        assert wait(lambda: cls.b.signing_key.id in cls.a.links and cls.c.signing_key.id in cls.a.links, 20) is not None

    @classmethod
    def tearDownClass(cls):
        stop(cls.a, cls.b, cls.c)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def kinds(self):
        return sorted(l["kind"] for l in self.a.status()["links"])

    def test_1_each_link_names_its_way(self):
        links = {l["name"]: l for l in self.a.status()["links"]}
        self.assertEqual(links["B"]["kind"], "wifi")
        self.assertEqual(links["C"]["kind"], "bluetooth")
        self.assertLess(links["C"]["heard_s"], nodemod.LINK_DEAD_S)
        st = self.a.nearby.state()
        self.assertEqual(way(st, "bluetooth")["status"], "connected")
        self.assertEqual(way(st, "bluetooth")["links"], 1)

    def test_2_way_off_closes_its_links_within_a_second(self):
        t0 = time.time()
        st = self.a.nearby.set_allowed(["wifi"])
        self.assertEqual(way(st, "bluetooth")["status"], "off")
        self.assertEqual(way(st, "bluetooth")["links"], 0)
        took = wait(lambda: self.kinds() == ["wifi"], 1.0)
        self.assertIsNotNone(took, f"Bluetooth link still open: {self.kinds()}")
        self.assertLess(time.time() - t0, 1.0)
        # stays off: C dials again every few seconds (fixed address), A refuses it
        time.sleep(6)
        self.assertEqual(self.kinds(), ["wifi"])
        gone = {g["name"]: g for g in self.a.status()["gone"]}
        self.assertEqual(gone["C"]["kind"], "bluetooth")
        # the end of the link is said aloud with its reason (0.176: before, a switch closed the link without a word)
        said = [e["text"] for e in self.a.status()["events"] if e["type"] == "disconnected" and "C" in e["text"]]
        self.assertTrue(any("switched off" in t for t in said), said)

    def test_3_way_on_comes_back(self):
        st = self.a.nearby.set_allowed(["wifi", "bluetooth"])
        self.assertNotEqual(way(st, "bluetooth")["status"], "off")
        self.assertIsNotNone(wait(lambda: self.kinds() == ["bluetooth", "wifi"], 12), self.kinds())
        self.assertEqual(way(self.a.nearby.state(), "bluetooth")["status"], "connected")
        self.assertNotIn("C", [g["name"] for g in self.a.status()["gone"]])


class SilentPeer(unittest.TestCase):
    """B stops answering (its Wi-Fi went away without closing the TCP connection): A shows it as gone within seconds."""

    def setUp(self):
        self.folder = o = tempfile.mkdtemp()
        self.old = nodemod.LINK_DEAD_S
        nodemod.LINK_DEAD_S = 3
        self.a = Node(make_config(o, "A", 19694, listen=[{"host": "127.0.0.1", "port": 19674, "kind": "wifi"}]))
        self.b = Node(make_config(o, "B", 19695, connect=[{"host": "127.0.0.1", "port": 19674, "kind": "wifi"}]))
        self.a.start()
        self.b.start()
        self.assertIsNotNone(wait(lambda: self.b.signing_key.id in self.a.links, 20))

    def tearDown(self):
        nodemod.LINK_DEAD_S = self.old
        stop(self.a, self.b)
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_silent_peer_expires_to_last_seen(self):
        bid = self.b.signing_key.id
        time.sleep(3)   # heartbeats keep a quiet but living link open
        self.assertIn(bid, self.a.links)
        self.assertLess(self.a.status()["links"][0]["heard_s"], 3)
        self.b.running = False                       # no redial, no heartbeat
        for l in self.b.links.values():
            l.send = lambda *a, **k: None            # the socket stays open, nothing comes back: no FIN, like Wi-Fi switched off
        t0 = time.time()
        took = wait(lambda: bid not in self.a.links, 10)
        self.assertIsNotNone(took, "silent link still counted as connected")
        self.assertLess(time.time() - t0, 6)
        gone = self.a.status()["gone"]
        self.assertEqual([g["name"] for g in gone], ["B"])
        self.assertEqual(gone[0]["kind"], "wifi")
        self.assertGreaterEqual(gone[0]["ago"], 2)
        self.assertTrue(any("no sign of life" in e.get("text", "") for e in self.a.events[-10:]))


if __name__ == "__main__":
    unittest.main()
