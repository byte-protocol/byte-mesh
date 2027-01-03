"""Surroundings scan: real UDP discovery between nodes without pairing, choice of the best route, failover, allowed routes only.

python -m unittest tests.test_nearby -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=20):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


def stop(*nodes):
    for x in nodes:
        x.running = False
        x.nearby.on = False
        for d in x.nearby.drivers.values():
            d.stop()
        for l in list(x.links.values()):
            l.close()


def item(n, port, signal=80, rtt=5):
    return {"id": n.signing_key.id, "name": n.name, "host": "127.0.0.1", "port": port, "signal": signal, "rtt_ms": rtt}


class Scoring(unittest.TestCase):
    def test_fast_close_beats_slow_far(self):
        self.assertGreater(nearby.score("wifi", 5, 50000, 1, 90), nearby.score("bluetooth", 90, 800, 1, 60))

    def test_unstable_loses(self):
        self.assertGreater(nearby.score("wifi", 8, 50000, 0.9, 70), nearby.score("wifi", 8, 50000, 0.2, 70))

    def test_bars(self):
        self.assertEqual([nearby.bars(x) for x in (0, 10, 40, 70, 95)], [0, 1, 2, 3, 4])



class SoundLastResort(unittest.TestCase):
    """Sound only as the last way out (owner 15.12.2026 11:15, Phone A tried sound while Wi-Fi/Bluetooth were there)."""

    def test_sound_waits_for_the_other_ways(self):
        d = tempfile.mkdtemp()
        n = Node(make_config(d, "Phone", 18891))
        try:
            nb = n.nearby
            nb.allowed = {"wifi", "bluetooth", "sound"}
            nb.drivers["sound"] = nearby.ExternalDriver("sound")
            nb.drivers["sound"].report(True, "ready", [])
            self.assertNotIn("sound", nb._active_ways())          # just started: the other ways first
            nb._other_t = time.time() - nearby.SOUND_LAST_RESORT_S - 1
            self.assertIn("sound", nb._active_ways())             # nothing else for 10 min: sound may search
            nb.scanning = False
            nb.drivers["wifi"].scan = lambda: [{"id": "ab" * 32, "name": "BYTE-Oak34", "host": "127.0.0.1", "port": 1}]
            nb.scan_now()                                          # Wi-Fi finds a device: sound waits again
            self.assertNotIn("sound", nb._active_ways())
        finally:
            stop(n)
            shutil.rmtree(d, ignore_errors=True)

class Lan(unittest.TestCase):
    """Real UDP between three nodes of one network and one of another: nobody is paired, only the scan is on."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        ports = {"PC": (19401, 19471), "Mac": (19402, 19472), "Other": (19403, 19473)}
        cls.k = {}
        for n, (tcp, udp) in ports.items():
            probe = [("127.0.0.1", p[1]) for m, p in ports.items() if m != n]
            c = make_config(o, n, 19480 + tcp - 19400, listen=[{"host": "127.0.0.1", "port": tcp, "kind": "wifi"}],
                            nearby={"port": udp, "probe": probe, "interval": 3})
            if n == "Other":   # another network: other join key
                with open(c) as f:
                    d = json.load(f)
                d["join_key"] = "33" * 32
                with open(c, "w") as f:
                    json.dump(d, f)
            cls.k[n] = Node(c)
        for x in cls.k.values():
            x.start()

    @classmethod
    def tearDownClass(cls):
        stop(*cls.k.values())
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_off_means_invisible(self):
        pc = self.k["PC"]
        pc.nearby.set_on(True)
        time.sleep(3)
        self.assertEqual(pc.nearby.state()["nodes"], [], "nobody answers while the others have their scan off")
        self.assertEqual(pc.links, {})

    def test_2_finds_and_links_without_pairing(self):
        pc, mac = self.k["PC"], self.k["Mac"]
        mac.nearby.set_on(True)
        self.assertTrue(wait(lambda: any(n["connected"] for n in pc.nearby.state()["nodes"]), 30))
        s = pc.nearby.state()
        self.assertEqual([n["name"] for n in s["nodes"]], ["Mac"])
        self.assertEqual(s["nodes"][0]["way"], "wifi")
        self.assertTrue(s["nodes"][0]["bars"] >= 1)
        self.assertIn(mac.signing_key.id, pc.links)

    def test_3_other_network_stays_invisible(self):
        other = self.k["Other"]
        other.nearby.set_on(True)
        time.sleep(5)
        self.assertNotIn("Other", [n["name"] for n in self.k["PC"].nearby.state()["nodes"]])
        self.assertEqual(other.nearby.state()["nodes"], [])

    def test_4_route_switched_off_closes_what_the_scan_opened(self):
        pc = self.k["PC"]
        self.assertTrue(wait(lambda: pc.nearby.state()["links"] == 1))
        pc.nearby.set_allowed(["bluetooth"])
        self.assertTrue(wait(lambda: pc.nearby.state()["links"] == 0))
        self.assertFalse(any(w["allowed"] for w in pc.nearby.state()["ways"] if w["id"] in ("wifi", "lan")))
        pc.nearby.set_allowed(["wifi", "lan"])


class Ways(unittest.TestCase):
    """Simulated nodes on several routes: best one is chosen, failover, mobile data last, only allowed routes."""

    @classmethod
    def setUpClass(cls):
        nearby.MOBILE_RELEASE = 1
        cls.folder = o = tempfile.mkdtemp()
        cls.a = Node(make_config(o, "A", 19491, nearby={"interval": 1}))
        cls.b = Node(make_config(o, "B", 19492, listen=[{"host": "127.0.0.1", "port": 19411, "kind": "wifi"},
                                                         {"host": "127.0.0.1", "port": 19412, "kind": "bluetooth"}]))
        cls.c = Node(make_config(o, "C", 19493, listen=[{"host": "127.0.0.1", "port": 19413, "kind": "wifi"}]))
        for x in (cls.b, cls.c, cls.a):
            x.start()
        cls.ways = {w: nearby.ExternalDriver(w) for w in ("wifi", "bluetooth", "mobile")}
        cls.a.nearby.drivers = cls.ways

    @classmethod
    def tearDownClass(cls):
        stop(cls.a, cls.b, cls.c)
        nearby.MOBILE_RELEASE = 20
        shutil.rmtree(cls.folder, ignore_errors=True)

    def report(self, way, found):
        self.a.nearby.report(way, True, "ready", found)

    def test_1_best_route_is_taken_and_not_allowed_ones_are_not(self):
        n = self.a.nearby
        n.set_allowed(["wifi"])
        self.report("wifi", [item(self.b, 19411, 85, 4)])
        self.report("bluetooth", [item(self.b, 19412, 60, 90)])
        n.set_on(True)
        self.assertTrue(wait(lambda: self.b.signing_key.id in self.a.links))
        self.assertEqual(self.a.links[self.b.signing_key.id].kind, "wifi")
        # one node, two routes: one row, both routes listed, wifi first
        row = n.state()["nodes"][0]
        self.assertEqual([w["way"] for w in row["ways"]][0], "wifi")
        self.assertEqual(len(n.state()["nodes"]), 1)
        self.assertTrue(row["connected"])

    def test_2_failover_to_the_next_route(self):
        n = self.a.nearby
        n.set_allowed(["wifi", "bluetooth"])
        self.report("wifi", [item(self.b, 19499, 85, 4)])   # wifi now points at a closed port (out of range)
        old = self.a.links[self.b.signing_key.id]
        self.b.links[self.a.signing_key.id].close()           # the connection drops
        self.assertTrue(wait(lambda: not old.open))
        self.assertTrue(wait(lambda: self.b.signing_key.id in self.a.links and self.a.links[self.b.signing_key.id].open, 40))
        self.assertEqual(self.a.links[self.b.signing_key.id].kind, "bluetooth")
        self.assertEqual(n.mine[self.b.signing_key.id], "bluetooth")

    def test_3_mobile_data_only_as_fallback(self):
        n = self.a.nearby
        n.set_allowed(["wifi", "bluetooth", "mobile"])
        self.report("mobile", [item(self.c, 19413, 70, 30)])
        time.sleep(4)
        self.assertNotIn(self.c.signing_key.id, self.a.links, "a free route is up, mobile data is not used")
        self.report("bluetooth", [])
        self.report("wifi", [])
        for l in list(self.a.links.values()):   # all free links gone
            l.close()
        self.assertTrue(wait(lambda: self.c.signing_key.id in self.a.links, 40))
        self.assertEqual(n.mine[self.c.signing_key.id], "mobile")
        self.assertEqual(n.state()["nodes"][0]["cost"], "mobile data")
        # a free route returns: mobile data is let go
        self.report("wifi", [item(self.b, 19411, 85, 4)])
        self.assertTrue(wait(lambda: self.b.signing_key.id in self.a.links and self.c.signing_key.id not in self.a.links, 40))

    def test_4_manual_unlink_is_respected_and_link_again_works(self):
        n = self.a.nearby
        nid = self.b.signing_key.id
        self.assertTrue(wait(lambda: nid in self.a.links))
        n.link(nid, False)
        self.assertTrue(wait(lambda: nid not in self.a.links))
        time.sleep(5)
        self.assertNotIn(nid, self.a.links, "the automatic does not pull it back")
        n.link(nid, True)
        self.assertTrue(wait(lambda: nid in self.a.links, 30))

    def test_5_empty_state_and_platform_report_only_for_platform_routes(self):
        n = self.a.nearby
        with self.assertRaises(ValueError):
            n.report("wifi_x", True, "ready", [])
        for d in self.ways.values():
            d.items.clear()
        n.mute.clear()
        n.pin.clear()
        for l in list(self.a.links.values()):
            l.close()
        n.set_on(False)
        n.set_on(True)
        self.assertTrue(wait(lambda: n.state()["nodes"] == [], 5))
        self.assertTrue(n.state()["empty"])


if __name__ == "__main__":
    unittest.main()
