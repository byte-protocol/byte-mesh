"""Tests for the fair share per link (mesh/fairshare.py, docs/FAIRSHARE.md): one flooding link only fills its own share,
the others are not delayed; held onions are capped in total and per origin link. Plus four nodes locally (ports 28xxx):
attacker and normal user share one relay.

python -I -X utf8 -m unittest tests.test_fairshare -v
"""
import os
import shutil
import statistics
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairshare  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_shares import wait  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


def fake_node(**cfg):
    return SimpleNamespace(cfg=cfg, lock=threading.RLock(), held={}, circuits={}, pending={}, links={})


class Scheduler(unittest.TestCase):
    def flood(self, f, key, stop, sent):
        while not stop.is_set():
            f.take(key, 32_000)
            sent[0] += 32_000

    def test_flooding_link_is_held_to_its_share_and_others_never_wait(self):
        f = fairshare.FairShare(fake_node(relay_capacity=1_000_000))
        sent, stop = [0], threading.Event()
        t = threading.Thread(target=self.flood, args=(f, "attacker", stop, sent), daemon=True)
        t.start()
        waits = []
        t0 = time.time()
        while time.time() - t0 < 1.5:
            waits.append(f.take("normal", 2_000))
            time.sleep(0.05)
        stop.set()
        t.join(5)
        dt = time.time() - t0
        self.assertEqual(max(waits), 0.0)                        # the normal link never waited
        self.assertLess(sent[0], 1_000_000 * dt + 200_000)        # attacker: only what the normal link leaves (+ burst)
        self.assertGreater(f.delayed["attacker"], 0.5)

    def test_two_busy_links_get_half_each(self):
        f = fairshare.FairShare(fake_node(relay_capacity=1_000_000))
        stop, sent = threading.Event(), {"a": [0], "b": [0]}
        ts = [threading.Thread(target=self.flood, args=(f, k, stop, sent[k]), daemon=True) for k in sent]
        [t.start() for t in ts]
        time.sleep(1.0)                                            # warm-up: the first second may run ahead
        a0, b0 = sent["a"][0], sent["b"][0]
        time.sleep(2.0)
        a, b = sent["a"][0] - a0, sent["b"][0] - b0
        stop.set()
        [t.join(5) for t in ts]
        self.assertLess(a + b, 1_000_000 * 2.0 * 1.1)
        self.assertLess(abs(a - b) / (a + b), 0.2, (a, b))

    def test_quiet_links_give_their_share_away(self):
        f = fairshare.FairShare(fake_node(relay_capacity=1_000_000))
        f.take("busy", 1)
        self.assertEqual(f.share("busy"), 1_000_000)
        f.take("quiet", 1_000)                                     # a little control chatter
        self.assertGreater(f.share("busy"), 990_000)
        t = time.time()
        for k in ("x", "y", "z"):
            f.buckets[k] = [0.0, t, t, 600_000.0]                  # three heavy links: equal split of four
        self.assertAlmostEqual(f.share("busy"), 999_000 / 4, delta=2_000)
        for k in ("x", "y", "z"):
            f.buckets[k][2] -= fairshare.ACTIVE_S + 1              # silent again
        self.assertGreater(f.share("busy"), 990_000)

    def test_rule_off(self):
        f = fairshare.FairShare(fake_node(relay_capacity=0))
        self.assertEqual(sum(f.take("x", 10_000_000) for _ in range(5)), 0.0)

    def test_own_replies_are_not_counted(self):
        k = fake_node(relay_capacity=100_000)
        f = fairshare.FairShare(k)
        l = SimpleNamespace(id="n1", bytes_in=0)
        k.pending[("n1", "r1")] = {}
        l.bytes_in = 5_000_000
        self.assertEqual(f.on_frame(l, {"type": "reply", "rid": "r1"}), 0.0)
        l.bytes_in += 300_000
        self.assertGreater(f.on_frame(l, {"type": "offers"}), 1.0)   # control frames count

    def test_held_cap_total_and_per_origin_link(self):
        k = fake_node(held_cap=1_000)
        k.links = {i: SimpleNamespace(open=True) for i in ("a", "b")}
        f = fairshare.FairShare(k)

        def hold(origin, rid, n):
            k.circuits[("off", rid)] = {"back": origin}
            k.held.setdefault("off", []).append(({"rid": rid}, b"x" * n))
        self.assertTrue(f.may_hold("a", 500))
        hold("a", "1", 400)
        self.assertFalse(f.may_hold("a", 200))      # a: 400 + 200 > 1000 / 2 links
        self.assertTrue(f.may_hold("b", 500))       # b is not hurt by a
        hold("b", "2", 500)
        self.assertFalse(f.may_hold("b", 1))
        del k.circuits[("off", "1")]                # return path of a expired (24 h): its onion is dropped
        self.assertEqual(f.held_by(), {"b": 500})
        self.assertTrue(f.may_hold("a", 500))


class FourNodes(unittest.TestCase):
    """R relays; A floods its own node B through R, N loads a page from D through R."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        o = cls.d
        L = lambda p: [{"host": "127.0.0.1", "port": p, "kind": "wifi"}]   # noqa: E731
        cls.k = {
            # R relays for free: the spam rule must hold without any price (a flood at 1:1 would just run out of BYTE)
            "R": Node(make_config(o, "R", 28890, listen=L(28871), relay_capacity=400_000, held_cap=1_200_000, relay_free=True)),
            "D": Node(make_config(o, "D", 28891, connect=L(28871),
                                  services=[{"name": "board", "title": "board", "folder": "pages/pc", "price": 0}])),
            "N": Node(make_config(o, "N", 28892, connect=L(28871))),
            "A": Node(make_config(o, "A", 28893, connect=L(28871))),
            "B": Node(make_config(o, "B", 28894, connect=L(28871))),
        }
        g = create_genesis("BYTE-Fairtest", [[x.account.id, 1_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        assert wait(lambda: all(len(x.topo) >= 5 for x in cls.k.values()), 40)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.d, ignore_errors=True)

    def page(self):
        R, D, N = self.k["R"], self.k["D"], self.k["N"]
        t = time.time()
        N.browse({"type": "page", "node": D.signing_key.id, "service": "board"}, "", "full", hops=[R.signing_key.id, D.signing_key.id])
        return (time.time() - t) * 1000

    def test_1_flood_is_slowed_only_on_its_own_link(self):
        R, A, B = self.k["R"], self.k["A"], self.k["B"]
        stop, sent = threading.Event(), [0]

        def flood():
            while not stop.is_set():
                try:
                    A.request([R.signing_key.id, B.signing_key.id], 0, {"kind": "page", "service": "x", "path": "A" * 200_000},
                              1000, time_limit=10)
                    sent[0] += 200_000
                except Exception:   # noqa: BLE001
                    pass
        ts = [threading.Thread(target=flood, daemon=True) for _ in range(4)]
        [t.start() for t in ts]
        time.sleep(1.5)
        t0, s0 = time.time(), sent[0]
        lat = [self.page() for _ in range(8)]
        dt, s1 = time.time() - t0, sent[0]
        stop.set()
        [t.join(15) for t in ts]
        in_flight = 4 * 200_000                                   # requests started before t0 may finish inside
        self.assertLess((s1 - s0 - in_flight) / dt, 400_000 * 1.1)   # A never gets more than the whole capacity
        self.assertGreater(R.fair.delayed.get(A.signing_key.id, 0), 1.0)
        self.assertLess(R.fair.delayed.get(self.k["N"].signing_key.id, 0), 0.05)
        self.assertLess(statistics.median(lat), 1000)

    def test_2_store_and_forward_is_capped_per_link(self):
        R, A, B = self.k["R"], self.k["A"], self.k["B"]
        B.running = False
        for l in list(B.links.values()):
            l.close()
        self.assertTrue(wait(lambda: B.signing_key.id not in R.links, 10))
        refused = 0
        for _ in range(10):
            try:
                A.request([R.signing_key.id, B.signing_key.id], 0, {"kind": "message", "text": "x" * 100_000}, 1000,
                          time_limit=5, store=True)
            except Exception as e:   # noqa: BLE001
                refused += "storage share" in str(e)
        per = R.fair.held_by()
        self.assertGreater(refused, 0)
        self.assertLessEqual(per.get(A.signing_key.id, 0), 1_200_000 / len(R.links))
        self.assertLessEqual(sum(per.values()), 1_200_000)
