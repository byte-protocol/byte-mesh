"""Browse start page (mesh/paidvisits.py, task 2b3b W7): «Popular in BYTE» ranked by PAID visits, «New in BYTE», only real sites.

Unit part: what counts (paid way, not cache / own / free, pictures no extra visit, rewards once), the ranking and the lists.
Live part: Visitor -Wi-Fi- Relay -Wi-Fi- Host with a priced site (as tests/test_visitor_pay.py): one paid fetch counts on
the visitor and on the host, the cached second fetch does not, /api/browse/home shows the site under Popular.

python -m unittest tests.test_paidvisits -v
"""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import paidvisits as PV  # noqa: E402
from mesh import pricing  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_crawler import ABOUT, INDEX, free_ports, wait  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402

A, B, C = "a" * 64, "b" * 64, "c" * 64


class FakeFinder:
    def __init__(self, hits):
        self.hits = hits

    def start(self, kind="all", n=20):
        return {"hits": [dict(h) for h in self.hits][:n]}


class FakeVisitPay:
    def __init__(self, paid=None, asked=None):
        self.lock = threading.RLock()
        self.paid, self.asked = paid or {}, asked or {}


class FakeNode:
    def __init__(self, d, hits=(), vp=None):
        self.data_dir, self.finder, self.visitpay = d, FakeFinder(list(hits)), vp


def site(sid, title, t):
    return {"id": sid, "title": title, "kind": "page", "source": "share", "time": t, "url": "byte-share:" + sid}


class Counting(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="byte-paidvisits-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_visitor_counts_only_paid_fetches_once_a_day(self):
        p = PV.PaidVisits(self.d)
        self.assertFalse(p.visited(A, {"cost": 0}), "a free page is no paid visit")
        self.assertFalse(p.visited(A, {"cost": 3, "cached": True}), "the visit cache pays nothing")
        self.assertFalse(p.visited(A, {"cost": 0, "own": True}), "an own copy pays nothing")
        self.assertTrue(p.visited(A, {"cost": 3}))
        self.assertFalse(p.visited(A, {"cost": 3}), "a second paid page of the same site today is the same visit")
        self.assertEqual(p.counts(), {A[:16]: 1})
        self.assertEqual(PV.PaidVisits(self.d).counts(), {A[:16]: 1}, "kept on disk")

    def test_host_counts_paid_page_deliveries_not_pictures(self):
        p = PV.PaidVisits(self.d)
        self.assertFalse(p.served(A, "index.html", 0), "a free delivery is no paid visit")
        self.assertFalse(p.served(A, "logo.png", 5), "a picture of the page is no extra visit")
        self.assertTrue(p.served(A, "index.html", 5))
        self.assertTrue(p.served(A, "about.html", 5))
        self.assertEqual(p.counts(), {A[:16]: 2})

    def test_owner_sees_visits_and_earned_per_site(self):
        """«My sites» of the app (GET /api/mysites): pages delivered (free too), the paid ones, what the promises paid."""
        class N:
            pass
        n = N(); n._paid_visits = p = PV.PaidVisits(self.d)
        p.served(A, "index.html", 0)          # a free visit
        p.served(A, "index.html", 5)          # a paid one
        p.served(A, "logo.png", 7)            # its picture: no visit, but the 7 are earned
        m = PV.mine(n)["sites"][A[:16]]
        self.assertEqual((m["visits"], m["paid"], m["earned"], m["today"]), (2, 1, 12, 2))
        self.assertEqual(PV.mine(PV.PaidVisits and type("M", (), {"_paid_visits": PV.PaidVisits(self.d)})())["sites"][A[:16]]["earned"], 12, "kept on disk")
        self.assertEqual(p.counts(), {A[:16]: 1}, "the ranking still counts paid visits only")

    def test_old_days_fall_out(self):
        p = PV.PaidVisits(self.d)
        old = PV.day(time.time() - 86400 * (PV.DAYS + 2))
        p.seen[f"{A[:16]}|{old}"] = 1
        p.host[f"{B[:16]}|{PV.day()}"] = 4
        self.assertEqual(p.counts(), {B[:16]: 4})

    def test_rewards_count_once(self):
        today = PV.day()
        vp = FakeVisitPay(paid={f"{A[:16]}|acc1|{today}": 1, f"{A[:16]}|dev1|{today}": 1,
                                f"{A[:16]}|acc2|{today}": 1, f"{A[:16]}|dev2|{today}": 1},
                          asked={f"{B[:16]}|{today}": {"state": "asked"}, f"{C[:16]}|{today}": {"state": "refused"}})
        n = FakeNode(self.d, vp=vp)
        p = PV.of(n)
        self.assertIs(PV.of(n), p)
        self.assertEqual(p.counts(n), {A[:16]: 2, B[:16]: 1}, "two rewarded visitors (two keys each); a refused claim is none")
        p.visited(B, {"cost": 2})
        self.assertEqual(p.counts(n)[B[:16]], 1, "the paid fetch and the reward for it are one visit")

    def test_home_ranks_by_paid_visits_and_lists_new(self):
        now = int(time.time())
        hits = [site(A, "Old but visited", now - 86400 * 9), site(B, "Newest", now), site(C, "Visited twice", now - 86400 * 3),
                {"id": "https://example.com/", "title": "Starter", "kind": "page", "source": "starter"},   # never on the page
                {"id": "d" * 64, "title": "A song", "kind": "audio", "source": "share", "time": now}]
        n = FakeNode(self.d, hits)
        p = PV.of(n)
        p.visited(A, {"cost": 1})
        p.served(C, "index.html", 3)
        p.served(C, "index.html", 3)
        h = PV.home(n)
        self.assertEqual([x["title"] for x in h["popular"]], ["Visited twice", "Old but visited"])
        self.assertEqual([x["visits"] for x in h["popular"]], [2, 1])
        self.assertEqual([x["title"] for x in h["new"]], ["Newest"], "a site in Popular is not repeated under New")
        self.assertEqual(h["sites"], 3)
        self.assertIn("this device", h["counted"])

    def test_home_empty_without_sites(self):
        h = PV.home(FakeNode(self.d, []))
        self.assertEqual((h["popular"], h["new"], h["sites"]), ([], [], 0))


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        a_h, l_h, a_r, l_r, a_v = free_ports(5)
        key = os.urandom(32).hex()
        h = make_config(o, "Host", a_h, price=100, listen=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        nearby=off, crawler=crawl, join_key=key)
        r = make_config(o, "Relay", a_r, price=100, connect=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        listen=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}], nearby=off, crawler=crawl, join_key=key)
        v = make_config(o, "Visitor", a_v, price=100, connect=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}],
                        nearby=off, crawler=crawl, join_key=key)
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("Visitor", v))}
        g = create_genesis("BYTE-paidvisits-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)
            x.online = True
            x.start()
        s = os.path.join(o, "site")
        os.makedirs(s)
        for n, t in (("index.html", INDEX), ("about.html", ABOUT)):
            with open(os.path.join(s, n), "w", encoding="utf-8") as f:
                f.write(t)
        V = cls.k["Visitor"]
        assert wait(lambda: len(V.topo) >= 3 and all(l.kbit for l in V.links.values()), 40), "topology"
        cls.sid = cls.k["Host"].shares.create([os.path.join(s, "index.html"), os.path.join(s, "about.html")],
                                              "Garden World", "Tomatoes and compost", rights=True, topics=["site"])["id"]

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_paid_fetch_counts_on_both_sides_and_ranks(self):
        V, H = self.k["Visitor"], self.k["Host"]
        self.assertTrue(wait(lambda: self.sid in V.shares.store.items, 20), "the site card reached the visitor")
        self.assertTrue(wait(lambda: self.sid[:16] in ((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("sites", []), 20))
        h0 = PV.home(V)
        self.assertEqual([x["id"] for x in h0["new"]], [self.sid], "a real published site is New before anybody visited")
        self.assertEqual(h0["popular"], [], "no paid visit yet: nothing is popular")
        r = V.site_fetch(self.sid, "index.html")
        self.assertGreater(r["stat"]["cost"], 0)
        V.site_fetch(self.sid, "index.html")   # from the visit cache: not paid, not counted
        self.assertEqual(PV.of(V).counts(V), {self.sid[:16]: 1})
        self.assertEqual(PV.of(H).counts(H), {self.sid[:16]: 1}, "the host saw one paid delivery of an HTML page")
        h1 = PV.home(V)
        self.assertEqual([(x["id"], x["visits"]) for x in h1["popular"]], [(self.sid, 1)])
        self.assertEqual(h1["new"], [])
        self.assertTrue(PV.home(H)["popular"], "the host ranks its own site by the paid deliveries it made")


if __name__ == "__main__":
    unittest.main()
