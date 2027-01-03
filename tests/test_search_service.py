"""ByteSearch as a service in the network (mesh/search_service.py, owner 15.12.2026 16:51/16:52/16:56, task 9c78):

    Host -Wi-Fi- Relay -Wi-Fi- ByteSearch
                   |
                 User (Wi-Fi)

- ByteSearch is an ordinary node with its own account that switches «search_service» on and buys @bytesearch like
  everybody (fee to the usual place, no special right); the other devices do not crawl;
- the browser of the user has ByteSearch selected from the start; every search goes over the relay to ByteSearch and is
  paid (the relay its rate, ByteSearch its rate for the bytes of the answer);
- the host submits its site: it pays 1 BYTE per byte of the site to ByteSearch, which reads it at once; a word only on
  the second page is found by the user afterwards;
- more searches are picked from a list (Google through a gateway), switched and removed; a search nobody can reach
  answers honestly with what the device itself knows.

python -m unittest tests.test_search_service -v
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import search_service as svc  # noqa: E402
from mesh import units  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_crawler import ABOUT, INDEX, wait  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


class SearchService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}   # ByteSearch does not find the site by itself during the test: the submission is the way
        h = make_config(o, "Host", 18950, price=100, listen=[{"host": "127.0.0.1", "port": 18951, "kind": "wifi"}],
                        nearby=off, crawler=crawl)
        r = make_config(o, "Relay", 18952, price=100, connect=[{"host": "127.0.0.1", "port": 18951, "kind": "wifi"}],
                        listen=[{"host": "127.0.0.1", "port": 18953, "kind": "wifi"}], nearby=off, crawler=crawl)
        b = make_config(o, "ByteSearch", 18954, price=100, connect=[{"host": "127.0.0.1", "port": 18953, "kind": "wifi"}],
                        nearby=off, crawler=crawl, search_service={"on": True, "title": "ByteSearch"})
        u = make_config(o, "User", 18956, price=100, connect=[{"host": "127.0.0.1", "port": 18953, "kind": "wifi"}],
                        nearby=off, crawler=crawl)
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("ByteSearch", b), ("User", u))}
        g = create_genesis("BYTE-search-service-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            # no reward rounds in this test network: a bought name costs the test wage of a relay place, 1 BYTE a day
            # (task 003e; mesh/nameprice.py reads the node's reward receipts otherwise)
            x.names.wage_fn, x.names.round_fn = (lambda r0, r1: (100 * (r1 - r0) // 144, 1)), (lambda t: 10_000)
            x.online = True
            x.start()
        site = os.path.join(o, "site")
        os.makedirs(site)
        for n, t in (("index.html", INDEX), ("about.html", ABOUT)):
            with open(os.path.join(site, n), "w", encoding="utf-8") as f:
                f.write(t)
        U, B = cls.k["User"], cls.k["ByteSearch"]
        assert wait(lambda: all(len(x.topo) >= 4 and all(l.kbit for l in x.links.values()) for x in cls.k.values()), 40), "topology"
        B.names_claim(svc.DEFAULT_HANDLE)    # the ByteSearch account buys its name like everybody else
        assert wait(lambda: U.nick_devices(svc.DEFAULT_HANDLE) == [B.signing_key.id], 20), "the name reached the user"
        cls.view = cls.k["Host"].shares.create([os.path.join(site, "index.html"), os.path.join(site, "about.html")],
                                               "Garden World", "Tomatoes and compost", rights=True)
        cls.sid = cls.view["id"]
        assert wait(lambda: cls.sid in B.shares.store.items and cls.sid in U.shares.store.items, 20), "site card"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_only_the_search_crawls(self):
        self.assertTrue(self.k["ByteSearch"].crawler.on)
        for n in ("Host", "Relay", "User"):
            self.assertFalse(self.k[n].crawler.on, n)
            self.assertIsNone(self.k[n].offer()["search"], n)
        o = self.k["ByteSearch"].offer()["search"]
        self.assertEqual((o["title"], o["handle"], o["submit"]), ("ByteSearch", "@bytesearch", units.UNITS_PER_BYTE))

    def test_2_bytesearch_selected_and_reachable(self):
        st = self.k["User"].engines.state()
        self.assertEqual(st["selected"], "bytesearch")
        e = st["list"][0]
        self.assertEqual((e["name"], e["kind"], e["reachable"], e["own"]), ("ByteSearch", "byte", True, False))
        ids = {c["id"] for c in st["choices"]}
        self.assertTrue({"bing", "duckduckgo"} <= ids, ids)
        self.assertNotIn("google", ids, "Google cannot answer through a gateway: not offered (0.74)")
        self.assertNotIn("mojeek", ids, "Mojeek answers a gateway with a captcha: not offered (0.74, task 10b2)")
        self.assertNotIn("bytesearch", ids, "a search already in the list is not offered again")

    def test_3_search_goes_over_byte_and_is_paid(self):
        U, B, R = self.k["User"], self.k["ByteSearch"], self.k["Relay"]
        q0 = B.search_service.stats["queries"]
        relayed0 = R.counters["relayed_bytes"]
        r = U.engines.find("garden")
        self.assertNotIn("fallback", r, r.get("note"))
        self.assertEqual(r["engine"]["name"], "ByteSearch")
        self.assertEqual(B.search_service.stats["queries"], q0 + 1, "ByteSearch answered")
        self.assertGreater(r["bytes"], 0)
        self.assertGreater(r["cost"], 0, "the search is paid: relay and search earn for the bytes of the answer")
        self.assertIn("Relay", " ".join(r["route"]))
        self.assertTrue(wait(lambda: R.counters["relayed_bytes"] > relayed0, 10))

    def test_4_submit_pays_one_byte_per_byte_and_reads_now(self):
        U, B, H = self.k["User"], self.k["ByteSearch"], self.k["Host"]
        before = U.engines.find("wormery")
        self.assertFalse([h for h in before["hits"] if "about.html" in h["url"]], "not read yet: the crawler waits")
        qt = H.engines.quote(self.sid)
        size = H.shares.store.items[self.sid]["card"]["size"]
        self.assertEqual(qt["size"], size)
        self.assertEqual(qt["price"], size * units.UNITS_PER_BYTE, "1 BYTE per byte of the site")
        h0 = H.ledger.balance()
        res = H.engines.submit(self.sid)
        self.assertTrue(res["accepted"], res)
        self.assertEqual(res["pages"], 2, res)
        fees = [x for x in B.ledger.redeemed.values() if str(x.get("reference", "")).startswith(svc.SUBMIT_REF)]
        self.assertEqual([(x["to"], x["amount"]) for x in fees], [(B.account.id, qt["price"])], "ByteSearch got the fee")
        # (no claim that the fee covers the read: a small site over a relay costs ByteSearch more, the onion and the relay
        #  are paid per byte of every request too; docs/SEARCH-SERVICE.md «Honest limits»)
        self.assertLessEqual(H.ledger.balance(), h0 - qt["price"], "the host paid it")
        self.assertEqual(B.search_service.stats["submissions"], 1)
        self.assertFalse(H.engines.pending, "nothing left to send again")
        after = U.engines.find("wormery")
        self.assertTrue([h for h in after["hits"] if "about.html" in h["url"]], "a word only on the second page is found now")

    def test_5_engines_add_switch_remove(self):
        U = self.k["User"]
        t0 = time.time()
        st = U.engines.change({"add": "bing"})
        self.assertLess(time.time() - t0, 1.0, "a switch never waits for the network (took 9-18 s before 0.74)")
        self.assertEqual(st["selected"], "bing")
        r = U.engines.find("tomato soup")
        self.assertEqual(r["web_url"], "https://www.bing.com/search?q=tomato+soup&setlang=en")
        st = U.engines.change({"select": "bytesearch"})
        self.assertEqual(st["selected"], "bytesearch")
        st = U.engines.change({"remove": "bing"})
        self.assertEqual([e["id"] for e in st["list"]], ["bytesearch"])
        with self.assertRaises(ValueError):
            U.engines.change({"add": "evil-search-typed-by-hand"})

    def test_6_unreachable_is_said(self):
        U = self.k["User"]
        U.cfg["search_engines"] = {"list": [{"id": "gone", "name": "Gone", "kind": "byte", "handle": "@nosuchsearch"}],
                                   "selected": "gone"}
        try:
            t0 = time.time()
            st = U.engines.state()
            self.assertLess(time.time() - t0, 0.5, "the list of searches never waits for the neighbours (4.5 s before 0.74)")
            self.assertFalse(st["list"][0]["reachable"])
            r = U.engines.find("garden")
            self.assertTrue(r["fallback"])
            self.assertIn("not in reach", r["note"])
            self.assertEqual(r["cost"], 0)
        finally:
            U.engines.change({"reset": True})

    def test_7_own_search_is_free(self):
        B = self.k["ByteSearch"]
        r = B.engines.find("garden")
        self.assertTrue(r["engine"].get("own"))
        self.assertEqual(r["cost"], 0)


if __name__ == "__main__":
    unittest.main()
