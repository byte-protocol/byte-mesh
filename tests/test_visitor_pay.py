"""«Earn for every visit» (task 37d2, owner 1.1.2027 16:01): a visitor of a priced site pays its host.
Visitor -Wi-Fi- Relay -Wi-Fi- Host. The host publishes a site (two pages) with the default visitor price (1:1).
- site_quote names the host, the route and the cost before anything is loaded (the app's question «About N BYTE … · Load»);
- site_fetch brings the page over the paid way: the host earned its rate for the bytes, the relay its wage, the visitor paid
  (balance down), the host's History event says «visits to your pages» (the app: «Earned from visits»);
- the same page again within the cache time costs nothing (no second payment), a copy held here costs nothing (own);
- the free Share flood hands out no piece of the priced site (sh_stueck_frage), except to the owner's own devices;
- a free site (price 0) is quoted at 0 and its pieces travel the flood as before.

python -m unittest tests.test_visitor_pay -v
"""
import base64
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402
from tests.test_crawler import free_ports, wait, INDEX, ABOUT  # noqa: E402


class FakeLink:
    """A neighbour link that only records what is sent to it."""
    def __init__(self, lid):
        self.id, self.sent, self.open = lid, [], True

    def send(self, head, raw=b""):
        self.sent.append((head, raw))


class VisitorPay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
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
        g = create_genesis("BYTE-visitor-pay-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)
            x.online = True
            x.start()
        site = os.path.join(o, "site")
        os.makedirs(site)
        for n, t in (("index.html", INDEX), ("about.html", ABOUT)):
            with open(os.path.join(site, n), "w", encoding="utf-8") as f:
                f.write(t)
        V = cls.k["Visitor"]
        assert wait(lambda: len(V.topo) >= 3 and all(l.kbit for l in V.links.values()), 40), "topology"
        cls.view = cls.k["Host"].shares.create([os.path.join(site, "index.html"), os.path.join(site, "about.html")],
                                               "Garden World", "Tomatoes and compost", rights=True, topics=["site"])
        cls.sid = cls.view["id"]

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_quote_fetch_paid(self):
        V, R, H = self.k["Visitor"], self.k["Relay"], self.k["Host"]
        self.assertGreater(H.host_rate(), 0, "the default visitor price is 1:1, not free")
        self.assertTrue(wait(lambda: self.sid in V.shares.store.items, 20), "the site card reached the visitor")
        self.assertTrue(wait(lambda: self.sid[:16] in ((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("sites", []), 20),
                        "the host names the site in its signed offer")
        q = V.site_quote(self.sid)
        self.assertFalse(q["own"])
        self.assertEqual(q["node"], H.signing_key.id, q)
        self.assertEqual(q["host"], "Host")
        self.assertEqual([x["node"] for x in q["hosts"]], [H.signing_key.id])
        self.assertGreater(q["price_per_byte"], 0, q)
        self.assertGreater(q["cost"], 0, "a visit of a priced site has a cost before it is loaded")
        self.assertEqual(q["relays"], 1, q)
        self.assertEqual(q["route"], ["Visitor", "Relay", "Host"], q)
        before = V.ledger.balance()
        r = V.site_fetch(self.sid, "index.html")
        self.assertEqual(base64.b64decode(r["data"]).decode("utf-8"), INDEX)
        self.assertEqual(r["head"]["path"], "index.html")
        self.assertIn("about.html", r["head"]["files"])
        st = r["stat"]
        self.assertGreater(st["cost"], 0, st)
        self.assertGreater(st["bytes"], 0, st)
        self.assertEqual(st["route"], ["Visitor", "Relay", "Host"])
        self.assertFalse(st.get("cached"))
        self.assertGreaterEqual(H.counters["pages_served"], 1)
        # the host earned its visitor price, the relay its wage, the visitor paid: receipts settle within seconds
        self.assertTrue(wait(lambda: H.counters.get("earned", 0) > 0, 40), "the host's receipt arrived")
        self.assertTrue(wait(lambda: R.counters.get("earned", 0) > 0, 40), "the relay's receipt arrived")
        self.assertTrue(wait(lambda: V.ledger.balance() < before, 20), "the visitor's balance went down")
        ev = [e for e in H.status()["events"] if e.get("type") == "earned"]
        self.assertTrue(ev and any(e.get("hosting") and "visits to your pages" in e["text"] for e in ev), ev)
        # the same page again: from the visit cache, nothing paid twice
        r2 = V.site_fetch(self.sid, "index.html")
        self.assertTrue(r2["stat"]["cached"])
        self.assertEqual(r2["stat"]["cost"], 0)
        self.assertEqual(base64.b64decode(r2["data"]).decode("utf-8"), INDEX)
        # a second page is paid once more (another file)
        r3 = V.site_fetch(self.sid, "about.html")
        self.assertEqual(base64.b64decode(r3["data"]).decode("utf-8"), ABOUT)
        self.assertGreater(r3["stat"]["cost"], 0)

    def test_2_own_copy_free(self):
        H = self.k["Host"]
        q = H.site_quote(self.sid)
        self.assertTrue(q["own"])
        self.assertEqual(q["cost"], 0)
        r = H.site_fetch(self.sid, "about.html")
        self.assertTrue(r["stat"]["own"])
        self.assertEqual(r["stat"]["cost"], 0)
        self.assertEqual(base64.b64decode(r["data"]).decode("utf-8"), ABOUT)

    def test_3_flood_hands_out_no_priced_piece(self):
        H, V = self.k["Host"], self.k["Visitor"]
        chunk = H.shares.store.items[self.sid]["manifest"]["files"][0]["chunks"][0]
        self.assertTrue(H.shares.priced_site_piece(chunk))
        stranger = FakeLink("ff" * 32)
        H.shares._ask(stranger, {"rid": os.urandom(8).hex(), "h": chunk, "ttl": 1}, manifest=False)
        self.assertEqual(stranger.sent, [], "a priced piece does not leave over the free flood")
        # the manifest (file list, sizes) still travels free: only the pieces are paid
        H.shares._ask(stranger, {"rid": os.urandom(8).hex(), "id": self.sid, "ttl": 1}, manifest=True)
        self.assertEqual(len(stranger.sent), 1)
        self.assertIn("manifest", stranger.sent[0][0])
        # the owner's own device reads it for nothing
        own = FakeLink("ee" * 32)
        real = H.own.members
        try:
            H.own.members = lambda: {own.id: {}}
            H.shares._ask(own, {"rid": os.urandom(8).hex(), "h": chunk, "ttl": 1}, manifest=False)
        finally:
            H.own.members = real
        self.assertEqual(len(own.sent), 1, "an own device gets the piece over the flood")
        self.assertEqual(own.sent[0][0].get("h"), chunk)
        # the ordinary flood read of the visitor (SH.readPiece) no longer gets the page for nothing
        V.shares.store.items.pop(self.sid, None)
        self.assertFalse(V.shares.store.has(chunk))

    def test_4_free_site_as_before(self):
        H = self.k["Host"]
        H.settings({"host": {"free": True}})
        try:
            self.assertEqual(H.host_rate(), 0)
            chunk = H.shares.store.items[self.sid]["manifest"]["files"][0]["chunks"][0]
            H.shares._site_pieces = (0.0, set())   # the 5 s cache of the piece set
            self.assertFalse(H.shares.priced_site_piece(chunk))
            stranger = FakeLink("dd" * 32)
            H.shares._ask(stranger, {"rid": os.urandom(8).hex(), "h": chunk, "ttl": 1}, manifest=False)
            self.assertEqual(len(stranger.sent), 1, "a free site travels the flood as before")
            V = self.k["Visitor"]
            self.assertTrue(wait(lambda: int(((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("rate", 1)) == 0, 30),
                            "the host's offer says free")
            q = V.site_quote(self.sid)
            self.assertEqual(q["cost"], 0, q)
            self.assertEqual(q["node"], H.signing_key.id)
        finally:
            H.settings({"host": {"free": False, "wage_bp": pricing.HOST_DEFAULT_BP}})


if __name__ == "__main__":
    unittest.main()
