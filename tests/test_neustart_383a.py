"""Tests for task 383a (27.12.2026, the empty restart): a relay short of BYTE names itself and says that the asker's balance
is not the issue; the browser falls back to the small page on that error too; cards of the Shares feed are bound to the
network; a data dir that changes its network drops the feed cards and the search index of the old one (own Shares stay).
"""
import gzip
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh import network as netmod  # noqa: E402
from mesh import route_selection as rs  # noqa: E402
from mesh import search as S  # noqa: E402
from mesh import shares  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import NET_BOUND, Node  # noqa: E402
import test_relay_price as tp  # noqa: E402

LONG = " ".join(f"garden word{i} tomatoes compost beds" for i in range(40))   # above search.MIN_TOKENS


class RelayShortText(unittest.TestCase):
    def test_sentence_names_the_relay_and_clears_the_asker(self):
        err = ("BYTE-Brook95: own balance does not cover the relaying (this relay holds 12.00 BYTE, 500.00 BYTE needed to pay "
               "the next hop forward; the asker's balance is not the issue)")
        t = Node._relay_short_text(err)
        self.assertTrue(t.startswith("Relay BYTE-Brook95 cannot pay this page forward from its own balance"), t)
        self.assertIn("12.00 BYTE", t)
        self.assertIn("your balance is not the issue", t)
        self.assertNotIn("Balance is not enough", t)   # the app would read that as the surfer's balance

    def test_without_details(self):
        t = Node._relay_short_text("R1: own balance does not cover the relaying")
        self.assertIn("Relay R1 cannot pay", t)
        self.assertIn("your balance is not the issue", t)


class FeedCardsAreNetworkBound(unittest.TestCase):
    def test_sh_karten_in_net_bound(self):
        self.assertIn("sh_karten", NET_BOUND)
        self.assertIn("ledger", NET_BOUND)


class StoreDropFeed(unittest.TestCase):
    def test_feed_goes_own_and_saved_stay(self):
        folder = tempfile.mkdtemp(prefix="byte-383a-store-")
        try:
            st = shares.Store(folder, None)
            st.items = {"a" * 64: {"state": "feed", "card": {"title": "Garden World"}, "added": 1},
                        "b" * 64: {"state": "feed", "card": {"title": "Gartenwelt"}, "added": 2},
                        "c" * 64: {"state": "own", "manifest": {"vis": "public", "meta": {}, "files": []}, "added": 3},
                        "d" * 64: {"state": "saved", "manifest": {"vis": "public", "meta": {}, "files": []}, "added": 4}}
            st.save()
            self.assertEqual(st.drop_feed(), 2)
            self.assertEqual(sorted(v["state"] for v in st.items.values()), ["own", "saved"])
            again = shares.Store(folder, None)   # saved to disk
            self.assertEqual(sorted(v["state"] for v in again.items.values()), ["own", "saved"])
            self.assertEqual(again.drop_feed(), 0)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class IndexClear(unittest.TestCase):
    def test_clear_forgets_and_saves(self):
        folder = tempfile.mkdtemp(prefix="byte-383a-index-")
        try:
            p = os.path.join(folder, "index.json.gz")
            ix = S.Index(p)
            ix.add("https://gartenwelt.byte/", "Garden World", LONG)
            ix.add("https://gartenwelt.byte/beds.html", "Beds", LONG + " raised beds in the garden and the compost heap behind the shed")
            ix.save()
            self.assertEqual(len(ix), 2, "two pages indexed")
            self.assertEqual(ix.clear(), 2)
            self.assertEqual(len(ix), 0)
            self.assertEqual(ix.post, {})
            self.assertEqual(len(S.Index(p)), 0)   # the empty index is on disk
            self.assertEqual(ix.clear(), 0)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class NetworkSwitchDropsFeedAndIndex(unittest.TestCase):
    """A data dir of another network: the node moves the ledger away (mesh/network.separate) and drops the feed cards and
    the search index with it; the own Share stays."""

    def test_switch(self):
        folder = tempfile.mkdtemp(prefix="byte-383a-switch-")
        try:
            cfgp = tp.config(folder, "N")
            data = os.path.join(folder, "N")
            os.makedirs(os.path.join(data, "shares"), exist_ok=True)
            os.makedirs(os.path.join(data, "search"), exist_ok=True)
            with open(os.path.join(data, netmod.MARKER), "w", encoding="utf-8") as f:
                json.dump({"network": "00" * 32, "name": "old rehearsal", "kind": "main", "since": 1}, f)
            with open(os.path.join(data, "ledger.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            with open(os.path.join(data, "shares", "items.json"), "w", encoding="utf-8") as f:
                json.dump({"items": {"a" * 64: {"state": "feed", "card": {"title": "Garden World"}, "added": 1},
                                     "c" * 64: {"state": "own", "manifest": {"vis": "public", "meta": {}, "files": []}, "added": 3}},
                           "reports": {}}, f)
            ix = S.Index(os.path.join(data, "search", "index.json.gz"))
            ix.add("https://gartenwelt.byte/", "Garden World", LONG)
            ix.save()
            n = Node(cfgp)
            try:
                self.assertTrue(getattr(n, "_moved_network", None), "the old network's files should have moved")
                self.assertEqual([v["state"] for v in n.shares.store.items.values()], ["own"])
                self.assertEqual(len(n.finder.search.index), 0)
                self.assertTrue(os.path.isdir(os.path.join(data, netmod.KEEP_DIR)))
            finally:
                n.running = False
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_same_network_keeps_everything(self):
        folder = tempfile.mkdtemp(prefix="byte-383a-same-")
        try:
            cfgp = tp.config(folder, "M")
            data = os.path.join(folder, "M")
            g = netmod.load_main()
            os.makedirs(os.path.join(data, "shares"), exist_ok=True)
            with open(os.path.join(data, netmod.MARKER), "w", encoding="utf-8") as f:
                json.dump({"network": g["network"], "name": g["name"], "kind": "main", "since": 1}, f)
            with open(os.path.join(data, "shares", "items.json"), "w", encoding="utf-8") as f:
                json.dump({"items": {"a" * 64: {"state": "feed", "card": {"title": "Garden World"}, "added": 1}}, "reports": {}}, f)
            n = Node(cfgp)
            try:
                self.assertFalse(getattr(n, "_moved_network", None))
                self.assertEqual([v["state"] for v in n.shares.store.items.values()], ["feed"])
            finally:
                n.running = False
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class RelayWithoutBalanceSaysWhose(unittest.TestCase):
    """A -wifi- R1 -wifi- R2 -wifi- T (as tests/test_relay_wage_floor.py): R1 has nothing to advance to R2, the error that
    reaches A names R1, its balance and the need, and says that A's balance is not the issue."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-383a-relay-")
        p1, p2, p3 = 18961, 18962, 18963
        L = lambda p: {"host": "127.0.0.1", "port": p, "kind": "wifi"}
        cls.k = {"A": Node(tp.config(o, "A", connect=[L(p1)])),
                 "R1": Node(tp.config(o, "R1", listen=[L(p1), L(p2)])),
                 "R2": Node(tp.config(o, "R2", connect=[L(p2)], listen=[L(p3)])),
                 "T": Node(tp.config(o, "T", connect=[L(p3)]))}
        g = create_genesis("BYTE-383a-relay", [[cls.k["A"].account.id, 1_000_000], [cls.k["R1"].account.id, 1_000_000],
                                               [cls.k["R2"].account.id, 1_000_000], [cls.k["T"].account.id, 0]])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        a, t = cls.k["A"], cls.k["T"]
        assert tp.wait(lambda: t.signing_key.id in a.topo and len(rs.edges(a.topo)) >= 6, 40)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_error_names_the_relay(self):
        a, r1, r2, t = self.k["A"], self.k["R1"], self.k["R2"], self.k["T"]
        for r in (r1, r2):
            r.settings({"wage": 100})
        self.assertTrue(tp.wait(lambda: a.topo.get(r2.signing_key.id, {}).get("price") == 100, 15), "offer not seen")
        r1.ledger.balance = lambda: 0
        r1.ledger.available = lambda *a_, **k_: 0
        res = a.send_chat(t.signing_key.id, "no balance at R1")
        self.assertNotEqual(res["state"], "delivered")
        text = str(res)
        self.assertIn("R1: own balance does not cover the relaying", text)
        self.assertIn("this relay holds 0", text)
        self.assertIn("the asker's balance is not the issue", text)


if __name__ == "__main__":
    unittest.main()
