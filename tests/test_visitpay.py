"""«Visitors get paid» (mesh/visitpay.py, task 2b3b): the owner of a site pays each visitor once per site and day.

Visitor -Wi-Fi- Owner, plus Twin: a second device of the owner's group is left out (own devices get nothing) by the
account rule; a second visitor node shows the budget running out.
"""
import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import units, visitpay  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_payment_fee import free_port, wait  # noqa: E402

INDEX = "<!doctype html><title>Garden World</title><h1>Tomatoes</h1>"


class VisitPay(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-visitpay-")
        self.nodes = {}

    def tearDown(self):
        for n in self.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def net(self, names, pairs):
        for name in names:
            d = os.path.join(self.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False}, f)
            c = {"name": name, "data_dir": d, "join_key": "47" * 32, "token": "t", "pause_relay": False, "wage": 0,
                 "app_port": free_port(), "relay_free": True, "listen": [], "connect": [], "lab_loopback": True,
                 "privacy": {"relays": 0}, "nearby": {"interval": 1, "allowed": ["wifi", "lan"], "on": False}}
            p = os.path.join(self.folder, name + ".json")
            json.dump(c, open(p, "w"))
            self.nodes[name] = Node(p)
        for a, b in pairs:
            port = free_port()
            self.nodes[b].cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            self.nodes[a].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        ns = list(self.nodes.values())
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)
        g = create_genesis("BYTE-visitpay-test | units:8", [[x.account.id, 1000 * units.UNITS_PER_BYTE] for x in ns])
        for n in ns:
            n.set_genesis(g)
            n.online = True
            n.start()
        everyone = {n.signing_key.id for n in ns}
        self.assertTrue(wait(lambda: all(everyone - {n.signing_key.id} <= set(n.topo) for n in ns), 40), "mesh did not come up")
        return [self.nodes[n] for n in names]

    def site(self, owner):
        d = os.path.join(self.folder, "site")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "index.html"), "w", encoding="utf-8") as f:
            f.write(INDEX)
        return owner.shares.create([os.path.join(d, "index.html")], "Garden World", "Tomatoes", rights=True)["id"]

    def test_visit_paid_once_a_day_and_budget(self):
        o, v, w = self.net(["Owner", "Visitor", "Walker"], [("Visitor", "Owner"), ("Walker", "Owner")])
        sid = self.site(o)
        B = units.UNITS_PER_BYTE
        self.assertIsNone(o.visitpay.offer(), "off by default: nothing announced")
        self.assertFalse(v.visitpay.check(sid)["pays"])
        with self.assertRaises(ValueError):
            o.visitpay.set(amount=-1)
        o.cfg["host"] = {"free": True}   # «Visitors get paid» makes the pages free (the app sets it with the reward)
        o.visitpay.set(amount=5 * B, budget=5 * B)   # one visit
        self.assertEqual(o.visitpay.offer(), {"amount": 5 * B, "sites": [sid[:16]]})
        # the visitor sees it before loading (the offer travels with the next round of offers)
        self.assertTrue(wait(lambda: v.visitpay.check(sid).get("pays"), 20), v.visitpay.check(sid))
        c = v.visitpay.check(sid)
        self.assertEqual(c["text"], f"This site pays you {units.fmt(5 * B)} BYTE for visiting")
        # a claim without a page the owner delivered earns nothing (and may be tried again)
        r = v.visitpay.claim(sid)
        self.assertEqual(r["state"], "refused", r)
        self.assertIn("Open the site first", r["text"])
        o0, v0 = o.ledger.balance(), v.ledger.balance()
        got = v.site_fetch(sid, "index.html")   # the paid site way (task 37d2): the owner delivers the page
        self.assertIn("Tomatoes", base64.b64decode(got["data"]).decode())
        r = v.visitpay.claim(sid)
        self.assertEqual(r["state"], "asked", r)
        self.assertTrue(wait(lambda: v.ledger.balance() == v0 + 5 * B, 20), (v.ledger.balance(), v0))
        self.assertLessEqual(o.ledger.balance(), o0 - 5 * B)
        # a normal signed receipt with the note: both sides' History name the site
        pay = next(p for p in o.pay_out.values() if p.get("note", "").startswith(visitpay.NOTE_PREFIX))
        self.assertEqual(pay["note"], "Paid for visiting Garden World")
        self.assertTrue(wait(lambda: any("Paid for visiting Garden World" in json.dumps(e) for e in v.events), 10))
        # once a day: the visitor node does not ask again, and the owner refuses a second ask of the same account
        self.assertTrue(v.visitpay.claim(sid).get("repeat"))
        v.visitpay.asked.clear()
        r2 = v.visitpay.claim(sid)
        self.assertEqual(r2["state"], "again", r2)
        self.assertEqual(v.ledger.balance(), v0 + 5 * B)
        # the budget is used up: the offer stops, the next visitor gets nothing
        self.assertEqual(o.visitpay.left(), 0)
        self.assertIsNone(o.visitpay.offer())
        head = o.visitpay.serve({"sid": sid}, w.signing_key.id, True)
        self.assertFalse(head["granted"])
        # a new budget pays the next visitor; an unproven ask is refused
        o.visitpay.set(budget=10 * B)
        self.assertFalse(o.visitpay.serve({"sid": sid}, w.signing_key.id, False)["granted"])
        self.assertTrue(wait(lambda: w.visitpay.check(sid).get("pays"), 20))
        w0 = w.ledger.balance()
        # a made-up ticket earns nothing; the real one comes with the page the owner delivers (also behind relays)
        self.assertIn("Open the site first", o.visitpay.serve({"sid": sid, "ticket": "ff" * 16}, w.signing_key.id, True)["text"])
        w.site_fetch(sid, "index.html")
        self.assertIn(sid[:16], w.visitpay.held)
        self.assertEqual(w.visitpay.claim(sid)["state"], "asked")
        self.assertTrue(wait(lambda: w.ledger.balance() == w0 + 5 * B, 20))
        self.assertEqual(o.visitpay.view()["spent"], 5 * B)
        # own devices and the own account get nothing, an unknown site is refused
        self.assertTrue(o.visitpay.serve({"sid": sid}, o.signing_key.id, True).get("own"))
        self.assertFalse(o.visitpay.serve({"sid": "ab" * 32}, v.signing_key.id, True)["granted"])
        # amount 0 = Free again
        o.visitpay.set(amount=0)
        self.assertIsNone(o.visitpay.offer())

    def test_visit_behind_a_relay(self):
        """Visitor -Wi-Fi- Relay -Wi-Fi- Owner: the page travels without the visitor's id (hide_sender behind relays), the
        ticket in its head still proves the visit; the reward goes to the visitor, not to the relay."""
        o, r, v = self.net(["Owner", "Relay", "Visitor"], [("Visitor", "Relay"), ("Relay", "Owner")])
        sid = self.site(o)
        B = units.UNITS_PER_BYTE
        o.cfg["host"] = {"free": True}
        o.visitpay.set(amount=3 * B, budget=30 * B)
        self.assertTrue(wait(lambda: v.visitpay.check(sid).get("pays") and sid in v.shares.store.items, 30), v.visitpay.check(sid))
        got = v.site_fetch(sid, "index.html")
        self.assertGreater(len(got["stat"]["route"]), 2, got["stat"])   # over the relay
        v0, r0 = v.ledger.balance(), r.ledger.balance()
        self.assertEqual(v.visitpay.claim(sid)["state"], "asked")
        self.assertTrue(wait(lambda: v.ledger.balance() == v0 + 3 * B, 20), units.fmt(v.ledger.balance() - v0))
        self.assertLess(r.ledger.balance() - r0, 3 * B, "the relay earns its wage at most, not the reward")

    def test_own_device_of_the_group_gets_nothing(self):
        o, v = self.net(["Owner", "Visitor"], [("Visitor", "Owner")])
        sid = self.site(o)
        o.visitpay.set(amount=2 * units.UNITS_PER_BYTE, budget=10 * units.UNITS_PER_BYTE)
        real = o.own.members
        o.own.members = lambda: {o.signing_key.id: {}, v.signing_key.id: {}}   # the visitor is one of the owner's devices
        try:
            head = o.visitpay.serve({"sid": sid}, v.signing_key.id, True)
        finally:
            o.own.members = real
        self.assertFalse(head["granted"])
        self.assertTrue(head.get("own"))
        self.assertEqual(o.visitpay.view()["spent"], 0)

    def test_offer_shape(self):
        self.assertTrue(visitpay.offer_ok({"amount": 1, "sites": ["ab"]}))
        for bad in (None, {}, {"amount": 0, "sites": []}, {"amount": "5", "sites": []}, {"amount": 5, "sites": "x"},
                    {"amount": 5, "sites": [1]}, {"amount": True, "sites": []}):
            self.assertFalse(visitpay.offer_ok(bad), bad)


if __name__ == "__main__":
    unittest.main()
