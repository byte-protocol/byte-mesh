"""0.103 (task 5f05, owner 23.12.2026 00:10 «I see tx in history that I did not make»):
- `POST /api/pay {note}`: the payer's words travel signed in the receipt (reference «note:<text>»); the recipient's
  «received» event names the device behind the account (`from_name`) and carries the note; the Explorer kind stays «pay»
  and shows the reference; a note that looks like a system reference is refused.
- A relay settlement («relay:<round>:<hex>» since the fair network) is kind «relay» in the Explorer (it said «pay»), and
  its late certificate is no «received» payment in the History (event type `relay_secure`).
- `privacy.too_few` says WHY when the network has fewer devices with a verified chip than relays set (`why`), and the
  node's `/api/routes` keeps the best option over every gateway, not the last one tried.
python -X utf8 -m unittest tests.test_pay_note -v
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import explorer, privacy  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.1):
    t = time.time() + secs
    while time.time() < t:
        if cond():
            return True
        time.sleep(step)
    return cond()


class Unit(unittest.TestCase):
    def test_relay_reference_and_note(self):
        self.assertTrue(explorer.relay_ref("relay:13:f129349d97dd52a4dd70cd1368d2452d"))   # fair network (lottery.relay_reference)
        self.assertTrue(explorer.relay_ref("f129349d97dd52a4dd70cd1368d2452d"))            # before 0.4x: the bare invoice id
        self.assertFalse(explorer.relay_ref("note:Test payment by Helper"))
        self.assertFalse(explorer.relay_ref(""))
        self.assertEqual(explorer.note_of("note: Test payment by Helper "), "Test payment by Helper")
        self.assertEqual(explorer.note_of("relay:13:f129349d97dd52a4dd70cd1368d2452d"), "")

    def test_too_few_says_why_when_the_network_lacks_chips(self):
        """Three chips in the network, the sender is one of them: at most 2 relays, and the text says so (real network
        of 23.12.2026: PC, phone A and phone E had the chips; phone E read «Only 1 of 3» four times without a reason)."""
        def full(ids):
            return {a: {"links": [(b, 9000) for b in ids if b != a]} for a in ids}
        t = {}
        for a, spec in full(["me", "dest", "chip1", "chip2", "nochip"]).items():
            t[a] = {"id": a, "name": a, "account": "acc-" + a, "price": 100, "relay_paused": False, "time": time.time(),
                    "links": [{"to": b, "kind": "wifi", "kbit": k, "rtt_ms": 10} for b, k in spec["links"]]}
        places = {"acc-me": "T:me", "acc-chip1": "T:1", "acc-chip2": "T:2"}
        # since 0.128 (task fed9) every relaying device is drawn, chip or not: three devices, a chain of three
        p = privacy.plan(t, "me", "dest", {"relays": 3}, place_of=places.get)
        self.assertEqual(set(p["hops"][:-1]), {"chip1", "chip2", "nochip"})
        p = privacy.plan(t, "me", "dest", {"relays": 4}, place_of=places.get)
        self.assertIsNone(p["hops"])
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual(p["eligible"], 3)
        self.assertEqual(p["possible"]["relays"], 3)
        self.assertEqual(p["short"], "Only 3 of 4 relays reachable right now.")
        self.assertIn("Only 3 other devices relay for others", p["why"])
        self.assertNotIn("owner", p["why"].lower())
        old = privacy.CHIP_RELAYS_ONLY
        privacy.CHIP_RELAYS_ONLY = True
        try:   # the chain of chips (22.12.-25.12.2026): two chips, and the text says why
            p = privacy.plan(t, "me", "dest", {"relays": 3}, place_of=places.get)
            self.assertIsNone(p["hops"])
            self.assertEqual(p["eligible"], 2)
            self.assertEqual(p["possible"]["relays"], 2)
            self.assertIn("Only 2 devices with a verified chip can relay for you", p["why"])
        finally:
            privacy.CHIP_RELAYS_ONLY = old
        p = privacy.plan(t, "me", "dest", {"relays": 2}, place_of=places.get)   # enough chips: no why
        self.assertEqual(len(p["hops"]), 3)
        self.assertNotIn("why", p)


class RealNodes(unittest.TestCase):
    """P pays A directly (0 relays) with a note; A names P and shows the note. A has three neighbours (P, C, D) so it is
    online (K = 3 witnesses) and the payment is secure at once (the setup of test_payment_state)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-paynote-")
        cls.nodes = {}
        for name in ("A", "P", "C", "D"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": "BYTE-" + name, "data_dir": d, "join_key": "49" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False,
                 "markup": 0, "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
                 "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        a, pn = cls.nodes["A"], cls.nodes["P"]
        for name in ("P", "C", "D"):
            port = free_port()
            a.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        g = create_genesis("BYTE-paynote-test", [[pn.account.id, 100000]])
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.start()
        assert wait(lambda: len(a.links) == 3 and pn.signing_key.id in a.topo and a.signing_key.id in pn.topo, 30), "P, C, D did not link to A"
        assert wait(lambda: a.online, 30), "A did not come online with three witnesses"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_note_travels_and_the_recipient_names_the_payer(self):
        a, p = self.nodes["A"], self.nodes["P"]
        r = p.pay(a.signing_key.id, 500, note="  Test payment by   Helper (task 5f05) ")
        self.assertEqual(r["head"].get("accepted"), True)
        sent = next(e for e in p.events if e["type"] == "sent")
        self.assertEqual(sent["note"], "Test payment by Helper (task 5f05)")
        self.assertIn("«Test payment by Helper (task 5f05)»", sent["text"])
        self.assertEqual(p.pay_out[r["stat"]["rid"]]["note"], "Test payment by Helper (task 5f05)")
        self.assertTrue(wait(lambda: any(e["type"] == "received" for e in a.events), 10))
        got = next(e for e in a.events if e["type"] == "received")
        self.assertEqual(got["from_name"], "BYTE-P")              # the device, not «account 1509967e…»
        self.assertIn("from BYTE-P", got["text"])
        self.assertNotIn("from account", got["text"])
        self.assertEqual(got["note"], "Test payment by Helper (task 5f05)")
        row = next(x for x in a.explorer.view({})["tx_mine"] if x["rid"] == r["stat"]["rid"])
        self.assertEqual(row["kind"], "pay")
        self.assertEqual(row["ref"], "note:Test payment by Helper (task 5f05)")
        self.assertEqual(row["from_name"], "BYTE-P")
        with self.assertRaises(ValueError):   # a note must never pose as a system reference
            p.pay(a.signing_key.id, 500, note="relay:1:00")
        r2 = p.pay(a.signing_key.id, 500)   # without a note: as before
        self.assertEqual(r2["head"].get("accepted"), True)
        self.assertNotIn("note", p.pay_out[r2["stat"]["rid"]])
        self.assertEqual(explorer.relay_ref(""), False)

    def test_relay_settlement_is_kind_relay(self):
        a = self.nodes["A"]
        q = {"from": "x", "to": "y", "reference": "relay:13:f129349d97dd52a4dd70cd1368d2452d"}
        self.assertEqual(a.explorer._kind(q), "relay")
        self.assertEqual(a.explorer._kind(dict(q, reference="note:hello")), "pay")


if __name__ == "__main__":
    unittest.main()
