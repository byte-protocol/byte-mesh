"""Tests: a relay with a wage below 100 % never pays out of its own pocket (owner 22.12.2026, task 04fa).

A -wifi- R1 -wifi- R2 -wifi- T. The sender promises each relay the next hop's price plus the relay's own wage
(node.send: z[i] = rate[i] + z[i+1]) and a relay refuses a request whose margin is below its wage (node._relay), so the
margin of a relay is wage x bytes >= 0 at ANY wage: below 100 % it earns less, it does not lose. The second part is the
floor for the own balance: a relay without enough BYTE for the next hop stops relaying, its balance never goes negative.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh import route_selection as rs  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
import test_relay_price as tp  # noqa: E402

import shutil  # noqa: E402
import tempfile  # noqa: E402


class WageBelowHundred(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-wagefloor-")
        p1, p2, p3 = 18991, 18992, 18993
        L = lambda p: {"host": "127.0.0.1", "port": p, "kind": "wifi"}
        cls.k = {"A": Node(tp.config(o, "A", connect=[L(p1)])),
                 "R1": Node(tp.config(o, "R1", listen=[L(p1), L(p2)])),
                 "R2": Node(tp.config(o, "R2", connect=[L(p2)], listen=[L(p3)])),
                 "T": Node(tp.config(o, "T", connect=[L(p3)]))}
        g = create_genesis("BYTE-wage-floor", [[cls.k["A"].account.id, 1_000_000], [cls.k["R1"].account.id, 1_000_000],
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

    def balances(self):
        return {n: x.ledger.balance() for n, x in self.k.items()}

    def wage(self, name, wage, rate):
        a, r = self.k["A"], self.k[name]
        r.settings({"wage": wage})
        self.assertEqual(r.offer()["price"], rate)
        self.assertTrue(tp.wait(lambda: a.topo.get(r.signing_key.id, {}).get("price") == rate, 15), "offer not seen")

    def chat(self):
        a, t = self.k["A"], self.k["T"]
        before, e1, e2 = self.balances(), self.k["R1"].counters["earned"], self.k["R2"].counters["earned"]
        res = a.send_chat(t.signing_key.id, "the relays' margin is measured with this message")
        self.assertEqual(res["state"], "delivered", res)
        self.assertEqual(res["stat"]["route"], ["A", "R1", "R2", "T"])
        self.assertTrue(tp.wait(lambda: self.k["R1"].counters["earned"] > e1 and self.k["R2"].counters["earned"] > e2, 20),
                        "invoices not settled")
        time.sleep(1)
        after = self.balances()
        return res["stat"], {n: after[n] - before[n] for n in after}

    def test_1_half_and_full_wage_both_earn_and_nobody_loses(self):
        self.wage("R1", 50, 50)
        self.wage("R2", 100, 100)
        st, d = self.chat()
        b = st["bytes"]
        self.assertEqual((d["R1"], d["R2"]), (b * 50, b * 100))    # each exactly its own wage, R1 less but not below zero
        self.assertEqual(d["A"], -b * 150)
        self.assertEqual(sum(d.values()), 0)

    def test_2_free_relay_in_the_middle_loses_nothing(self):
        self.wage("R1", 0, 0)
        self.wage("R2", 20, 20)
        st, d = self.chat()
        b = st["bytes"]
        self.assertEqual((d["R1"], d["R2"], d["A"]), (0, b * 20, -b * 20))
        self.wage("R1", 100, 100)

    def test_3_relay_without_balance_stops_instead_of_going_below_zero(self):
        a, r1, t = self.k["A"], self.k["R1"], self.k["T"]
        self.wage("R2", 100, 100)
        r1.ledger.balance = lambda: 0                  # R1 has nothing to advance to R2
        r1.ledger.available = lambda: 0
        res = a.send_chat(t.signing_key.id, "no balance at R1")
        self.assertNotEqual(res["state"], "delivered")
        self.assertIn("balance", str(res).lower())


if __name__ == "__main__":
    unittest.main()
