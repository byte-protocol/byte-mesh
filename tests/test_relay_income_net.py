"""Tests: what the Relay page shows as earned is the relay's own margin, not the money it passes on (task e4bf, 22.12.2026).

A -wifi- R1 -wifi- R2 -wifi- T, R1 at 50 %, R2 at 100 %. The sender promises R1 the price of R2 plus R1's wage, so R1's
invoice to A holds R2's money too: `counters["earned"]` (every receipt that answered an invoice) was 150 x bytes for R1
while its balance grew by 50 x bytes. The node now books the relayed part of its debts (`onward`) and counts what it pays
on from it as `forwarded`; `relay_state()["income"]["net"]` = earned - forwarded = the margin the app shows.
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh import route_selection as rs  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
import test_relay_price as tp  # noqa: E402


class NetIncome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-netincome-")
        p1, p2, p3 = 18981, 18982, 18983
        L = lambda p: {"host": "127.0.0.1", "port": p, "kind": "wifi"}
        cls.k = {"A": Node(tp.config(o, "A", connect=[L(p1)])),
                 "R1": Node(tp.config(o, "R1", listen=[L(p1), L(p2)])),
                 "R2": Node(tp.config(o, "R2", connect=[L(p2)], listen=[L(p3)])),
                 "T": Node(tp.config(o, "T", connect=[L(p3)]))}
        g = create_genesis("BYTE-net-income", [[cls.k["A"].account.id, 1_000_000], [cls.k["R1"].account.id, 1_000_000],
                                               [cls.k["R2"].account.id, 1_000_000], [cls.k["T"].account.id, 0]])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        a, t = cls.k["A"], cls.k["T"]
        assert tp.wait(lambda: t.signing_key.id in a.topo and len(rs.edges(a.topo)) >= 6, 40)
        for name, wage in (("R1", 50), ("R2", 100)):
            r = cls.k[name]
            r.settings({"wage": wage})
            assert tp.wait(lambda: a.topo.get(r.signing_key.id, {}).get("price") == wage, 15), "offer not seen"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_net_income_is_the_margin_not_the_gross_receipt(self):
        a, t, r1, r2 = self.k["A"], self.k["T"], self.k["R1"], self.k["R2"]
        before = {n: x.ledger.balance() for n, x in self.k.items()}
        res = a.send_chat(t.signing_key.id, "gross or net: the Relay page must show the margin")
        self.assertEqual(res["state"], "delivered", res)
        self.assertEqual(res["stat"]["route"], ["A", "R1", "R2", "T"])
        b = res["stat"]["bytes"]
        # settled: R1 got A's receipt, R2 got R1's receipt (R1 paid R2's invoice from the money it received)
        self.assertTrue(tp.wait(lambda: r1.counters["earned"] >= 150 * b and r2.counters["earned"] >= 100 * b
                                and r1.counters["forwarded"] >= 100 * b, 20), (r1.counters, r2.counters))
        time.sleep(1)
        d = {n: x.ledger.balance() - before[n] for n, x in self.k.items()}
        self.assertEqual(d["R1"], 50 * b)                        # the real margin of R1 ...
        self.assertEqual(r1.counters["earned"], 150 * b)         # ... while its gross receipt holds R2's money too
        self.assertEqual(r1.counters["forwarded"], 100 * b)      # what it only passed on
        inc = r1.relay_state()["income"]
        self.assertEqual(inc, {"earned": 150 * b, "forwarded": 100 * b, "net": 50 * b})   # what the app shows
        self.assertEqual(inc["net"], d["R1"])
        inc2 = r2.relay_state()["income"]                        # the last relay passes nothing on: net = gross
        self.assertEqual(inc2, {"earned": 100 * b, "forwarded": 0, "net": 100 * b})
        self.assertEqual(inc2["net"], d["R2"])

    def test_2_own_requests_are_not_relayed_money(self):
        # R1 sends its own message over R2: what it pays R2 for that is its own spending, not forwarded relay money
        r1, r2, t = self.k["R1"], self.k["R2"], self.k["T"]
        f0, p0 = r1.counters["forwarded"], r1.counters["paid"]
        res = r1.send_chat(t.signing_key.id, "my own message, my own cost")
        self.assertEqual(res["state"], "delivered", res)
        self.assertEqual(res["stat"]["route"], ["R1", "R2", "T"])
        self.assertTrue(tp.wait(lambda: r1.counters["paid"] > p0, 20), "own invoice not paid")
        time.sleep(1)
        self.assertEqual(r1.counters["forwarded"], f0)   # unchanged: nothing of it was relayed money

    def test_3_live_numbers_of_the_relay_page(self):
        # task 451b: the Relay page shows what was passed on in total and what runs right now
        r1, a, t = self.k["R1"], self.k["A"], self.k["T"]
        lv0 = r1.relay_state()["live"]
        self.assertGreater(lv0["bytes"], 0)                      # the first test relayed a message
        self.assertEqual(lv0["bytes"], r1.counters["relayed_bytes"])
        self.assertEqual(lv0["requests"], r1.counters["relayed_requests"])
        res = a.send_chat(t.signing_key.id, "live rate: this passes through R1 right now")
        self.assertEqual(res["state"], "delivered", res)
        lv = r1.relay_state()["live"]
        self.assertGreater(lv["bytes"], lv0["bytes"])
        self.assertGreater(lv["requests"], lv0["requests"])
        self.assertGreater(lv["rate"], 0)                        # bytes of the last seconds / window
        self.assertEqual(lv["window"], 10)
        r1.relay_flow[:] = [(time.time() - 3600, 5000)]          # old traffic does not count as a live rate
        self.assertEqual(r1.relay_state()["live"]["rate"], 0)


if __name__ == "__main__":
    unittest.main()
