"""Tests: where the earnings come from (task 909d, owner 23.12.2026): `earn` in /api/status tells relaying, the round
reward of the chip place, the exit to the internet (gateway), the stakers' share and hosting apart, each in total, today
and over 7 days; the `earned` event carries the gateway's / the host's part for the app's History.

1. mesh/earnings.py alone: the split rule (gateway first, hosting next, the rest relaying), day buckets, forwarded money.
2. mesh/rounds.py: paid_periods from rule receipts by role and by the day of the round.
3. Real nodes U -wifi- R -wifi- G (G an exit whose every address becomes no-such-host.invalid: no internet needed; the
   error reply is billed like a page) and U -wifi- R -wifi- D (D hosts a page): R earns relay only, G gateway only, D hosting
   only; the explorer marks the receipts.
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh import earnings, reward  # noqa: E402
from mesh import route_selection as rs  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
import test_relay_price as tp  # noqa: E402


class SplitRule(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-earn-")
        self.t = [1_800_000_000.0]
        self.e = earnings.Earnings(self.folder, clock=lambda: self.t[0])

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_sources_of_requests(self):
        self.assertEqual(earnings.source_of({"kind": "web", "url": "https://x"}), "gateway")
        self.assertEqual(earnings.source_of({"kind": "tcp"}), "gateway")
        for k in ("page", "site", "search", "search_submit", "app", "live_pull", "file"):
            self.assertEqual(earnings.source_of({"kind": k}), "hosting", k)
        for k in ("message", "payment", "chat_read", "own_chat", "update", "app:poll"):
            self.assertEqual(earnings.source_of({"kind": k}), "relay", k)
        self.assertEqual(earnings.source_of({"kind": "web", "to": "abc"}), "relay")   # for a hosted web user: not my exit

    def test_gateway_first_hosting_next_rest_relay(self):
        e = self.e
        e.state(relay_net=0)                     # the day starts where the net counter stands (0, task 4c8f)
        e.serve("L1", "gateway", 300)
        e.serve("L1", "hosting", 200)
        self.assertEqual(e.settle("L1", 400, rid="r1"), {"relay": 0, "gateway": 300, "hosting": 100})
        self.assertEqual(e.mark_of("r1"), "gateway")
        self.assertEqual(e.settle("L1", 250, rid="r2"), {"relay": 150, "gateway": 0, "hosting": 100})
        self.assertIsNone(e.mark_of("r2"))                    # mostly relaying: no mark
        self.assertEqual(e.settle("L2", 70, rid="r3"), {"relay": 70, "gateway": 0, "hosting": 0})   # a neighbour I only relay for
        st = e.state(relay_net=720)
        self.assertEqual(st["gateway"], {"total": "300", "today": "300", "week": "300"})
        self.assertEqual(st["hosting"], {"total": "200", "today": "200", "week": "200"})
        self.assertEqual(st["relay"], {"total": "220", "today": "220", "week": "220"})   # 720 net - 300 - 200
        self.assertEqual(st["reward"], {"total": "0", "today": "0", "week": "0", "fees": {"total": "0", "today": "0", "week": "0"}})
        self.assertEqual(st["stake"]["total"], "0")
        self.assertEqual(st["total"]["total"], "720")
        self.assertEqual(earnings.words({"relay": 0, "gateway": 300, "hosting": 0}), "the internet exit")
        self.assertEqual(earnings.words({"relay": 5, "gateway": 0, "hosting": 9}), "relaying and visits to your pages")   # the app: «Earned from visits» (task 37d2)
        self.assertEqual(earnings.words({}), "relaying")

    def test_days_from_the_net_counter_and_the_file(self):
        # task 4c8f: relaying today / this week = what the net counter grew by on that local day (minus the day's gateway
        # and hosting parts), whichever path the money took; until 0.106 only settle()/forwarded() fed the bucket and the
        # PC showed «Relay 8.91 kB today» under a hero of 24.16 MB (finding P1), the Laptop «0 B today» next to 1.37 MB (M1)
        e = self.e
        self.assertEqual(e.state(relay_net=0)["relay"]["today"], "0")     # day 0 starts at 0
        e.settle("L", 1000)                                                  # a receipt for relaying: the counter grew ...
        self.assertEqual(e.state(relay_net=1000)["relay"], {"total": "1000", "today": "1000", "week": "1000"})
        self.assertEqual(e.state(relay_net=600)["relay"]["today"], "600")   # ... 400 of it paid on (counters.forwarded): net 600
        self.assertEqual(e.state(relay_net=900)["relay"]["today"], "900")   # money that reached the counter without settle() counts too
        self.t[0] += 86400                                                   # day 1, first look: what grew over night counts as today
        self.assertEqual(e.state(relay_net=1200)["relay"], {"total": "1200", "today": "300", "week": "1200"})
        self.t[0] += 86400 * 2
        e.serve("L", "gateway", 50)
        e.settle("L", 50)                                                    # day 3: the exit; the counter grew by 50 = all gateway
        st = e.state(relay_net=1250)
        self.assertEqual(st["relay"]["today"], "0")
        self.assertEqual(st["gateway"], {"total": "50", "today": "50", "week": "50"})
        self.t[0] += 86400 * 5                                               # day 8: days 0 and 1 are out of the week, day 3 in it
        st = e.state(relay_net=1250)
        self.assertEqual(st["relay"], {"total": "1200", "today": "0", "week": "0"})
        self.assertEqual(st["gateway"], {"total": "50", "today": "0", "week": "50"})
        self.assertEqual(e.state(relay_net=0)["relay"]["today"], "0")       # counters reset (new network): the day starts anew, never below 0
        # kept on disk: a new object on the same folder knows the totals, the days and the net counter's days
        e2 = earnings.Earnings(self.folder, clock=lambda: self.t[0])
        self.assertEqual(e2.state(0)["gateway"]["week"], "50")
        self.assertEqual(e2.totals, {"gateway": 50})
        self.assertEqual(e2.net_days, e.net_days)
        self.t[0] += 86400 * 10                  # old days leave the file (KEEP_DAYS)
        e2.save()
        old = earnings.day_key(self.t[0] - earnings.KEEP_DAYS * 86400)
        self.assertFalse(any(k < old for k in e2.days) or any(k < old for k in e2.net_days))

    def test_rounds_paid_periods(self):
        # a Rounds-like object: only what paid_periods / _paid_add touch
        from mesh import rounds as roundsmod
        R = roundsmod.Rounds.__new__(roundsmod.Rounds)
        import threading
        R.lock = threading.RLock()
        R.paid_roles, R.paid_total, R.paid_known, R.paid_days, R.paid_out = {}, 0, True, {}, {}
        R.paid_fee_roles, R.paid_fee_days, R.paid_out_fee = {}, {}, {}   # since 0.131 the fee part is kept apart (task e5bb)
        R.paid_out_roles = {}   # since 0.124 (task 16d3) _paid_add keeps the roles per round too
        R.start, R.round_s = int(time.time()) - 5 * 86400, 600   # the network started 5 days ago, 10-min rounds
        R.k = type("K", (), {"account": type("A", (), {"id": "me"})(), "ledger": None})()
        me = "me"

        def q(r, role, amount):
            return {"from": reward.RULE_ACCOUNT, "to": me, "amount": amount, "reference": f"reward:{r}", "chip": {"role": role}}
        today_r = (5 * 86400) // 600 + 1                     # a round of today
        R._paid_add([q(1, "relay", 100), q(1, "confirm", 20), q(today_r, "relay", 50), q(today_r, "route", 5), q(today_r, "confirm", 7)])
        p = R.paid_periods()
        self.assertEqual({k: v for k, v in p["reward"].items() if k != "fees"}, {"total": "155", "today": "55", "week": "155"})   # 5 days ago is inside the week
        self.assertEqual({k: v for k, v in p["stake"].items() if k != "fees"}, {"total": "27", "today": "7", "week": "27"})
        self.assertEqual(p["reward"]["fees"], {"total": "0", "today": "0", "week": "0"})   # no «fees» in these chips: all issuance
        R._paid_add([q(today_r, "relay", 50)], sign=-1)       # a stronger certificate took round today_r's relay money back
        p = R.paid_periods()
        self.assertEqual(p["reward"]["today"], "5")
        self.assertEqual(p["reward"]["total"], "105")


class RealNodes(unittest.TestCase):
    """U -wifi- R -wifi- G (exit, broken address: no internet) and R -wifi- D (page «board»). R relays, G is the gateway, D the host."""
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-earnsrc-")
        pr, pg, pd = 18991, 18992, 18993
        L = lambda p: {"host": "127.0.0.1", "port": p, "kind": "wifi"}   # noqa: E731
        cls.k = {"U": Node(tp.config(o, "U", connect=[L(pr)])),
                 "R": Node(tp.config(o, "R", listen=[L(pr)], connect=[L(pg), L(pd)])),
                 "G": Node(tp.config(o, "G", listen=[L(pg)], exit={"active": True, "free": False, "markup": 0})),
                 "D": Node(tp.config(o, "D", listen=[L(pd)],
                                     services=[{"name": "board", "title": "board", "folder": "pages/pc", "price": 100}]))}   # a paid page
        g = create_genesis("BYTE-earn-sources", [[x.account.id, 1_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
        gw = cls.k["G"]
        orig = gw._destination

        def broken(l, header, s, inner, z, b):   # no internet in the test: the exit answers an error, billed like a page
            if (s.get("request") or {}).get("kind") == "web":
                s = dict(s, request=dict(s["request"], url="http://no-such-host.invalid/"))
            return orig(l, header, s, inner, z, b)
        gw._destination = broken
        for x in cls.k.values():
            x.start()
        u = cls.k["U"]
        assert tp.wait(lambda: all(x.signing_key.id in u.topo for x in cls.k.values()) and len(rs.edges(u.topo)) >= 6, 40)
        assert tp.wait(lambda: u.topo[gw.signing_key.id].get("exit"), 20), "exit not seen"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_gateway_host_and_relay_told_apart(self):
        u, r, g, d = self.k["U"], self.k["R"], self.k["G"], self.k["D"]
        for x in (r, g, d):
            self.assertEqual(x.earn_state()["total"]["total"], "0")
        with self.assertRaises(ValueError):   # the exit cannot reach the address: the error reply is billed all the same
            u.browse({"type": "web", "max_response": 200000}, "https://example.com/", "reader_mode",
                     hops=[r.signing_key.id, g.signing_key.id])
        u.browse({"type": "page", "node": d.signing_key.id, "service": "board"}, "", "full", hops=[r.signing_key.id, d.signing_key.id])
        self.assertTrue(tp.wait(lambda: g.counters["earned"] > 0 and d.counters["earned"] > 0 and r.counters["forwarded"] > 0, 25),
                        (g.counters, d.counters, r.counters))
        time.sleep(1)
        eg, ed, er = g.earn_state(), d.earn_state(), r.earn_state()
        # the gateway: everything it earned is the exit, nothing relaying
        self.assertEqual(eg["gateway"]["total"], str(g.relay_state()["income"]["net"]))
        self.assertGreater(int(eg["gateway"]["total"]), 0)
        self.assertEqual(eg["relay"]["total"], "0")
        self.assertEqual(eg["gateway"]["today"], eg["gateway"]["total"])
        # the host: everything is hosting
        self.assertEqual(ed["hosting"]["total"], str(d.relay_state()["income"]["net"]))
        self.assertGreater(int(ed["hosting"]["total"]), 0)
        self.assertEqual(ed["relay"]["total"], "0")
        # the relay in the middle: relaying only, net of what it passed on to G and D
        self.assertEqual(er["relay"]["total"], str(r.relay_state()["income"]["net"]))
        self.assertGreater(int(er["relay"]["total"]), 0)
        self.assertEqual(er["gateway"]["total"], "0")
        self.assertEqual(er["hosting"]["total"], "0")
        self.assertEqual(er["relay"]["today"], er["relay"]["total"])
        # the events say what the receipt paid for, with the part for the app's History
        ev_g = [e for e in g.events if e["type"] == "earned"]
        self.assertTrue(ev_g and all(e.get("gateway") == e["amount"] and "internet exit" in e["text"] for e in ev_g), ev_g)
        ev_d = [e for e in d.events if e["type"] == "earned"]
        self.assertTrue(ev_d and all(e.get("hosting") == e["amount"] and "pages" in e["text"] for e in ev_d), ev_d)
        ev_r = [e for e in r.events if e["type"] == "earned"]
        self.assertTrue(ev_r and all("gateway" not in e and "hosting" not in e and "for relaying" in e["text"] for e in ev_r), ev_r)
        # the status block and the explorer's mark
        st = g.status()
        self.assertEqual(st["earn"]["gateway"], eg["gateway"])
        self.assertEqual(st["earn"]["total"]["total"], eg["gateway"]["total"])
        mine = [x for x in g.explorer.view()["tx_mine"] if x["kind"] == "relay" and x["dir"] == "in"]
        self.assertTrue(mine and all(x.get("source") == "gateway" for x in mine), mine)
        # the file survives a new object (a restart): the gateway's total stays apart from relaying
        again = earnings.Earnings(g.data_dir)
        self.assertEqual(again.state(g.relay_state()["income"]["net"])["gateway"]["total"], eg["gateway"]["total"])


if __name__ == "__main__":
    unittest.main()
