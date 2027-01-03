"""Tests: a gateway that cannot reach the internet never strands the browser (task e4bf, 22.12.2026).

Real finding: a Linux phone behind a BYTE hotspot had an IP route but no working DNS; it offered its exit (on from the
factory since 0.84), the cheapest-route rule picked it among equal prices, and every page failed with «The gateway cannot
reach this address · Try again». Two rules now:
1. the gateway's offer says `up` (TCP to 1.1.1.1 AND a name lookup every 20 s); a gateway that says `up: false` is left
   out of the route choice as long as another gateway remains;
2. when a gateway answers «cannot reach» (no DNS, no uplink: internet_exit.unreachable), the asking node remembers it
   (exit_bad, EXIT_BAD_S) and fetches the page over the next gateway at once; a gateway the user picked by hand is kept.

   User -wifi- GwA (broken: every host becomes no-such-host.invalid) and User -wifi- GwB (works: a real page, needs internet).
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh import internet_exit  # noqa: E402
from mesh import route_selection as rs  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
import test_relay_price as tp  # noqa: E402



class GatewayFallback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.url = "https://example.com/"   # a real page (the exit refuses private addresses, like tests/test_mesh.py)
        cls.folder = o = tempfile.mkdtemp(prefix="byte-gwfallback-")
        pa, pb = 18995, 18996
        L = lambda p: {"host": "127.0.0.1", "port": p, "kind": "wifi"}
        ex = {"active": True, "free": False, "markup": 0}
        cls.k = {"A": Node(tp.config(o, "GwA", listen=[L(pa)], exit=ex)),
                 "B": Node(tp.config(o, "GwB", listen=[L(pb)], exit=ex)),
                 "U": Node(tp.config(o, "User", connect=[L(pa), L(pb)]))}
        g = create_genesis("BYTE-gw-fallback", [[x.account.id, 1_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
        # GwA is broken: whatever it is asked for, it looks up a name that does not exist (a box without DNS behaves so)
        a = cls.k["A"]
        orig = a._destination

        def broken(l, header, s, inner, z, b):
            if (s.get("request") or {}).get("kind") == "web":
                s = dict(s, request=dict(s["request"], url="http://no-such-host.invalid/"))
            return orig(l, header, s, inner, z, b)
        a._destination = broken
        for x in cls.k.values():
            x.start()
        u = cls.k["U"]
        assert tp.wait(lambda: all(x.signing_key.id in u.topo for x in (cls.k["A"], cls.k["B"])) and len(rs.edges(u.topo)) >= 4, 40)
        assert tp.wait(lambda: all(u.topo[x.signing_key.id].get("exit") for x in (cls.k["A"], cls.k["B"])), 20), "exits not seen"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def exits(self, u):
        r = u.routes_for("browse", {"type": "web"}, 3000)
        return sorted(w["names"][-1] for w in r["list"] if len(w["hops"]) == 1)

    def test_1_unreachable_texts(self):
        for t in ("<urlopen error [Errno -3] Try again>", "<urlopen error [Errno -2] Name or service not known>",
                  "<urlopen error [Errno 11001] getaddrinfo failed>", "[Errno 101] Network is unreachable"):
            self.assertTrue(internet_exit.unreachable(t), t)
        for t in ("HTTP Error 404: Not Found", "HTTP Error 503: Service Unavailable", "Reply of 900000 B is larger than allowed", ""):
            self.assertFalse(internet_exit.unreachable(t), t)

    def test_2_a_broken_gateway_is_remembered_and_the_page_comes_over_the_next_one(self):
        u, a, b = self.k["U"], self.k["A"], self.k["B"]
        self.assertEqual(self.exits(u), ["GwA", "GwB"])            # both offered, same price
        seen = {"B": 0}
        ob = b._destination

        def count(l, header, s, inner, z, bb):
            seen["B"] += 1
            return ob(l, header, s, inner, z, bb)
        b._destination = count
        # force the first choice onto the broken one: a page comes nevertheless, from GwB, in the same call
        # two exits at the same price and a direct way each are ranked by a few milliseconds of round trip (the fairness rule only
        # looks at routes with a relay in between), so the first choice would be luck: the test makes GwA the first choice
        real_choose = rs.choose

        def gwa_first(cands, *args, **kw):
            res = real_choose(cands, *args, **kw)
            first = [c for c in cands if c["hops"][-1] == a.signing_key.id]
            if first:
                res["chosen"] = first[0]
            return res
        with unittest.mock.patch.object(rs, "choose", gwa_first):
            r = u.browse({"type": "web", "max_response": 200000}, self.url, "reader_mode")
        self.assertIn("Example Domain", r["html"])
        self.assertEqual(r["stat"]["route"], ["User", "GwB"])
        self.assertIn(a.signing_key.id, u.exit_bad)
        self.assertTrue(any(e["type"] == "gateway" and "GwA" in e["text"] for e in u.events), [e["text"] for e in u.events[-5:]])
        # from now on the broken one is left out of the choice, GwB stays the only exit
        self.assertEqual(self.exits(u), ["GwB"])
        r2 = u.browse({"type": "web", "max_response": 200000}, self.url, "reader_mode")
        self.assertEqual(r2["stat"]["route"], ["User", "GwB"])
        self.assertGreaterEqual(seen["B"], 2)

    def test_3_a_gateway_picked_by_hand_is_still_asked_and_its_error_shown(self):
        u, a = self.k["U"], self.k["A"]
        with self.assertRaises(ValueError) as cm:
            u.browse({"type": "web", "node": a.signing_key.id, "max_response": 200000}, self.url, "reader_mode")
        self.assertTrue(internet_exit.unreachable(str(cm.exception)), str(cm.exception))

    def test_4_an_exit_that_says_its_internet_is_down_is_left_out_while_another_remains(self):
        u, a, b = self.k["U"], self.k["A"], self.k["B"]
        u.exit_bad.clear()
        self.assertEqual(self.exits(u), ["GwA", "GwB"])
        b.internet_check = lambda: False                           # GwB's own check fails: its offer says up: false
        b._inet_t = 0                                              # (0.135, task 5ad1: an up internet is re-checked once a minute; the test does not wait for it)
        self.assertTrue(tp.wait(lambda: u.topo.get(b.signing_key.id, {}).get("exit", {}).get("up") is False, 40), "offer not refreshed")
        self.assertEqual(self.exits(u), ["GwA"])
        a.internet_check = lambda: False                           # both down: both stay, the error will say what is wrong
        a._inet_t = 0
        self.assertTrue(tp.wait(lambda: u.topo.get(a.signing_key.id, {}).get("exit", {}).get("up") is False, 40), "offer not refreshed")
        self.assertEqual(self.exits(u), ["GwA", "GwB"])
        a.internet_check = b.internet_check = lambda: True

    def test_5_exits_with_a_chip_place_are_drawn_first_and_a_net_without_chips_stays_usable(self):
        # task 93e2 (decentralisation audit): an exit sees every URL and needs no chip; placed exits come first
        u, a, b = self.k["U"], self.k["A"], self.k["B"]
        u.exit_bad.clear()
        old = u.rounds.place_of
        try:
            u.rounds.place_of = lambda x: None                                  # nobody holds a place: both stay
            self.assertEqual(self.exits(u), ["GwA", "GwB"])
            u.rounds.place_of = lambda x: "tpm" if x == b.signing_key.id else None
            self.assertEqual(self.exits(u), ["GwB"])                            # only the placed one is drawn
            u.rounds.place_of = lambda x: "tpm" if x == a.signing_key.id else None
            self.assertEqual(self.exits(u), ["GwA"])
            r = u.routes_for("browse", {"type": "web", "node": b.signing_key.id}, 3000)   # picked by hand: kept
            self.assertTrue(r["list"] and r["list"][0]["names"][-1] == "GwB")
        finally:
            u.rounds.place_of = old


if __name__ == "__main__":
    unittest.main()
