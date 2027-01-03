"""Relay ways (docs/RELAY-WAYS.md): a node relays only for links over the ways its owner picked on the Connect page,
separate from the ways it connects over. Real nodes on 127.0.0.1:

- A -bluetooth- R -wifi- T, R relays only over "hotspot": no route A -> T through R, R refuses a forced request;
- R switches its relay ways to "bluetooth": chat A -> T goes through R, R lists A under "relaying for" with the bytes;
- pure parts: kinds of the ways, link ways of a Wi-Fi link over a BYTE hotspot, route planning with relay_kinds.

python -I -X utf8 -m unittest tests.test_relay_ways -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import relayways, route_selection  # noqa: E402
from tests.test_chain import Mesh, chat, wait  # noqa: E402


class Pure(unittest.TestCase):
    def test_kinds_and_clean(self):
        self.assertIsNone(relayways.kinds(None))
        self.assertEqual(relayways.kinds(["hotspot"]), ["wifi"])
        self.assertEqual(relayways.kinds(["bluetooth", "sound"]), ["bluetooth", "nearby"])
        self.assertEqual(relayways.kinds([]), [])
        self.assertEqual(relayways.kinds(["call"]), ["call"])
        self.assertIn("call", relayways.WAYS)
        self.assertEqual(relayways.clean(["sound", "x", "wifi"]), ["wifi", "sound"])
        self.assertIsNone(relayways.clean(None))

    def test_link_ways(self):
        class S:
            def __init__(self, ip):
                self.ip = ip

            def getsockname(self):
                return (self.ip, 1)

        class L:
            def __init__(self, kind, ip, way=None):
                self.kind, self.sock = kind, S(ip)
                if way:
                    self.way = way
        self.assertEqual(relayways.link_ways(L("wifi", "192.168.137.1", "wifi")), {"wifi", "hotspot"})
        self.assertEqual(relayways.link_ways(L("wifi", "192.168.1.5", "wifi")), {"wifi"})
        self.assertEqual(relayways.link_ways(L("wifi", "192.168.1.5", "wifi"), hotspot_on=True), {"wifi", "hotspot"})
        self.assertEqual(relayways.link_ways(L("bluetooth", "")), {"bluetooth"})
        self.assertTrue(relayways.allows(None, {"sound"}))
        self.assertFalse(relayways.allows([], {"wifi"}))
        self.assertTrue(relayways.allows(["hotspot"], {"wifi", "hotspot"}))
        self.assertFalse(relayways.allows(["hotspot"], {"wifi"}))

    def test_routes_respect_relay_kinds(self):
        topo = {"S": {"name": "S", "price": 0, "links": [{"to": "R", "kind": "bluetooth"}]},
                "R": {"name": "R", "price": 0, "links": [{"to": "S", "kind": "bluetooth"}, {"to": "T", "kind": "wifi"}]},
                "T": {"name": "T", "price": 0, "links": [{"to": "R", "kind": "wifi"}]}}
        self.assertEqual(route_selection.routes(topo, "S", "T"), [["R", "T"]])
        topo["R"]["relay_kinds"] = ["wifi"]                       # relays only for links that come in over Wi-Fi
        self.assertEqual(route_selection.routes(topo, "S", "T"), [])
        self.assertEqual(route_selection.routes(topo, "T", "S"), [["R", "S"]])   # T comes in over Wi-Fi: fine
        self.assertEqual(route_selection.routes(topo, "S", "R"), [["R"]])        # still reachable as a destination

    def test_routes_respect_relay_from(self):
        """0.190 (release watch run 26): «wifi» in relay_kinds stands for Wi-Fi, cable and hotspot; a relay that takes only
        some of its Wi-Fi links names the neighbours it relays for (relay_from), and routes enter it only from those."""
        w = lambda *to: [{"to": x, "kind": "wifi"} for x in to]   # noqa: E731
        topo = {"S": {"name": "S", "price": 0, "links": w("R")}, "T": {"name": "T", "price": 0, "links": w("R")},
                "R": {"name": "R", "price": 0, "links": w("S", "T"), "relay_kinds": ["wifi"]}}
        self.assertEqual(route_selection.routes(topo, "S", "T"), [["R", "T"]], "kinds alone: planned through R")
        topo["R"]["relay_from"] = ["T"]                          # R relays for T's link (hotspot), not for S's (plain Wi-Fi)
        self.assertEqual(route_selection.routes(topo, "S", "T"), [], "S's link is not one R relays for")
        self.assertEqual(route_selection.routes(topo, "T", "S"), [["R", "S"]])
        self.assertEqual(route_selection.routes(topo, "S", "R"), [["R"]], "still reachable as a destination")
        self.assertTrue(route_selection.relays(topo["R"], "wifi"), "without prev (old callers): the kinds decide")
        topo["R"]["relay_from"] = []
        self.assertEqual(route_selection.routes(topo, "T", "S"), [])
        del topo["R"]["relay_from"]                              # an old node (0.189 and older) sends no relay_from
        self.assertEqual(route_selection.routes(topo, "S", "T"), [["R", "T"]])


class RealNodes(unittest.TestCase):
    def test_relay_only_over_the_chosen_way(self):
        m = Mesh()
        try:
            a, r, t = m.node("A"), m.node("R", relay_ways=["hotspot"]), m.node("T")
            m.link(a, r, ("config", "bluetooth"))
            m.link(r, t, ("config", "wifi"))
            m.start()
            tid = t.signing_key.id
            self.assertTrue(wait(lambda: len(a.links) == 1 and len(t.links) == 1 and r.signing_key.id in a.topo
                                 and a.topo[r.signing_key.id].get("relay_kinds") == ["wifi"], 30))
            self.assertEqual(a.routes_for("send", {"type": "payment", "node": tid}, 2500)["list"], [])
            res, _ = chat(a, t, "must not pass")
            self.assertNotEqual(res.get("state"), "delivered", res)
            st = r.relay_state()
            self.assertEqual(st["ways"], ["hotspot"])
            self.assertEqual(st["for"], [])

            r.settings({"relay_ways": ["bluetooth"]})               # the owner picks Bluetooth for relaying
            self.assertTrue(wait(lambda: a.routes_for("send", {"type": "payment", "node": tid}, 2500)["chosen"] is not None, 20))
            res, ms = chat(a, t, "over the relay way")
            self.assertEqual(res["state"], "delivered", res)
            self.assertEqual(res["stat"]["route"], ["A", "R", "T"])
            st = r.relay_state()
            self.assertEqual([e["name"] for e in st["for"]], ["A"])
            self.assertEqual(st["for"][0]["ways"], ["bluetooth"])
            self.assertTrue(st["for"][0]["active"])
            self.assertGreater(st["for"][0]["bytes"], 0)
            self.assertEqual(st["earned"], 0)                       # free relay: nothing earned, still relayed
            self.assertEqual(r.status()["relay"]["ways"], ["bluetooth"])
            sys.stderr.write(f"\n  relay ways: hotspot only -> A->T refused; bluetooth -> delivered A-R-T in {round(ms, 1)} ms, "
                             f"R relayed {st['for'][0]['bytes']} B for A\n")

            r.settings({"relay_ways": None})                        # back to every way
            self.assertNotIn("relay_kinds", r.offer())
            self.assertNotIn("relay_from", r.offer())
        finally:
            m.stop()

    def test_wifi_links_of_a_hotspot_only_relay_are_not_planned(self):
        """Release watch run 26 (1.1.2027, phone D): a relay that relays only over its hotspot and is linked over plain
        Wi-Fi on both sides: until 0.189 the sender planned A-R-T (relay_kinds ["wifi"]) and R answered «does not relay
        over this way»; now R's offer says it relays for nobody, A plans no route through it."""
        m = Mesh()
        try:
            a, r, t = m.node("A"), m.node("R", relay_ways=["hotspot"]), m.node("T")
            m.link(a, r, ("config", "wifi"))
            m.link(r, t, ("config", "wifi"))
            m.start()
            rid, tid = r.signing_key.id, t.signing_key.id
            self.assertTrue(wait(lambda: len(r.links) == 2 and rid in a.topo and a.topo[rid].get("relay_kinds") == ["wifi"]
                                 and a.topo[rid].get("relay_from") == [], 30), a.topo.get(rid))
            self.assertEqual(r.offer()["relay_from"], [])
            self.assertEqual(a.routes_for("send", {"type": "payment", "node": tid}, 2500)["list"], [])
            r.settings({"relay_ways": ["wifi", "lan"]})             # the owner adds Wi-Fi: both links count now
            self.assertTrue(wait(lambda: sorted(a.topo[rid].get("relay_from") or []) == sorted([a.signing_key.id, tid]), 20),
                            a.topo[rid].get("relay_from"))
            self.assertTrue(wait(lambda: a.routes_for("send", {"type": "payment", "node": tid}, 2500)["chosen"] is not None, 20))
            res, _ = chat(a, t, "over the wifi relay")
            self.assertEqual(res["state"], "delivered", res)
        finally:
            m.stop()

    def test_relay_over_the_phone_call_way(self):
        """The way «Phone call» is a relay way like the others (owner 12.12. 07:13): A -call- R -wifi- T."""
        m = Mesh()
        try:
            a, r, t = m.node("A"), m.node("R", relay_ways=["bluetooth"]), m.node("T")
            m.link(a, r, ("config", "call"))
            m.link(r, t, ("config", "wifi"))
            m.start()
            tid = t.signing_key.id
            self.assertTrue(wait(lambda: len(a.links) == 1 and len(t.links) == 1 and r.signing_key.id in a.topo, 30))
            self.assertEqual(a.routes_for("send", {"type": "payment", "node": tid}, 2500)["list"], [])
            r.settings({"relay_ways": ["call"]})
            self.assertEqual(r.offer()["relay_kinds"], ["call"])
            self.assertTrue(wait(lambda: a.routes_for("send", {"type": "payment", "node": tid}, 2500)["chosen"] is not None, 20))
            res, _ = chat(a, t, "over the phone call relay")
            self.assertEqual(res["state"], "delivered", res)
            self.assertEqual(res["stat"]["route"], ["A", "R", "T"])
            self.assertEqual(r.relay_state()["for"][0]["ways"], ["call"])
        finally:
            m.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
