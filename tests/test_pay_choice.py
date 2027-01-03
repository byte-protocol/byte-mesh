"""Tests: the sender picks the relays of a payment, sees the highest fee first, pays never more (task c7cd, owner 1.1.2027
18:37-18:45; replaces «own devices pay over relays too» of 22.12.2026).

- 0 relays = direct = free, for every recipient; an own device is paid directly unless the sender chose a number.
- `pay_quote` names, per number of relays, whether it is possible and the guaranteed highest fee (the n highest prices among
  the eligible relays, privacy.fee_cap); a payment with `max_fee` never costs more, and a chain above the cap is refused
  BEFORE anything is booked (the cap is a ceiling with a stop, never a filter of the draw).
- The draw stays blind to the price (uniform) and comes from the operating system's random source (privacy.rng_default).
- Fitness before chance: legs that measured too little speed for the size are not planned over; a small request takes
  every leg; without a fit chain the plan falls back to every way and says so (`fit` False).
- «Never use the internet»: a chain whose only way runs over an internet leg between two relays is not planned when the
  internet is not an allowed way; the same for the direct leg.
- Real nodes (Sender, Dest, Relay1, Relay2 on 127.0.0.1, relay rate 1:1) for the quote, the cap and the direct way.

python -X utf8 -m unittest tests.test_pay_choice -v
"""
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import pricing, privacy, route_selection  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402


def topo_of(spec):
    """spec: {id: {"links": [(to, kbit[, kind])], "price", "way_prices"}} -> offers with links in both directions."""
    t = {i: {"id": i, "name": i, "account": i, "price": v.get("price", 100), "load": 0, "links": [],
             **({"way_prices": v["way_prices"]} if "way_prices" in v else {})} for i, v in spec.items()}
    for i, v in spec.items():
        for link in v.get("links", []):
            to, kbit, kind = (link + ("wifi",))[:3]
            for a, b in ((i, to), (to, i)):
                if not any(x["to"] == b for x in t[a]["links"]):
                    t[a]["links"].append({"to": b, "kind": kind, "kbit": kbit, "rtt_ms": 10})
    return t


CFG = dict(privacy.clean({}), relays=1, online_min=0)


class Units(unittest.TestCase):
    def test_draw_uses_the_system_random_source(self):
        self.assertIsInstance(privacy.rng_default(), random.SystemRandom)

    def test_need_kbit_small_is_free_big_needs_speed(self):
        self.assertEqual(privacy.need_kbit(pricing.PAY_UNITS), 0)          # a payment: every way, Bluetooth included
        self.assertEqual(privacy.need_kbit(2500), 0)                       # a chat line
        self.assertEqual(privacy.need_kbit(1_000_000), 400)                # 1 MB in about 20 s
        self.assertEqual(privacy.need_kbit(10 ** 9), privacy.FIT_MAX_KBIT)

    def test_fee_cap_is_the_sum_of_the_highest_prices(self):
        cand = {"a": {"price": 100, "price_max": 100}, "b": {"price": 100, "price_max": 101}, "c": {"price": 0, "price_max": 0}}
        self.assertEqual(privacy.fee_cap(cand, 1), 101)
        self.assertEqual(privacy.fee_cap(cand, 2), 201)
        self.assertEqual(privacy.fee_cap(cand, 5), 201)   # fewer candidates than relays: all of them
        self.assertEqual(privacy.fee_cap(cand, 0), 0)

    def test_price_max_takes_the_highest_way_price(self):
        self.assertEqual(privacy.price_max({"price": 100, "way_prices": {"wifi": 100, "bluetooth": 150}}), 150)
        self.assertEqual(privacy.price_max({"price": 100}), 100)
        self.assertEqual(privacy.price_max({"price": 100, "way_prices": {"wifi": -5}}), 100)

    def test_candidates_carry_price_max_and_every_chain_fits_the_cap(self):
        """The draw is blind to the price: with the cap = the n highest prices, EVERY chain of n relays fits, so the cap
        never steers the choice towards cheap relays (the Sybil worry of 1.1.2027 18:40)."""
        t = topo_of({"me": {"links": [("r1", 9000), ("r2", 9000), ("r3", 9000)]},
                     "r1": {"links": [("d", 9000)], "price": 100}, "r2": {"links": [("d", 9000)], "price": 0},
                     "r3": {"links": [("d", 9000)], "price": 100, "way_prices": {"wifi": 120}}, "d": {}})
        cand = privacy.candidates(t, "me", "d", CFG)
        self.assertEqual({k: v["price_max"] for k, v in cand.items()}, {"r1": 100, "r2": 0, "r3": 120})
        cap = privacy.fee_cap(cand, 1, pricing.PAY_UNITS)
        self.assertEqual(cap, 120)
        seen = set()
        for _ in range(60):
            p = privacy.plan(t, "me", "d", CFG)
            self.assertTrue(p["hops"])
            seen.add(p["hops"][0])
            self.assertLessEqual(sum(route_selection.relay_rates(t, "me", p["hops"])) * pricing.PAY_UNITS, cap)
        self.assertEqual(seen, {"r1", "r2", "r3"})   # the expensive relay is drawn like the free one

    def test_relay_with_too_little_balance_is_not_drawn_and_not_in_the_cap(self):
        """can_pay (node._relay_can_pay, task 0b79): a relay that cannot pay the next hop forward is no candidate, so it is
        never drawn and its price never raises the cap; the plan counts it as `broke` and says so."""
        t = topo_of({"me": {"links": [("rich", 9000), ("poor", 9000)]}, "rich": {"links": [("d", 9000)], "price": 100},
                     "poor": {"links": [("d", 9000)], "price": 150}, "d": {}})
        cfg = dict(CFG, can_pay=lambda nid, a: nid != "poor")
        cand = privacy.candidates(t, "me", "d", cfg)
        self.assertEqual(set(cand), {"rich"})
        self.assertEqual(privacy.fee_cap(cand, 1, pricing.PAY_UNITS), 100)   # the poor relay's 150 never counts
        hops = {privacy.plan(t, "me", "d", cfg)["hops"][0] for _ in range(30)}
        self.assertEqual(hops, {"rich"})
        p = privacy.plan(t, "me", "d", dict(cfg, relays=2), _fallback=False)
        self.assertIsNone(p["hops"])
        self.assertEqual(p["broke"], 1)
        self.assertIn("too little BYTE", p["note"])

    def test_fitness_filters_slow_legs_then_falls_back(self):
        t = topo_of({"me": {"links": [("fast", 20000), ("slow", 300)]}, "fast": {"links": [("d", 20000)]},
                     "slow": {"links": [("d", 300)]}, "d": {}})
        for _ in range(20):   # a page of 1 MB never runs over the 300 kbit/s relay (Bluetooth class)
            p = privacy.plan(t, "me", "d", dict(CFG, min_kbit=privacy.need_kbit(1_000_000)))
            self.assertEqual(p["hops"], ["fast", "d"])
            self.assertTrue(p["fit"])
        hops = {privacy.plan(t, "me", "d", dict(CFG, min_kbit=0))["hops"][0] for _ in range(40)}
        self.assertEqual(hops, {"fast", "slow"})   # a payment takes every way
        t2 = topo_of({"me": {"links": [("slow", 300)]}, "slow": {"links": [("d", 300)]}, "d": {}})
        p = privacy.plan(t2, "me", "d", dict(CFG, min_kbit=privacy.need_kbit(1_000_000)))
        self.assertEqual(p["hops"], ["slow", "d"])   # nobody is excluded: the slow way, and the plan says so
        self.assertFalse(p["fit"])
        self.assertIn("slower", p["note"])

    def test_unmeasured_leg_stays_fit(self):
        t = topo_of({"me": {"links": [("r", None)]}, "r": {"links": [("d", None)]}, "d": {}})
        p = privacy.plan(t, "me", "d", dict(CFG, min_kbit=4000))
        self.assertEqual(p["hops"], ["r", "d"])
        self.assertTrue(p["fit"])

    def test_no_internet_leg_anywhere_in_the_chain(self):
        """Internet not an allowed way: a chain whose leg between two relays (or the direct leg) is an internet link is
        not planned; over an allowed leg the same chain is."""
        t = topo_of({"me": {"links": [("r1", 9000)]}, "r1": {"links": [("r2", 9000, "internet")]},
                     "r2": {"links": [("d", 9000)]}, "d": {}})
        local = tuple(k for k in route_selection.KINDS if k != "internet")
        p = privacy.plan(t, "me", "d", dict(CFG, relays=2), allowed=local, _fallback=False)
        self.assertIsNone(p["hops"])
        p = privacy.plan(t, "me", "d", dict(CFG, relays=2), allowed=route_selection.KINDS, _fallback=False)
        self.assertEqual(p["hops"], ["r1", "r2", "d"])
        t2 = topo_of({"me": {"links": [("d", 9000, "internet")]}, "d": {}})
        self.assertIsNone(privacy.plan(t2, "me", "d", dict(CFG, relays=0), allowed=local)["hops"])
        self.assertEqual(privacy.options(t2, "me", "d", dict(CFG, relays=3), allowed=local), [])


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
    return False


class RealNodes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-pay-choice-")
        cls.nodes = {}
        for name in ("Sender", "Dest", "Relay1", "Relay2"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "46" * 32, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "relay_free": False, "listen": [], "connect": [],
                 "nearby": {"interval": 1, "allowed": []}, "contacts_only": False, "lab_loopback": True}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        ns = list(cls.nodes.values())
        places = {x.account.id: "L:" + x.name for x in ns}
        for x in ns:
            x.cfg["lab_places"] = places
        for i, a in enumerate(ns):
            for b in ns[i + 1:]:
                port = free_port()
                b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
                a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        g = create_genesis("BYTE-pay-choice-test", [[x.account.id, 10_000_000] for x in ns])
        for n in ns:
            n.set_genesis(g)
            pricing.sync(n.cfg)
            n.online = True
            n.start()
        everyone = {n.signing_key.id for n in ns}
        assert wait(lambda: all(everyone - {n.signing_key.id} <= set(n.topo) and
                                len(n.links) == len(ns) - 1 for n in ns), 40), "mesh did not come up"
        full = len(ns) * (len(ns) - 1)
        s, d = cls.nodes["Sender"], cls.nodes["Dest"]
        assert wait(lambda: all(len(route_selection.edges(n._route_map())) == full for n in ns)
                    and s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000, 2)["chosen"], 60), \
            "the map of the mesh is not complete"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def settle(self, before, amount, st):
        s = self.nodes["Sender"]
        self.assertTrue(wait(lambda: before - s.ledger.balance() >= amount + int(st["cost"]) * 100, 10))
        time.sleep(0.3)

    def test_1_quote_then_two_relays_never_above_the_shown_maximum(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        q = s.pay_quote(d.signing_key.id)
        self.assertFalse(q["own"])
        self.assertEqual(q["default"], 3)   # a stranger: the Relays setting
        by = {o["relays"]: o for o in q["options"]}
        self.assertTrue(by[0]["possible"])
        self.assertEqual(by[0]["max_fee"], 0)
        self.assertTrue(by[1]["possible"] and by[2]["possible"])
        self.assertFalse(by[3]["possible"])   # only two relays exist
        self.assertEqual(by[2]["max_fee"], 2 * pricing.RATE_BASE * pricing.PAY_UNITS)   # two relays at 1:1
        before = s.ledger.balance()
        r = s.pay(d.signing_key.id, 1000, gift=True, relays=2, max_fee=by[2]["max_fee"])
        self.assertTrue(r["head"].get("accepted"), r["head"])
        st = r["stat"]
        self.assertEqual(len(st["route"]), 4)
        self.assertLessEqual(st["cost"], by[2]["max_fee_byte"])
        self.assertGreater(st["cost"], 0)
        self.settle(before, 1000, st)

    def test_2_direct_is_free_for_everyone(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        before = s.ledger.balance()
        r = s.pay(d.signing_key.id, 1000, gift=True, relays=0, max_fee=0)
        self.assertTrue(r["head"].get("accepted"), r["head"])
        self.assertEqual(r["stat"]["route"], ["Sender", "Dest"])
        self.assertEqual(r["stat"]["cost"], 0)
        self.assertTrue(wait(lambda: before - s.ledger.balance() == 1000, 10))
        time.sleep(0.5)
        self.assertEqual(before - s.ledger.balance(), 1000)   # no relay invoiced anything

    def test_3_cap_too_low_refuses_before_anything_is_booked(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        before, out = s.ledger.balance(), len(s.pay_out)
        with self.assertRaises(ValueError) as e:
            s.pay(d.signing_key.id, 1000, gift=True, relays=2, max_fee=1)
        self.assertIn("above", str(e.exception))
        time.sleep(0.3)
        self.assertEqual(s.ledger.balance(), before)
        self.assertEqual(len(s.pay_out), out)

    def test_4_own_device_is_paid_directly_by_default(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        members = s.own.members
        s.own.members = lambda: set(members()) | {d.signing_key.id}
        try:
            q = s.pay_quote(d.signing_key.id)
            self.assertTrue(q["own"])
            self.assertEqual(q["default"], 0)
            r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000)
            self.assertEqual(r["chosen"]["hops"], [d.signing_key.id])
            before = s.ledger.balance()
            out = s.pay(d.signing_key.id, 1000, gift=True)
            self.assertEqual(out["stat"]["route"], ["Sender", "Dest"])
            self.assertEqual(out["stat"]["cost"], 0)
            self.assertTrue(wait(lambda: before - s.ledger.balance() == 1000, 10))
            # the sender may still choose relays for an own device
            out = s.pay(d.signing_key.id, 1000, gift=True, relays=1)
            self.assertEqual(len(out["stat"]["route"]), 3)
            self.settle(before - 1000, 1000, out["stat"])
        finally:
            s.own.members = members

    def test_5_quote_over_the_app_interface(self):
        import threading
        import urllib.request
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        srv = app_server(s)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{s.cfg['app_port']}/api/pay/quote",
                                         data=json.dumps({"to": d.signing_key.id}).encode(),
                                         headers={"Content-Type": "application/json", "X-Byte-Token": "t"})
            q = json.loads(urllib.request.urlopen(req, timeout=10).read())
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(q["to"], d.signing_key.id)
        self.assertEqual(len(q["options"]), privacy.MAX_RELAYS + 1)
        self.assertEqual(q["options"][0]["max_fee_byte"], 0)


if __name__ == "__main__":
    unittest.main()
