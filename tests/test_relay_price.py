"""Tests: relay wage in percent of what is relayed, 0 % free, 100 % = 1:1 (owner 12.12.2026 10:57, mesh/pricing.py,
in the node since 0.76, task 7bad); gateway and host 1:1 plus a markup.

- The unit is the same in app and node: the app sends the wage in percent, the node announces it as the rate
  (110 % is 1.1 times, not 10 times: bug W2 in byte/docs/OWNER-ENTSCHEIDE.md). An older app sending `markup` m means
  the same price as a wage of 100 + m.
- A relay may go completely free (switch Free or wage 0) and below 1:1 (50 % = half a BYTE per byte).
- Route choice prefers cheap relays nearby; the user picks "cheapest" or "offline (not over the internet)".
- Three real nodes over 127.0.0.1 (A - R - T): R earns exactly 1:1, 1.1x with 110 %, half with 50 %, nothing when free.

python -X utf8 -m unittest tests.test_relay_price -v
"""
import json
import os
import random
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import pricing, route_selection as rs, units  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402


def topo_from(edge_list, prices):
    t = {k: {"name": k, "price": p, "links": []} for k, p in prices.items()}
    for a, b, kind, rtt in edge_list:
        t[a]["links"].append({"to": b, "kind": kind, "kbit": 50000, "rtt_ms": rtt})
        t[b]["links"].append({"to": a, "kind": kind, "kbit": 50000, "rtt_ms": rtt})
    return t


def choose(t, profile="cheapest", dest_price=0):
    allowed = rs.allowed_kinds(profile, None)
    ks = [rs.evaluate(t, "S", w, dest_price, 1000) for w in rs.routes(t, "S", "Z", allowed)]
    return rs.choose(ks, profile, rng=random.Random(1))


def setUpModule():
    # the model tests speak the legacy unit (1 BYTE = 100: a rate IS the wage in percent); the unit of this process follows
    # the last ledger opened (units.apply), so pin it here and give the new rule back at the end (task 44bc)
    units.configure(units.DECIMALS_OLD)


def tearDownModule():
    units.configure(units.DECIMALS_NEW)


class EightDecimals(unittest.TestCase):
    """Under «units:8» (1 BYTE = 10^8 units, task 44bc) a rate is units per relayed byte: 1:1 = 10^8, 50 % = 5 x 10^7; the
    wage stays whole percent, route prices still add up, and the texts read the same."""

    def setUp(self):
        units.configure(units.DECIMALS_NEW)

    def tearDown(self):
        units.configure(units.DECIMALS_OLD)

    def test_rates_scale_with_the_unit(self):
        U = 10 ** 8
        self.assertEqual(pricing.RATE_BASE, U)
        self.assertEqual((pricing.relay_rate(), pricing.relay_rate(50), pricing.relay_rate(0), pricing.relay_rate(10 ** 6)), (U, U // 2, 0, 2 * U))   # the ceiling 200 % (0.182)
        self.assertEqual((pricing.rate(), pricing.rate(1), pricing.rate(10), pricing.rate(25, free=True)), (U, 101 * U // 100, 110 * U // 100, 0))
        self.assertEqual((pricing.per_byte(pricing.rate(10)), pricing.per_byte(pricing.relay_rate(150))), (1.1, 1.5))   # 150 %: within the ceiling of 200 % (0.182)
        self.assertEqual((pricing.wage_text(0), pricing.wage_text(100), pricing.wage_text(50), pricing.wage_text(70, True)), ("free", "1:1", "50 %", "free"))
        self.assertEqual((pricing.MAX_WAGE, pricing.wage_from_markup(7), pricing.clean_wage(50)), (200, 107, 50))   # percent, not units; 200 % since 0.182 (1100 before)
        c = {"wage": 107, "relay_way_wage": {"hotspot": 105}, "exit": {"markup": 7, "free": False}}
        pricing.sync(c)
        self.assertEqual((c["price"], c["way_prices"], c["exit"]["price"]), (107 * U // 100, {"hotspot": 105 * U // 100}, 107 * U // 100))
        self.assertEqual((pricing.invoice_units(U - 1), pricing.invoice_units(U), pricing.whole_byte(77 * U // 10), pricing.to_byte(77 * U // 10)), (0, U, 7, 7.7))
        t = topo_from([("S", "R", "wifi", 10), ("R", "Z", "wifi", 10)], {"S": 0, "R": pricing.relay_rate(50), "Z": 0})
        r = choose(t, dest_price=pricing.rate(0))
        self.assertEqual((r["chosen"]["price_per_byte"], r["chosen"]["rate"]), (1.5, U + U // 2))


class Model(unittest.TestCase):
    def setUp(self):
        units.configure(units.DECIMALS_OLD)   # a test before may have opened a ledger of the new unit (units.apply)

    def test_rate_is_one_to_one_plus_percent_or_free(self):
        self.assertEqual(pricing.rate(), 100)                 # default: 1:1 + 0 %
        self.assertEqual(pricing.rate(10), 110)               # 10 % = 1.1 times
        self.assertEqual(pricing.per_byte(pricing.rate(10)), 1.1)
        self.assertEqual(pricing.rate(1), 101)                # 1-% steps stay whole numbers
        self.assertEqual(pricing.rate(25, free=True), 0)      # free beats any markup
        self.assertEqual(pricing.rate(-5), 100)               # no negative markup
        self.assertEqual(pricing.rate("x"), 100)

    def test_relay_rate_is_the_wage(self):
        self.assertEqual(pricing.relay_rate(), 100)            # default: 100 % = 1:1
        self.assertEqual(pricing.relay_rate(50), 50)           # half a BYTE per relayed byte (12.12. 10:57)
        self.assertEqual(pricing.per_byte(pricing.relay_rate(150)), 1.5)   # within the ceiling of 200 % (0.182)
        self.assertEqual(pricing.relay_rate(0), 0)             # 0 % = free
        self.assertEqual(pricing.relay_rate(80, free=True), 0) # the switch Free beats any wage
        self.assertEqual(pricing.relay_rate(-5), 0)            # no negative wage
        self.assertEqual(pricing.relay_rate(10 ** 6), pricing.MAX_WAGE)   # 200 % since 0.182 (task ce08; 1100 until 0.181)
        self.assertEqual(pricing.relay_rate("x"), 100)
        self.assertEqual((pricing.wage_text(0), pricing.wage_text(100), pricing.wage_text(50), pricing.wage_text(70, True)),
                         ("free", "1:1", "50 %", "free"))

    def test_valid_rates(self):
        for ok in (0, 1, 50, 99, 100, 101, 250, 1100):
            self.assertTrue(pricing.rate_ok(ok), ok)
        for bad in (-1, -100, 1.5, "100", True, None):
            self.assertFalse(pricing.rate_ok(bad), bad)

    def test_old_configs_migrate(self):
        c = {"markup": 7, "relay_way_markup": {"hotspot": 5}}   # the node until 0.75: 1:1 + 7 % -> the same price as 107 %
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["price"], "markup" in c, c["relay_way_wage"], c["way_prices"]),
                         (107, 107, False, {"hotspot": 105}, {"hotspot": 105}))
        c = {"price": 10, "exit": {"active": True, "price": 0}}      # what the old app saved: percent in `price`
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["relay_free"], c["price"]), (110, False, 110))
        self.assertEqual((c["exit"]["free"], c["exit"]["price"]), (True, 0))   # an old free exit stays as it was; the app turns it to 1:1 + 1 % when it switches sharing on
        c = {"price": 0}                                               # old default 0 -> new default 1:1
        pricing.migrate(c)
        self.assertEqual(c["price"], 100)
        c = {"price": 0, "free": True, "exit": {"price": 5}}            # the free switch was on
        pricing.migrate(c)
        self.assertEqual((c["price"], c["exit"]["price"], c["exit"]["markup"]), (0, 105, 5))
        before = json.dumps(c, sort_keys=True)
        self.assertFalse(pricing.migrate(c))                            # a second start changes nothing
        self.assertEqual(json.dumps(c, sort_keys=True), before)

    def test_gateway_default_one_percent_on_top(self):
        # owner 23:17: the gateway (Share internet) is not free, default 1 % on top of 1:1, a chosen markup stays
        c = {"exit": {"active": True, "free": False, "markup": 7}}
        pricing.migrate(c)
        self.assertEqual(c["exit"]["price"], 107)
        self.assertEqual(pricing.gateway_default()["markup"], 1)
        self.assertIs(pricing.gateway_default()["active"], True)   # on from the factory (owner 21.12.2026 17:36)
        self.assertIs(pricing.gateway_default()["free"], False)
        self.assertEqual(pricing.rate(**{k: pricing.gateway_default()[k] for k in ("markup", "free")}), 101)

    def test_factory_setting_relay_off_and_one_to_one(self):
        # owner 12.12. 08:31: a new device relays only once the owner switches it on; then at 100 % = 1:1 (the mark on
        # the slider, W21 / 14.12. 16:30 a; until 0.75 the node started at 1:1 + 1 %)
        from mesh import relayways
        self.assertFalse(relayways.DEFAULT_ON)
        c = {}
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["price"]), (100, 100))
        o = tempfile.mkdtemp(prefix="byte-factory-")
        try:
            p = os.path.join(o, "n.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"name": "N", "data_dir": os.path.join(o, "n"), "join_key": "78" * 32, "token": "t", "app_port": 18999}, f)
            n = Node(p)   # the main network is of the new unit: this model speaks the legacy one, so pin it again
            units.configure(units.DECIMALS_OLD)
            pricing.sync(n.cfg)
            self.assertTrue(n.cfg["pause_relay"])
            self.assertTrue(n.offer().get("relay_paused"))
            self.assertEqual((n.relay_state()["on"], n.relay_state()["wage"], n.offer()["price"]), (False, 100, 100))
            n.settings({"pause_relay": False})   # the owner switches it on
            self.assertFalse(n.offer().get("relay_paused"))
        finally:
            shutil.rmtree(o, ignore_errors=True)

    def test_whole_byte_invoices(self):
        self.assertEqual(pricing.whole_byte(110 * 7), 7)       # 7.7 BYTE in whole BYTE (display)
        self.assertEqual(pricing.invoice_units(110 * 7), 770)  # 7.70 BYTE owed: all 770 units invoiced (14.12.)
        self.assertEqual(pricing.invoice_units(99), 0)         # under 1.00 BYTE waits
        self.assertEqual(pricing.to_byte(110 * 7), 7.7)


class RouteChoice(unittest.TestCase):
    def test_cheaper_relay_nearby_takes_the_route(self):
        t = topo_from([("S", "R1", "wifi", 20), ("R1", "Z", "wifi", 20),
                       ("S", "R2", "wifi", 20), ("R2", "Z", "wifi", 20)], {"S": 0, "R1": 110, "R2": 100, "Z": 0})
        self.assertEqual(choose(t)["chosen"]["names"], ["R2", "Z"])   # 1:1 beats 1:1 + 10 %

    def test_every_relay_adds_one_to_one_so_near_is_cheaper(self):
        # far: S - A - B - Z (two relays at 1:1 = 2.0); near: S - C - Z (one relay at 1:1 + 50 % = 1.5)
        t = topo_from([("S", "A", "wifi", 5), ("A", "B", "wifi", 5), ("B", "Z", "wifi", 5),
                       ("S", "C", "wifi", 80), ("C", "Z", "wifi", 80)], {"S": 0, "A": 100, "B": 100, "C": 150, "Z": 0})
        r = choose(t)
        self.assertEqual(r["chosen"]["names"], ["C", "Z"])
        self.assertEqual(r["chosen"]["price_per_byte"], 1.5)
        self.assertEqual([c["price_per_byte"] for c in r["list"]], [1.5, 2.0])

    def test_free_relay_and_fewer_hops_at_equal_price(self):
        # all free (open hotspots): at the same price the nearer route (fewer hops) wins
        t = topo_from([("S", "F1", "wifi", 5), ("F1", "F2", "wifi", 5), ("F2", "Z", "wifi", 5),
                       ("S", "F3", "wifi", 60), ("F3", "Z", "wifi", 60)], {"S": 0, "F1": 0, "F2": 0, "F3": 0, "Z": 0})
        r = choose(t)
        self.assertEqual(r["chosen"]["names"], ["F3", "Z"])
        self.assertEqual(r["chosen"]["cost"], 0)
        # a free relay beats a 1:1 relay
        t = topo_from([("S", "P", "wifi", 5), ("P", "Z", "wifi", 5), ("S", "F", "wifi", 50), ("F", "Z", "wifi", 50)],
                      {"S": 0, "P": 100, "F": 0, "Z": 0})
        self.assertEqual(choose(t)["chosen"]["names"], ["F", "Z"])

    def test_user_picks_cheapest_or_offline(self):
        # cheapest goes over the free internet relay I; offline never touches the internet, even if it costs more
        t = topo_from([("S", "I", "internet", 10), ("I", "Z", "internet", 10),
                       ("S", "M", "bluetooth", 40), ("M", "Z", "wifi", 40)], {"S": 0, "I": 0, "M": 120, "Z": 0})
        self.assertEqual(choose(t, "cheapest")["chosen"]["names"], ["I", "Z"])
        r = choose(t, "offline")
        self.assertEqual(r["chosen"]["names"], ["M", "Z"])
        self.assertTrue(all("internet" not in c["kinds"] for c in r["list"]))

    def test_price_per_way(self):
        # «Add connection» (12.12.): R asks 1:1 in general but +30 % over Bluetooth; S enters R over Bluetooth, Q over Wi-Fi
        t = topo_from([("S", "R", "bluetooth", 5), ("R", "Z", "wifi", 5), ("Q", "R", "wifi", 5)], {"S": 0, "Q": 0, "R": 100, "Z": 0})
        for l in t["R"]["links"]:
            l["way"] = {"S": "bluetooth", "Z": "wifi", "Q": "wifi"}[l["to"]]
        t["R"]["way_prices"] = {"bluetooth": 130}
        self.assertEqual(rs.hop_rate(t, "S", "R"), 130)
        self.assertEqual(rs.hop_rate(t, "Q", "R"), 100)
        self.assertEqual(rs.relay_rates(t, "S", ["R", "Z"]), [130])
        self.assertEqual(choose(t)["chosen"]["price_per_byte"], 1.3)
        t["R"]["way_prices"] = {"bluetooth": 50}   # a wage below 1:1 over one way (12.12. 10:57)
        self.assertEqual(rs.hop_rate(t, "S", "R"), 50)
        t["R"]["way_prices"] = {"bluetooth": -5}   # nonsense: the general price counts
        self.assertEqual(rs.hop_rate(t, "S", "R"), 100)
        c = {"wage": 100, "relay_way_wage": {"hotspot": 105, "wifi": 100}}
        pricing.sync(c)
        self.assertEqual((c["price"], c["way_prices"]), (100, {"hotspot": 105}))   # a way at the general price is no exception
        c["relay_free"] = True
        pricing.sync(c)
        self.assertEqual((c["price"], c.get("way_prices")), (0, None))             # free stays free on every way

    def test_relay_below_one_to_one_is_a_cheaper_route(self):
        # until 0.75 a rate between free and 1:1 was invalid and the relay skipped; since 10:57 it is a wage of 50 %
        t = topo_from([("S", "X", "wifi", 5), ("X", "Z", "wifi", 5), ("S", "G", "wifi", 5), ("G", "Z", "wifi", 5)],
                      {"S": 0, "X": 50, "G": 100, "Z": 0})
        self.assertEqual(sorted(rs.routes(t, "S", "Z")), [["G", "Z"], ["X", "Z"]])
        self.assertEqual(choose(t)["chosen"]["names"], ["X", "Z"])
        t["X"]["price"] = -50   # a negative price never takes a route
        self.assertEqual(rs.routes(t, "S", "Z"), [["G", "Z"]])


PORTS = iter(range(18930, 18990))


def config(folder, name, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "77" * 32, "token": "t", "pause_relay": False, "markup": 0,
         "app_port": next(PORTS), "settings": {"profile": "cheapest"}, "contacts_only": False,
         "privacy": {"relays": 0}, "exit": {"active": False, "free": False, "markup": 1}}   # tests: no exit unless asked (factory default ON since 21.12., tests/test_gateway_default_on.py)
    c.update(kw)
    p = os.path.join(folder, name + ".json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(c, f)
    return p


def wait(f, s=30):
    t0 = time.time()
    while time.time() - t0 < s:
        if f():
            return True
        time.sleep(0.2)
    return False


class RealNodes(unittest.TestCase):
    """A -wifi- R -wifi- T. A pays T, the onion goes through R; the test configs pin relaying on at 1:1 (+0 %)."""

    def setUp(self):
        units.configure(units.DECIMALS_OLD)

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-price-")
        pr, pt = 18901, 18902
        cls.k = {"A": Node(config(o, "A", connect=[{"host": "127.0.0.1", "port": pr, "kind": "wifi"}])),
                 "R": Node(config(o, "R", listen=[{"host": "127.0.0.1", "port": pr, "kind": "wifi"},
                                                  {"host": "127.0.0.1", "port": pt, "kind": "wifi"}])),
                 "T": Node(config(o, "T", connect=[{"host": "127.0.0.1", "port": pt, "kind": "wifi"}]))}
        g = create_genesis("BYTE-relay-price", [[x.account.id, 1_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        units.configure(units.DECIMALS_OLD)   # a genesis without the tag «units:8» is the legacy unit, whatever the nodes did
        for x in cls.k.values():
            pricing.sync(x.cfg)   # the nodes were made under the main network (new unit): their prices follow the unit again
        a, t = cls.k["A"], cls.k["T"]
        assert wait(lambda: t.signing_key.id in a.topo and len(rs.edges(a.topo)) >= 4)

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

    def set_r(self, d, rate):
        a, r = self.k["A"], self.k["R"]
        r.settings(d)
        self.assertEqual(r.offer()["price"], rate)
        self.assertTrue(wait(lambda: a.topo.get(r.signing_key.id, {}).get("price") == rate, 15), "offer not seen")

    def pay_through_r(self, chat=True):
        """A chat message (priced by size: rate x bytes) or, with chat=False, a payment of 50 (a small packet since
        12.12. 09:55: PAY_UNITS per relay, tests/test_payment_fee.py) through R; returns (stat, balance change)."""
        a, r, t = self.k["A"], self.k["R"], self.k["T"]
        before, earned = self.balances(), r.counters["earned"]
        if chat:
            res = a.send_chat(t.signing_key.id, "the rate is measured with this message")
            self.assertEqual(res["state"], "delivered", res)
        else:
            res = a.pay(t.signing_key.id, 5000)
            self.assertTrue(res["head"]["accepted"], res)
        self.assertEqual(res["stat"]["route"], ["A", "R", "T"])
        st = res["stat"]
        if st["cost"]:   # R invoices A after the reply; wait until the receipt is in
            self.assertTrue(wait(lambda: r.counters["earned"] > earned
                                 and r.receivable.get(a.signing_key.id, 0) < pricing.RATE_BASE, 15), "invoice not settled")
        time.sleep(1)
        after = self.balances()
        return st, {n: after[n] - before[n] for n in after}

    def test_1_one_to_one(self):
        r = self.k["R"]
        self.assertEqual((r.cfg["wage"], bool(r.cfg.get("relay_free")), r.offer()["price"]), (100, False, 100))
        st, d = self.pay_through_r()
        self.assertEqual(st["price_per_byte"], 1.0)
        self.assertEqual(d["R"], st["bytes"] * 100)            # 1:1: as many BYTE as it relayed bytes (units)
        self.assertEqual(d["A"], -st["bytes"] * 100)
        self.assertEqual(d["T"], 0)
        self.assertEqual(sum(d.values()), 0)
        st, d = self.pay_through_r(chat=False)                 # a payment is a small packet: PAY_UNITS (1 byte) per relay
        self.assertTrue(st["flat"])
        self.assertEqual((st["cost"], d["R"], d["A"], d["T"]), (1.0, 100, -5100, 5000))   # units: 1.00 BYTE to R

    def test_2_ten_percent_is_one_point_one_not_ten_times(self):
        self.set_r({"wage": 110}, 110)                       # what the app sends now
        st, d = self.pay_through_r()
        self.assertEqual(st["price_per_byte"], 1.1)
        self.assertEqual(st["rate"], 110)
        self.assertEqual(d["R"], st["bytes"] * 110)    # units: the whole count is invoiced (above 1.00 BYTE), nothing waits
        self.assertLess(d["R"], 200 * st["bytes"])            # never the tenfold
        self.set_r({"markup": 10}, 110)                      # an app of 0.75 sends 1:1 + 10 %: the same price
        self.set_r({"price": 10}, 110)                       # an older app sending `price: 10` means 10 % on top too
        self.assertEqual(self.k["R"].relay_state()["wage"], 110)

    def test_6_half_wage_is_half_a_byte_per_byte(self):
        # owner 12.12. 10:57: «0.5 = half comes back»: the relay earns half a BYTE per byte it passes on
        self.set_r({"wage": 50}, 50)
        st, d = self.pay_through_r()
        self.assertEqual((st["rate"], st["price_per_byte"]), (50, 0.5))
        self.assertEqual(d["R"], st["bytes"] * 50)
        self.assertEqual(d["A"], -st["bytes"] * 50)
        self.set_r({"wage": 100}, 100)

    def test_3_free_relay_costs_nothing(self):
        self.set_r({"relay_free": True}, 0)                  # e.g. an open hotspot
        st, d = self.pay_through_r(chat=False)
        self.assertEqual((st["cost"], st["price_per_byte"]), (0, 0))
        self.assertEqual(d["R"], 0)
        self.assertEqual(d["A"], -5000)
        s = self.k["R"].status()
        self.assertTrue(s["relay_free"])
        self.assertTrue(s["relay"]["free"])
        self.set_r({"relay_free": False, "wage": 100}, 100)   # back to 1:1

    def test_5_price_per_way_is_paid_by_the_way_in(self):
        a, r = self.k["A"], self.k["R"]
        r.settings({"relay_way_wage": {"bluetooth": 150}})    # another way: A comes in over Wi-Fi, still 1:1
        self.assertEqual(r.offer()["way_prices"], {"bluetooth": 150})
        st, d = self.pay_through_r()
        self.assertEqual(st["rate"], 100)
        r.settings({"relay_way_markup": {"wifi": 20}})        # now the way A comes in over (an old app: 1:1 + 20 %)
        self.assertEqual(r.offer()["price"], 100)
        self.assertTrue(wait(lambda: (a.topo.get(r.signing_key.id, {}).get("way_prices") or {}).get("wifi") == 120, 15), "offer not seen")
        st, d = self.pay_through_r()
        self.assertEqual((st["rate"], st["price_per_byte"]), (120, 1.2))
        self.assertEqual(d["R"], st["bytes"] * 120)
        self.assertEqual(r.relay_state()["way_wage"], {"bluetooth": 150, "wifi": 120})
        r.settings({"relay_way_wage": {"wifi": None, "bluetooth": None}})   # back to the general price
        self.assertNotIn("way_prices", r.offer())
        self.assertEqual(r.relay_state()["way_wage"], {})

    def test_4_settings_survive_a_restart(self):
        r = self.k["R"]
        self.set_r({"wage": 70}, 70)
        with open(r.config_path, encoding="utf-8") as f:
            c = json.load(f)
        self.assertEqual((c["wage"], c["relay_free"], c["price"], "markup" in c), (70, False, 70, False))
        self.set_r({"wage": 100}, 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
