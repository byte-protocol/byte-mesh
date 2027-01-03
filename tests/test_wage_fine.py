"""Fine relay wage and gateway fee in basis points (0.182, task ce08; owner 31.12.2026 23:34: «100.05 %», steps of 0.1 / 0.01 %,
a realistic ceiling instead of 500 %).

- The app sends `wage_bp` (1 bp = 0.01 %, 10000 = 1:1), `relay_way_wage_bp` and `exit.markup_bp`; the node keeps the whole
  percent `wage` / `relay_way_wage` / `exit.markup` next to them, rounded, so an app or node before 0.182 reads the same
  price to the percent, and an app before 0.182 that still sends `wage` is understood as before.
- The rate in the offer stays a whole number of units per relayed byte: under «units:8» 100.05 % is exactly 100,050,000
  units (the fine steps cost no protocol change: every node only ever reads `price`); under the two-decimal rule a rate is
  whole percent and a fine wage rounds to the nearest percent.
- Ceiling 200 % (MAX_WAGE_BP = 20000; the gateway markup 100 % on top, the same 200 % in all): more is clamped, also in
  an old config that still carries 500 %.
- The event and the status say «100.05 %».

python -X utf8 -m unittest tests.test_wage_fine -v
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import pricing, units  # noqa: E402
from mesh.node import Node  # noqa: E402

U = 10 ** 8


def setUpModule():
    units.configure(units.DECIMALS_NEW)


def tearDownModule():
    units.configure(units.DECIMALS_NEW)


class Model(unittest.TestCase):
    def setUp(self):
        units.configure(units.DECIMALS_NEW)

    def test_bounds_and_cleaning(self):
        self.assertEqual((pricing.BP, pricing.MAX_WAGE, pricing.MAX_WAGE_BP, pricing.MAX_MARKUP, pricing.MAX_MARKUP_BP), (10000, 200, 20000, 100, 10000))
        self.assertEqual((pricing.clean_wage_bp(10005), pricing.clean_wage_bp("10005"), pricing.clean_wage_bp(10005.4)), (10005, 10005, 10005))
        self.assertEqual((pricing.clean_wage_bp(-5), pricing.clean_wage_bp(50000), pricing.clean_wage_bp(None), pricing.clean_wage_bp("x", 7), pricing.clean_wage_bp(True)),
                         (0, 20000, pricing.DEFAULT_WAGE_BP, 7, pricing.DEFAULT_WAGE_BP))
        self.assertEqual((pricing.clean_markup_bp(5), pricing.clean_markup_bp(99999), pricing.clean_markup_bp(-1), pricing.clean_markup_bp("x")), (5, 10000, 0, 0))
        self.assertEqual((pricing.clean_wage(500), pricing.clean_markup(300)), (200, 100))   # the whole-percent bounds follow

    def test_percent_and_basis_points(self):
        self.assertEqual((pricing.percent_to_bp(100.05), pricing.percent_to_bp(100), pricing.percent_to_bp("0.1")), (10005, 10000, 10))
        self.assertEqual((pricing.bp_to_percent(10005), pricing.bp_to_percent(10050), pricing.bp_to_percent(10049), pricing.bp_to_percent(5)), (100, 101, 100, 0))

    def test_rate_is_exact_under_eight_decimals(self):
        self.assertEqual((pricing.rate_bp(10005), pricing.rate_bp(1), pricing.rate_bp(10), pricing.rate_bp(20000)), (100_050_000, 10_000, 100_000, 2 * U))
        self.assertEqual((pricing.relay_rate(wage_bp=10005), pricing.relay_rate(100), pricing.relay_rate(wage_bp=10005, free=True)), (100_050_000, U, 0))
        self.assertEqual((pricing.rate(markup_bp=5), pricing.rate(1), pricing.rate(markup_bp=50, free=True)), (100_050_000, 101 * U // 100, 0))
        self.assertTrue(pricing.rate_ok(pricing.rate_bp(10005)))   # a whole number: route prices still add up
        self.assertEqual(pricing.per_byte(pricing.rate_bp(10005)), 1.0005)

    def test_rate_rounds_to_whole_percent_under_two_decimals(self):
        units.configure(units.DECIMALS_OLD)
        try:
            self.assertEqual((pricing.rate_bp(10005), pricing.rate_bp(10050), pricing.rate_bp(10049), pricing.rate_bp(49), pricing.rate_bp(50)), (100, 101, 100, 0, 1))
            self.assertEqual((pricing.relay_rate(wage_bp=5000), pricing.rate(markup_bp=150)), (50, 102))
        finally:
            units.configure(units.DECIMALS_NEW)

    def test_texts(self):
        self.assertEqual([pricing.bp_text(b) for b in (0, 10000, 5000, 10005, 10050, 10100, 12000, 1)], ["free", "1:1", "50 %", "100.05 %", "100.5 %", "101 %", "120 %", "0.01 %"])
        self.assertEqual(pricing.bp_text(10005, free=True), "free")
        self.assertEqual((pricing.wage_text(100, wage_bp=10005), pricing.wage_text(50)), ("100.05 %", "50 %"))
        self.assertEqual([pricing.markup_text(b) for b in (0, 100, 50, 150, 10000)], ["0 %", "1 %", "0.5 %", "1.5 %", "100 %"])
        self.assertEqual(pricing.describe(100, False, 10005), {"free": False, "wage": 100, "wage_bp": 10005, "price": 100_050_000})

    def test_old_config_gets_the_fine_fields(self):
        c = {"wage": 107, "relay_way_wage": {"hotspot": 105}, "exit": {"active": True, "markup": 7, "free": False}}
        self.assertTrue(pricing.migrate(c))
        self.assertEqual((c["wage"], c["wage_bp"], c["relay_way_wage"], c["relay_way_wage_bp"], c["exit"]["markup"], c["exit"]["markup_bp"]),
                         (107, 10700, {"hotspot": 105}, {"hotspot": 10500}, 7, 700))
        self.assertEqual((c["price"], c["way_prices"], c["exit"]["price"]), (107 * U // 100, {"hotspot": 105 * U // 100}, 107 * U // 100))
        before = json.dumps(c, sort_keys=True)
        self.assertFalse(pricing.migrate(c))   # a second start changes nothing
        self.assertEqual(json.dumps(c, sort_keys=True), before)
        old = {"markup": 7, "relay_way_markup": {"hotspot": 5}}   # the node until 0.75
        pricing.migrate(old)
        self.assertEqual((old["wage"], old["wage_bp"], old["relay_way_wage_bp"]), (107, 10700, {"hotspot": 10500}))

    def test_fine_fields_are_the_source(self):
        c = {"wage_bp": 10005, "relay_way_wage_bp": {"hotspot": 10550}, "exit": {"active": True, "markup_bp": 150, "free": False}}
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["relay_way_wage"], c["exit"]["markup"]), (100, {"hotspot": 106}, 2))   # what an older reader sees: rounded
        self.assertEqual((c["price"], c["way_prices"], c["exit"]["price"]), (100_050_000, {"hotspot": 105_500_000}, 101_500_000))
        c["wage_bp"] = 12345
        self.assertTrue(pricing.sync(c))
        self.assertEqual((c["wage"], c["price"]), (123, 123_450_000))

    def test_ceiling_clamps_an_old_setting(self):
        c = {"wage": 500, "relay_way_wage": {"hotspot": 900}, "exit": {"active": True, "markup": 300, "free": False}}
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["wage_bp"], c["price"], c["relay_way_wage_bp"], c["exit"]["markup_bp"], c["exit"]["price"]),
                         (200, 20000, 2 * U, {"hotspot": 20000}, 10000, 2 * U))
        self.assertEqual(c.get("way_prices"), None)   # both at the ceiling: no own price for the way any more


class NodeSettings(unittest.TestCase):
    """One node without a network: POST /api/settings bodies of the new app, of the app before 0.182, and of the oldest app."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-wage-fine-")
        p = os.path.join(o, "n.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"name": "N", "data_dir": os.path.join(o, "n"), "join_key": "79" * 32, "token": "t", "app_port": 18998, "pause_relay": False}, f)
        cls.n = Node(p)
        cls.events = []
        cls.n.event = lambda kind, text, **k: cls.events.append((kind, text))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def setUp(self):
        units.configure(units.DECIMALS_NEW)
        pricing.sync(self.n.cfg)

    def test_1_new_app_sends_basis_points(self):
        n = self.n
        st = n.settings({"wage_bp": 10005, "wage": 100, "markup": 0, "relay_free": False})   # the app sends all three: the node before 0.182 reads `wage`
        self.assertEqual((st["wage_bp"], st["wage"], st["price"], n.offer()["price"]), (10005, 100, 100_050_000, 100_050_000))
        r = n.relay_state()
        self.assertEqual((r["wage_bp"], r["wage"], r["price"]), (10005, 100, 100_050_000))
        self.assertIn("relay wage 100.05 %", self.events[-1][1])
        st = n.settings({"wage_bp": 10050, "wage": 101})
        self.assertEqual((st["wage_bp"], st["wage"], st["price"]), (10050, 101, 100_500_000))
        st = n.settings({"wage_bp": 99999, "wage": 200})
        self.assertEqual((st["wage_bp"], st["wage"], st["price"]), (20000, 200, 2 * U))   # the ceiling
        st = n.settings({"wage_bp": "nonsense"})
        self.assertEqual(st["wage_bp"], 20000)   # unreadable: the setting stays
        st = n.settings({"wage_bp": 0, "wage": 0})
        self.assertEqual((st["wage_bp"], st["price"], st["relay_free"]), (0, 0, False))   # 0 bp = free by price, the switch untouched

    def test_2_app_before_0_182_sends_whole_percent(self):
        n = self.n
        st = n.settings({"wage": 107, "markup": 7, "relay_free": False})
        self.assertEqual((st["wage_bp"], st["wage"], st["price"]), (10700, 107, 107 * U // 100))
        st = n.settings({"markup": 10})   # the app of 0.75
        self.assertEqual((st["wage_bp"], st["wage"], st["price"]), (11000, 110, 110 * U // 100))
        st = n.settings({"wage": 500})   # an old app's 500 %: the ceiling
        self.assertEqual((st["wage_bp"], st["wage"]), (20000, 200))

    def test_3_wage_per_way(self):
        n = self.n
        n.settings({"wage_bp": 10000, "wage": 100})
        n.settings({"relay_way_wage_bp": {"hotspot": 10550, "bogus": 5}})
        r = n.relay_state()
        self.assertEqual((r["way_wage_bp"], r["way_wage"], r["way_prices"]), ({"hotspot": 10550}, {"hotspot": 106}, {"hotspot": 105_500_000}))
        self.assertEqual(n.offer()["way_prices"], {"hotspot": 105_500_000})
        n.settings({"relay_way_wage": {"bluetooth": 50}})   # the app before 0.182 keeps working next to it
        r = n.relay_state()
        self.assertEqual((r["way_wage_bp"], r["way_wage"]), ({"hotspot": 10550, "bluetooth": 5000}, {"hotspot": 106, "bluetooth": 50}))
        n.settings({"relay_way_wage_bp": {"hotspot": None}})
        n.settings({"relay_way_wage": {"bluetooth": None}})
        r = n.relay_state()
        self.assertEqual((r["way_wage_bp"], r["way_wage"], r["way_prices"]), ({}, {}, {}))
        self.assertNotIn("relay_way_wage_bp", n.cfg)

    def test_4_gateway_fee_in_basis_points(self):
        n = self.n
        st = n.settings({"exit": {"active": True, "markup_bp": 150, "markup": 2, "free": False}})
        self.assertEqual((st["exit"]["markup_bp"], st["exit"]["markup"], st["exit"]["price"]), (150, 2, 101_500_000))
        self.assertIn("exit 1:1 + 1.5 %", self.events[-1][1])
        st = n.settings({"exit": {"markup": 25}})   # the app before 0.182
        self.assertEqual((st["exit"]["markup_bp"], st["exit"]["markup"], st["exit"]["price"]), (2500, 25, 125 * U // 100))
        st = n.set_exit(True, markup_bp=5)   # POST /api/exit {on, markup_bp}
        self.assertEqual((st["exit"]["markup_bp"], st["exit"]["markup"], st["exit"]["price"], st["exit"]["free"]), (5, 0, 100_050_000, False))
        st = n.set_exit(True, markup=3)   # an older app
        self.assertEqual((st["exit"]["markup_bp"], st["exit"]["markup"]), (300, 3))
        st = n.set_exit(True, markup_bp=99999)
        self.assertEqual((st["exit"]["markup_bp"], st["exit"]["price"]), (10000, 2 * U))   # the ceiling: 1:1 + 100 %

    def test_5_settings_survive_a_restart(self):
        n = self.n
        n.settings({"wage_bp": 12345, "wage": 123, "relay_way_wage_bp": {"hotspot": 10001}, "exit": {"active": True, "markup_bp": 1, "free": False}})
        m = Node(n.config_path)
        units.configure(units.DECIMALS_NEW)
        pricing.sync(m.cfg)
        st = m.status()
        self.assertEqual((st["wage_bp"], st["wage"], st["price"], m.relay_state()["way_wage_bp"], st["exit"]["markup_bp"], st["exit"]["price"]),
                         (12345, 123, 123_450_000, {"hotspot": 10001}, 1, 100_010_000))


class HostPrice(unittest.TestCase):
    """What visitors pay per byte of the own sites (0.182, owner 1.1.2027 00:42): the same unit, control and ceiling as the
    relay wage; 1:1 by default, 0 = free; an old block {markup, free} reads as 1:1 + markup."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-host-price-")
        p = os.path.join(o, "n.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"name": "N", "data_dir": os.path.join(o, "n"), "join_key": "7a" * 32, "token": "t", "app_port": 18997, "pause_relay": False}, f)
        cls.n = Node(p)
        cls.events = []
        cls.n.event = lambda kind, text, **k: cls.events.append((kind, text))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def setUp(self):
        units.configure(units.DECIMALS_NEW)

    def test_1_model(self):
        self.assertEqual((pricing.host_bp_of(None), pricing.host_bp_of({}), pricing.host_bp_of({"markup": 7}), pricing.host_bp_of({"markup_bp": 150}), pricing.host_bp_of({"wage_bp": 5000})),
                         (10000, 10000, 10700, 10150, 5000))
        self.assertEqual((pricing.host_rate(None), pricing.host_rate({"free": True}), pricing.host_rate({"wage_bp": 10005}), pricing.host_rate({"wage_bp": 99999})), (U, 0, 100_050_000, 2 * U))
        self.assertEqual(pricing.clean_host({"markup": 7, "free": False}), {"wage_bp": 10700, "wage": 107, "free": False})
        c = {"host": {"markup": 7}}
        pricing.migrate(c)
        self.assertEqual(c["host"], {"wage_bp": 10700, "wage": 107, "free": False})
        self.assertFalse(pricing.migrate(c))

    def test_2_settings_and_status(self):
        n = self.n
        self.assertEqual((n.host_rate(), n.status()["host"]["wage_bp"], n.status()["host"]["free"]), (U, 10000, False))   # the factory setting: visitors pay 1:1
        st = n.settings({"host": {"wage_bp": 10005, "wage": 100, "free": False}})
        self.assertEqual((st["host"]["wage_bp"], st["host"]["wage"], st["host"]["rate"], n.host_rate()), (10005, 100, 100_050_000, 100_050_000))
        self.assertIn("visitors pay 100.05 %", self.events[-1][1])
        st = n.settings({"host": {"free": True}})
        self.assertEqual((st["host"]["rate"], st["host"]["wage_bp"], st["host"]["free"]), (0, 10005, True))   # free keeps the price for later
        st = n.settings({"host": {"wage_bp": 99999, "free": False}})
        self.assertEqual((st["host"]["wage_bp"], st["host"]["rate"]), (20000, 2 * U))   # the ceiling 200 %
        st = n.settings({"host": {"wage": 50}})
        self.assertEqual((st["host"]["wage_bp"], st["host"]["rate"]), (5000, U // 2))   # below 1:1 is allowed, like the wage
        st = n.settings({"host": {"markup": 3}})   # an old body
        self.assertEqual(st["host"]["wage_bp"], 10300)
        st = n.settings({"host": {"wage_bp": "x"}})
        self.assertEqual(st["host"]["wage_bp"], 10300)   # unreadable: the setting stays
        st = n.settings({"host": "nonsense"})
        self.assertEqual(st["host"]["wage_bp"], 10300)

    def test_3_survives_a_restart(self):
        n = self.n
        n.settings({"host": {"wage_bp": 12345, "free": False}})
        m = Node(n.config_path)
        units.configure(units.DECIMALS_NEW)
        self.assertEqual((m.host_rate(), m.status()["host"]["wage_bp"], m.cfg["host"]), (123_450_000, 12345, {"wage_bp": 12345, "wage": 123, "free": False}))


if __name__ == "__main__":
    unittest.main()
