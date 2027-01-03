"""Units (owner 14.12.2026, task 9914; 25.12.2026 14:27, task 44bc): the unit of a network is a money rule bound to its
genesis name: «units:8» = 1 BYTE = 100,000,000 units (eight decimals, every block since 0.118), no tag = 1 BYTE = 100 units
(two decimals, every network before). Smallest receipt 1.00 BYTE under both, test network 3 keeps its 10^25 BYTE block, the
hosting price is charged exactly (W23), invoices wait below 1 BYTE, the status carries the unit block of ITS network."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import contacts, fairnet, lottery, names, notary, pricing, reward, shares, testnet, units  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

U8, U2 = 10 ** 8, 100


def tearDownModule():
    units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)   # leave the process at the new rules for the modules after this one


class UnitRules(unittest.TestCase):
    def test_constants_follow_the_network_rule(self):
        for dec, per in ((8, U8), (2, U2)):
            units.configure(dec, units.SUPPLY_LEGACY)
            self.assertEqual((units.DECIMALS, units.UNITS_PER_BYTE, units.MIN_RECEIPT), (dec, per, per))
            self.assertEqual(pricing.RATE_BASE, per)                      # a relay count is an amount
            self.assertEqual((lottery.MIN_LOT, lottery.PLACE_LOT, notary.MIN_STAKE), (per, per, per))
            self.assertEqual(reward.TOTAL, 21 * 10 ** 24 * per)
            self.assertEqual(reward.ROUND_REWARD, 50 * 10 ** 18 * per)
            self.assertEqual(shares.PRICE_STEPS, (0, per, 5 * per, 10 * per))
            self.assertEqual((contacts.MB, contacts.DEFAULT_FEE), (10 ** 6 * per, 10 ** 7 * per))
            self.assertEqual(units.info()["per_byte"], per)
        self.assertEqual(units.info()["rule"], "units:2")
        units.configure(8, units.SUPPLY_2_82)   # the rule of 0.122-0.124 (task 44bc)
        self.assertEqual((units.info()["rule"], units.info()["supply"]), ("units:8", "supply:2^82/2^16"))
        self.assertEqual((reward.ROUND_REWARD, reward.HALVING_ROUNDS, reward.TOTAL), (2 ** 82, 2 ** 16, 2 ** 16 * (2 ** 83 - 1)))
        units.configure(8, units.SUPPLY_2_80)   # the default since 0.125 (task 0a10): 2^80 units a round
        self.assertEqual((units.info()["rule"], units.info()["supply"]), ("units:8", "supply:2^80/2^16"))
        self.assertEqual((reward.ROUND_REWARD, reward.HALVING_ROUNDS, reward.TOTAL), (2 ** 80, 2 ** 16, 2 ** 16 * (2 ** 81 - 1)))
        with self.assertRaises(ValueError):
            units.configure(5)
        with self.assertRaises(ValueError):
            units.configure(8, "x")

    def test_tag_in_the_genesis_name_decides(self):
        self.assertEqual(units.decimals_of({"name": "BYTE | 2027-01-03T18:15:05Z | x | lot:place | units:8"}), 8)
        self.assertEqual(units.decimals_of({"name": "BYTE | 2027-01-03T18:15:05Z | x | lot:place"}), 2)
        self.assertEqual(units.decimals_of("units test | units:8"), 8)
        self.assertEqual(units.decimals_of("units:8 test"), 2)      # the tag is a « | units:8» field, not a word
        self.assertEqual(units.decimals_of(testnet.load()), 2)      # test network 3 keeps its unit
        self.assertEqual(units.decimals_of(fairnet.make("x")), 8)
        self.assertEqual(units.decimals_of(fairnet.make("x", decimals=None, supply=None)), 2)
        self.assertEqual((units.supply_of(fairnet.make("x")), units.supply_of(fairnet.make("x", supply=None)), units.supply_of(testnet.load())),
                         (units.SUPPLY_HALVING, units.SUPPLY_LEGACY, units.SUPPLY_LEGACY))
        self.assertEqual(units.supply_of(fairnet.make("x", supply="2^80")), units.SUPPLY_2_80)
        self.assertEqual(units.supply_of("x | supply:halving:32EB/20000/1YB/1EB/1000s"), units.SUPPLY_HALVING)
        self.assertEqual(units.supply_of(fairnet.make("x", supply="2^82")), units.SUPPLY_2_82)
        self.assertEqual(units.supply_of("x | supply:2^80/2^16"), units.SUPPLY_2_80)
        self.assertEqual(units.supply_of("x | supply:2^82/2^16"), units.SUPPLY_2_82)
        self.assertEqual(units.supply_of("supply:2^80/2^16 x"), units.SUPPLY_LEGACY)   # a « | tag» field, not a word
        self.assertEqual((units.supply_tag(units.SUPPLY_HALVING), units.supply_tag(units.SUPPLY_2_80), units.supply_tag(units.SUPPLY_2_82), units.supply_tag(units.SUPPLY_LEGACY)),
                         ("supply:halving:32EB/20000/1YB/1EB/1000s", "supply:2^80/2^16", "supply:2^82/2^16", None))

    def test_text_and_parse_eight_decimals(self):
        units.configure(8)
        self.assertEqual(units.fmt(150 * 10 ** 6), "1.50")
        self.assertEqual(units.fmt(U8), "1.00")
        self.assertEqual(units.fmt(1), "0.00000001")
        self.assertEqual(units.fmt(123456789), "1.23456789")
        self.assertEqual(units.fmt(21 * 10 ** 32), "21000000000000000000000000.00")
        self.assertEqual(units.to_units("1.5"), 150 * 10 ** 6)
        self.assertEqual(units.to_units("0.00000001"), 1)
        self.assertEqual(units.to_units("1.123456789"), 112345678)   # a ninth decimal is cut
        self.assertEqual(units.to_units(3), 3 * U8)
        self.assertEqual(units.to_units(0.1), U8 // 10)
        self.assertEqual(units.to_units("1'000.25"), 100025 * 10 ** 6)
        for bad in ("abc", "1.2.3", "", True, None):
            with self.assertRaises(ValueError):
                units.to_units(bad)
        self.assertEqual(units.parse_units("12300000000000000"), 12300000000000000)   # exact digit string from the app
        self.assertEqual((units.parse_units(5), units.parse_units("-7"), units.parse_units("1,000")), (5, -7, 1000))
        for bad in (1.5, "1.5", True, None, "1e5", "x"):
            with self.assertRaises(ValueError):
                units.parse_units(bad)
        self.assertEqual(units.to_byte(150 * 10 ** 6), 1.5)

    def test_text_and_parse_two_decimals(self):
        units.configure(2)
        self.assertEqual(units.fmt(12345), "123.45")
        self.assertEqual(units.fmt(100), "1.00")
        self.assertEqual(units.fmt(7), "0.07")
        self.assertEqual(units.fmt(10 ** 27), "10000000000000000000000000.00")
        self.assertEqual(units.to_units("1.5"), 150)
        self.assertEqual(units.to_units("12"), 1200)
        self.assertEqual(units.to_units(3), 300)
        self.assertEqual(units.to_units(0.1), 10)
        self.assertEqual(units.to_units("1'000.25"), 100025)
        self.assertEqual(units.info()["per_byte"], 100)
        self.assertEqual(units.info()["genesis"], str(10 ** 27))

    def test_short_byte_form_for_event_texts(self):
        # the form the app shows everywhere (ui/unit.js fmtAmount): event texts read «3.2 kB», not «3203.72» (task 4c8f)
        units.configure(2)
        self.assertEqual(units.fmt_amount(86052), "860.52 B")
        self.assertEqual(units.fmt_amount(320372), "3.2 kB")
        self.assertEqual(units.fmt_amount(418039), "4.18 kB")
        self.assertEqual(units.fmt_amount(403074389), "4.03 MB")
        self.assertEqual(units.fmt_amount(100), "1 B")
        self.assertEqual(units.fmt_amount(7), "0.07 B")
        self.assertEqual(units.fmt_amount(0), "0 B")
        self.assertEqual(units.fmt_amount(-150000), "-1.5 kB")
        self.assertEqual(units.fmt_amount(99999), "999.99 B")
        self.assertEqual(units.fmt_amount(182 * 10 ** 21), "1.82 ZB")           # 1.82e21 BYTE; cut, never rounded up ...
        self.assertEqual(units.fmt_amount(1999 * 10 ** 20), "1.99 ZB")
        self.assertEqual(units.fmt_amount(units.GENESIS_SUPPLY), "10 YB")        # 10^25 BYTE
        self.assertEqual(units.fmt_amount(10 ** 30), "10,000 YB")                # ... beyond YB the number grows
        units.configure(8)                                                       # the same amounts under the new rule
        self.assertEqual(units.fmt_amount(86052 * 10 ** 6), "860.52 B")
        self.assertEqual(units.fmt_amount(320372 * 10 ** 6), "3.2 kB")
        self.assertEqual(units.fmt_amount(U8), "1 B")
        self.assertEqual(units.fmt_amount(1), "0.00000001 B")                    # below 1 kB every decimal that is not zero
        self.assertEqual(units.fmt_amount(123456789), "1.23456789 B")
        self.assertEqual(units.fmt_amount(5 * 10 ** 18 * U8), "5 EB")
        self.assertEqual(units.fmt_amount(21 * 10 ** 24 * U8), "21 YB")
        self.assertEqual(units.fmt_amount(-15 * 10 ** 10), "-1.5 kB")


class LedgerEightDecimals(unittest.TestCase):
    def setUp(self):
        self.a, self.b = SigningKey(), SigningKey()
        self.g = create_genesis("units test | units:8", [[self.a.id, 10 ** 12 * U8]])   # 1 TB BYTE
        self.la, self.lb = Ledger(self.g, self.a), Ledger(self.g, self.b)

    def test_ledger_opens_at_the_rule_of_its_block(self):
        self.assertEqual((units.UNITS_PER_BYTE, units.MIN_RECEIPT), (U8, U8))
        self.assertEqual(self.la.total_supply(), 10 ** 12 * U8)
        self.assertEqual(units.fmt(self.la.total_supply()), "1000000000000.00")
        self.assertEqual(json.loads(json.dumps(self.g))["allocation"][0]["amount"], 10 ** 20)   # exact in JSON

    def test_pay_below_one_byte_refused(self):
        for small in (1, 50, 99, U8 - 1):
            with self.assertRaises(Rejected) as cm:
                self.la.pay(self.b.id, small)
            self.assertEqual(cm.exception.reason, "format")
        q = self.la.pay(self.b.id, U8)            # exactly 1.00 BYTE passes
        self.assertEqual(q["amount"], U8)
        self.assertEqual(self.la.balance(), 10 ** 12 * U8 - U8)

    def test_fractions_are_whole_units(self):
        q = self.la.pay(self.b.id, 150 * 10 ** 6 + 1)          # 1.50000001 BYTE
        self.lb.accept(q, online=True)
        self.assertEqual(self.lb.balance(), 150000001)
        self.assertEqual(units.fmt(self.lb.balance()), "1.50000001")
        with self.assertRaises(Rejected):
            self.la.pay(self.b.id, 1.5)          # floats never enter a receipt

    def test_dust_receipt_from_the_network_is_malformed(self):
        q = self.la.pay(self.b.id, U8)
        q["amount"] = U8 - 1                       # tampered below the minimum (signature breaks anyway, format first)
        self.assertFalse(self.lb._well_formed(q))
        with self.assertRaises(Rejected) as cm:
            self.lb.accept(q, online=True)
        self.assertEqual(cm.exception.reason, "format")
        self.assertEqual(self.lb.absorb_list([q])["new"], 0)


class LedgerTwoDecimals(unittest.TestCase):
    """A network without the tag (every block before 0.118) counts as before: 1 BYTE = 100 units."""

    def setUp(self):
        self.a, self.b = SigningKey(), SigningKey()
        self.g = create_genesis("units test", [[self.a.id, 10 ** 27]])
        self.la, self.lb = Ledger(self.g, self.a), Ledger(self.g, self.b)

    def test_genesis_amount_is_ten_yottabyte_in_units(self):
        self.assertEqual((units.UNITS_PER_BYTE, units.MIN_RECEIPT), (100, 100))
        self.assertEqual(self.la.total_supply(), 10 ** 27)
        self.assertEqual(units.fmt(self.la.total_supply()), "10000000000000000000000000.00")

    def test_pay_below_one_byte_refused(self):
        for small in (1, 50, 99):
            with self.assertRaises(Rejected) as cm:
                self.la.pay(self.b.id, small)
            self.assertEqual(cm.exception.reason, "format")
        q = self.la.pay(self.b.id, 100)          # exactly 1.00 BYTE passes
        self.assertEqual(q["amount"], 100)
        q = self.la.pay(self.b.id, 150)          # 1.50 BYTE
        self.lb.accept(q, online=True)
        self.assertEqual(units.fmt(self.lb.balance()), "1.50")


class Prices(unittest.TestCase):
    def setUp(self):
        units.configure(8)

    def test_hosting_price_steps_are_whole_byte(self):
        self.assertEqual(shares.UNITS_PER_BYTE, U8)
        self.assertEqual(shares.PRICE_STEPS, (0, U8, 5 * U8, 10 * U8))      # Free / 1 / 5 / 10 BYTE
        self.assertEqual(shares.MIN_PRICE, units.MIN_RECEIPT)
        with self.assertRaises(shares.ShareError):
            shares.Builder(None, "paid", price=U8 // 2, pay_to="ab" * 32)   # 0.50 BYTE: below the smallest receipt
        shares.Builder(None, "paid", price=U8, pay_to="ab" * 32)            # 1.00 BYTE

    def test_share_price_charges_exactly(self):
        """W23: a priced Share is paid with exactly its price in units (0.10 BYTE used to charge 100 BYTE)."""
        a, b = SigningKey(), SigningKey()
        g = create_genesis("units price | units:8", [[a.id, 10 ** 6 * U8]])
        la, lb = Ledger(g, a), Ledger(g, b)
        price = shares.PRICE_STEPS[1]                 # 1 BYTE
        q = la.pay(b.id, price, "unlock:test")
        lb.accept(q, online=True)
        self.assertEqual(la.balance(), 10 ** 6 * U8 - U8)
        self.assertEqual(lb.balance(), U8)
        self.assertEqual(units.fmt(lb.balance()), "1.00")

    def test_name_fees_in_units(self):
        # names (owner 16.12.2026 15:33, steps of ten in seconds since 1.1.2027 15:53): seconds of relay wage by length x the
        # wage of a relay place per second, in units (tests/test_names_price.py)
        self.assertEqual((names.price_seconds("abc"), names.price_seconds("abcd"), names.price_seconds("abcde"), names.price_seconds("abcdefgh")),
                         (10 ** 7, 10 ** 6, 10 ** 6, 10 ** 5))

    def test_contact_fee_in_units(self):
        # owner 15.12. 19:24: default 10 MB = 10,000,000 BYTE, presets 1 MB / 10 MB / 100 MB / 1 GB, no upper limit
        self.assertEqual(contacts.DEFAULT_FEE, 10_000_000 * U8)
        self.assertEqual(contacts.PRESETS, tuple(b * 1_000_000 * U8 for b in (1, 10, 100, 1000)))
        self.assertEqual(contacts.clean_fee(10 ** 33), 10 ** 33)                  # no cap: the whole supply if one wants
        self.assertEqual(contacts.clean_fee(str(10 ** 36)), 10 ** 36)            # large prices come as text from the app
        for bad in (-100, 150.5, True, "1e9", "abc"):
            with self.assertRaises((ValueError, TypeError)):
                contacts.clean_fee(bad)
        self.assertEqual(contacts.clean_fee(0), 0)
        self.assertEqual(contacts.clean_fee(U8), U8)
        with self.assertRaises(ValueError):
            contacts.clean_fee(U8 // 2)                # 0.50 BYTE is below the smallest receipt

    def test_invoice_waits_below_one_byte(self):
        self.assertEqual(pricing.invoice_units(U8 - 1), 0)
        self.assertEqual(pricing.invoice_units(U8), U8)
        self.assertEqual(pricing.invoice_units(110 * 7 * 10 ** 6), 770 * 10 ** 6)        # 7.70 BYTE owed: all of it, no rest


class TestnetThree(unittest.TestCase):
    def test_bundled_block(self):
        g = testnet.load()
        self.assertEqual(testnet.VERSION, 3)
        self.assertEqual(g["name"], "BYTE-testnet-3 2026-12-14")
        self.assertEqual([(q["to"], q["amount"]) for q in g["allocation"]], [(names.GENESIS_ACCOUNT, 10 ** 27)])
        self.assertEqual(testnet.SUPPLY_BYTE, 10 ** 25)

    def test_node_status_carries_the_unit_of_its_network(self):
        """Test network 3 has no tag: a node on it reports 100 units per BYTE (an old network is never changed, task 44bc)."""
        from mesh.node import Node
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "A.json")
            json.dump({"name": "A", "data_dir": os.path.join(d, "A"), "join_key": "11" * 32, "token": "t", "app_port": 0,
                       "privacy": {"relays": 0}, "network": "testnet"}, open(cfg, "w"))   # developer option since 0.64
            n = Node(cfg)
            st = n.status()
            self.assertEqual(st["unit"]["per_byte"], 100)
            self.assertEqual(st["unit"]["min_receipt"], 100)
            self.assertEqual((st["unit"]["rule"], st["unit"]["supply"]), ("units:2", "supply:legacy"))
            self.assertEqual(st["max_supply"], 10 ** 27 + 21 * 10 ** 26)   # the test network's allocation + the legacy cap
            self.assertEqual(st["balance"], 0)
            self.assertEqual(st["balance_text"], "0.00")
            self.assertEqual(st["total_supply"], 10 ** 27)
            self.assertEqual(st["total_supply_text"], "10000000000000000000000000.00")
            self.assertEqual((st["price"], st["wage"]), (100, 100))   # 1:1 in the units of this network

    def test_node_on_a_units8_block_reports_eight_decimals(self):
        from mesh.node import Node
        with tempfile.TemporaryDirectory() as d:
            g = fairnet.make("units eight", dev=True, round_s=20)
            os.makedirs(os.path.join(d, "A"))
            json.dump(g, open(os.path.join(d, "A", "genesis.json"), "w"))
            cfg = os.path.join(d, "A.json")
            json.dump({"name": "A", "data_dir": os.path.join(d, "A"), "join_key": "11" * 32, "token": "t", "app_port": 0,
                       "privacy": {"relays": 0}}, open(cfg, "w"))
            n = Node(cfg)
            st = n.status()
            self.assertEqual((st["unit"]["per_byte"], st["unit"]["min_receipt"], st["unit"]["rule"]), (U8, U8, "units:8"))
            self.assertEqual((st["balance"], st["balance_text"], st["total_supply"]), (0, "0.00", 0))
            self.assertEqual((st["max_supply"], st["max_supply_text"]), (None, None))   # the fine halving with a tail has no upper bound (tasks 2b49 + 8990)
            self.assertEqual(st["unit"]["supply"], "supply:halving:32EB/20000/1YB/1EB/1000s")
            self.assertEqual((st["price"], st["wage"], n.offer()["price"]), (U8, 100, U8))   # 1:1 = 10^8 units per byte, wage 100 %


if __name__ == "__main__":
    unittest.main()
