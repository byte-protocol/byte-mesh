"""THE PRICE RULE OF BYTE (owner 1.1.2027 19:12/19:13, task 0d96, HART «the core idea of BYTE, I wanted it this way from
the start»): the RECEIVER gets 100 %, every relay on the way gets ONLY its fee, paid by the sender on top.

This file pins the rule so that a later rebuild turns red:
- Model: under the tag «price:fee» a new device asks 1 % (not 1:1), the ceiling is 100 %, the gateway's rate is its fee
  alone (no 1:1 underneath), a payment counts as its amount in whole BYTE for every relay (so a relay's fee is its
  percentage of the amount), a 1:1-based wage of an older config is mapped once (1:1 -> 1 %, 1:1 + m % -> m %, free stays
  free), «1:1» is no label any more. Without the tag everything stays as the blocks before 0.197 had it.
- Block: fairnet.make cuts «price:fee» by default, name_for/check carry it, units.apply reads it.
- Real nodes (Visitor - Relay - Host on 127.0.0.1, a lab genesis whose name carries «price:fee»): a visitor fetches a
  priced page over one relay: the host gets 100 % (its 1:1 price on every byte), the relay 1 % of the same bytes, the
  visitor pays both. A payment of 1000 BYTE over one relay: the receiver +1000, the relay +10 (1 %), the sender -1010;
  pay_quote names the same fee for the amount. A payment that announces fewer bytes than its amount (a sender trying to
  underpay the relays) is refused by the receiver, nothing is credited.

python -X utf8 -m unittest tests.test_fee_rule -v
"""
import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, pricing, route_selection, units  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_crawler import free_ports, wait, INDEX, ABOUT  # noqa: E402

U = 10 ** 8   # units of one BYTE under «units:8»


class Model(unittest.TestCase):
    def setUp(self):
        units.configure(units.DECIMALS_NEW, price=units.PRICE_FEE)

    def tearDown(self):
        units.configure(units.DECIMALS_NEW, price=units.PRICE_WAGE)

    def test_rule_receiver_100_relay_fee_only(self):
        """The invariant: for any fee and any amount of data the receiver's share is its own price on every byte, untouched
        by the relays' fees; a relay's share is its fee of the bytes and nothing else."""
        n = 100 * 10 ** 6   # a site of 100 MB
        host = pricing.host_rate(None)                       # the host's default price: 1:1
        self.assertEqual(host * n, n * U)                    # 100 MB of BYTE to the host, whatever the relays ask
        for fee_pct in (0, 1, 2.5, 50, 100):
            relay = pricing.relay_rate(wage_bp=pricing.percent_to_bp(fee_pct))
            self.assertEqual(relay * n, n * U * fee_pct // 100)   # the relay: its percentage of the bytes
            self.assertEqual((host + relay) * n, n * U + n * U * fee_pct // 100)   # the visitor: both, the host's part in full
        one = pricing.relay_rate(wage_bp=100) * n            # 1 %: 100 MB -> 1 MB of BYTE for the relay, 100 MB for the host
        self.assertEqual((one, host * n), (10 ** 6 * U, 10 ** 8 * U))

    def test_defaults_under_the_fee_rule(self):
        self.assertTrue(pricing.FEE_ONLY)
        self.assertEqual((pricing.DEFAULT_WAGE, pricing.DEFAULT_WAGE_BP, pricing.MAX_WAGE, pricing.MAX_WAGE_BP), (1, 100, 100, 10000))
        self.assertEqual(pricing.relay_rate(), U // 100)                      # a new device: 1 % = 0.01 BYTE per byte
        self.assertEqual(pricing.relay_rate(wage_bp=100), U // 100)
        self.assertEqual(pricing.relay_rate(10 ** 6), U)                     # the ceiling: 100 % of the data, never more
        self.assertEqual(pricing.clean_wage(150), 100)
        self.assertEqual(pricing.clean_wage_bp(15000), 10000)
        self.assertEqual(pricing.rule_name(), "fee")
        self.assertEqual(units.info()["price"], "price:fee")
        c = {}
        pricing.migrate(c)
        self.assertEqual((c["wage"], c["wage_bp"], c["price"], c[pricing.RULE_MARK]), (1, 100, U // 100, "fee"))

    def test_gateway_gets_its_fee_only(self):
        """The gateway (Share internet) is a relay: 1 % of the bytes by default, no 1:1 underneath."""
        self.assertEqual(pricing.GATEWAY_BASE_BP, 0)
        self.assertEqual(pricing.rate(1), U // 100)
        self.assertEqual(pricing.rate(markup_bp=150), U * 150 // 10000)       # 1.5 %
        self.assertEqual(pricing.rate(0), 0)
        d = pricing.gateway_default()
        self.assertEqual(pricing.rate(d["markup"], d["free"]), U // 100)
        c = {"exit": {"active": True, "free": False, "markup": 7}}
        pricing.migrate(c)
        self.assertEqual(c["exit"]["price"], 7 * U // 100)                   # 7 %, not 107 %

    def test_host_keeps_its_own_price(self):
        """The host is the receiver: 1:1 by default, its own choice otherwise; the fee rule changes nothing here."""
        self.assertEqual(pricing.host_rate(None), U)
        self.assertEqual(pricing.host_rate({"wage_bp": 5000}), U // 2)
        self.assertEqual(pricing.host_rate({"free": True}), 0)

    def test_a_payment_counts_as_its_amount(self):
        """pay_units: a payment of A BYTE counts as A bytes for every relay, so a relay at f % gets f % of the amount."""
        self.assertEqual(pricing.pay_units(1000 * U), 1000)
        self.assertEqual(pricing.pay_units(1000 * U + 1), 1001)              # rounded up to the next whole BYTE
        self.assertEqual(pricing.pay_units(U), 1)
        self.assertEqual(pricing.pay_units(1), 1)                             # never below PAY_UNITS
        self.assertEqual(pricing.pay_units(None), pricing.PAY_UNITS)         # no amount known (a contact request): the small packet
        self.assertEqual(pricing.pay_units("x"), pricing.PAY_UNITS)
        fee = pricing.relay_rate(wage_bp=100) * pricing.pay_units(1000 * U)
        self.assertEqual(fee, 10 * U)                                          # 1 % of 1000 BYTE = 10 BYTE for the relay
        self.assertEqual(pricing.relay_rate(wage_bp=250) * pricing.pay_units(40 * U), 1 * U)   # 2.5 % of 40 = 1 BYTE

    def test_old_wage_becomes_a_fee_once(self):
        """A config of 0.76-0.196 (wage 1:1-based, no marker) joins a fee network: 1:1 -> 1 %, 1:1 + 5 % -> 5 %, 0 stays
        free, 50 % (a discount) -> 1 %; then the marker, a second start changes nothing."""
        self.assertEqual([pricing.fee_of_wage_bp(b) for b in (0, 10000, 10500, 20000, 5000, 15000)], [0, 100, 500, 10000, 100, 5000])
        c = {"wage_bp": 10000, "wage": 100, "relay_way_wage_bp": {"bluetooth": 0, "hotspot": 10500}, "relay_way_wage": {"bluetooth": 0, "hotspot": 105},
             "exit": {"active": True, "free": False, "markup_bp": 100, "markup": 1}, "host": {"wage_bp": 10000, "wage": 100, "free": False}}
        self.assertTrue(pricing.adopt(c))
        self.assertEqual((c["wage_bp"], c["wage"], c[pricing.RULE_MARK]), (100, 1, "fee"))
        self.assertEqual((c["relay_way_wage_bp"], c["relay_way_wage"]), ({"bluetooth": 0, "hotspot": 500}, {"bluetooth": 0, "hotspot": 5}))
        self.assertEqual((c["price"], c["way_prices"]), (U // 100, {"bluetooth": 0, "hotspot": 5 * U // 100}))
        self.assertEqual((c["exit"]["markup_bp"], c["exit"]["price"]), (100, U // 100))   # the gateway fee was «on top» already
        self.assertEqual(c["host"]["wage_bp"], 10000)                                      # the host is the receiver: 1:1 stays
        before = json.dumps(c, sort_keys=True)
        self.assertFalse(pricing.adopt(c))
        self.assertEqual(json.dumps(c, sort_keys=True), before)
        # a config born under the fee rule carries the marker and is never mapped
        d = {"wage_bp": 10000, "wage": 100, pricing.RULE_MARK: "fee"}
        pricing.adopt(d)
        self.assertEqual(d["wage_bp"], 10000)

    def test_texts_name_no_one_to_one(self):
        self.assertEqual([pricing.bp_text(b) for b in (0, 100, 10000, 250)], ["free", "1 %", "100 %", "2.5 %"])
        self.assertEqual(pricing.wage_text(None), "1 %")
        self.assertEqual(pricing.describe(None, False), {"free": False, "wage": 1, "wage_bp": 100, "price": U // 100})

    def test_without_the_tag_nothing_changes(self):
        """A network before 0.197 keeps its prices: the rule never changes under a running network."""
        units.configure(units.DECIMALS_NEW, price=units.PRICE_WAGE)
        self.assertFalse(pricing.FEE_ONLY)
        self.assertEqual((pricing.DEFAULT_WAGE, pricing.MAX_WAGE, pricing.rate(1), pricing.relay_rate(), pricing.pay_units(1000 * U)),
                         (100, 200, 101 * U // 100, U, 1))
        self.assertEqual(pricing.bp_text(10000), "1:1")
        c = {"wage_bp": 10000, "wage": 100}
        self.assertFalse(pricing.adopt(c))
        self.assertNotIn(pricing.RULE_MARK, c)


class Block(unittest.TestCase):
    def tearDown(self):
        units.configure(units.DECIMALS_NEW, price=units.PRICE_WAGE)

    def test_tag_in_the_name(self):
        g = fairnet.make("Lab fee rule", 1_800_000_000, round_s=60, dev=True, payout="whole", pay="traffic", fees="work", committee="body",
                         price="fee")
        self.assertTrue(g["name"].endswith(" | price:fee"), g["name"])
        self.assertTrue(fairnet.price_fee(g))
        self.assertEqual(units.price_of(g), units.PRICE_FEE)
        fairnet.check(g)
        units.apply(g)
        self.assertTrue(pricing.FEE_ONLY)
        old = fairnet.make("Lab old rule", 1_800_000_000, round_s=60, dev=True, price=None)
        self.assertFalse(fairnet.price_fee(old))
        fairnet.check(old)
        units.apply(old)
        self.assertFalse(pricing.FEE_ONLY)
        # the tag is part of the network id: the same block without it is another network
        self.assertNotEqual(g["network"], fairnet.make("Lab fee rule", 1_800_000_000, round_s=60, dev=True, payout="whole", pay="traffic",
                                                       fees="work", committee="body", price=None)["network"])

    def test_command_line_cuts_the_tag_by_default(self):
        """`fairnet new` (the way the start network is cut) writes «price:fee» unless told «--price wage»."""
        d = tempfile.mkdtemp(prefix="byte-fee-cli-")
        try:
            out = os.path.join(d, "g.json")
            self.assertEqual(fairnet._main(["new", "fee rule", "--out", out]), 0)
            g = fairnet.load(out)
            self.assertTrue(g["name"].endswith(" | committee:body | price:fee"), g["name"])
            self.assertTrue(fairnet.price_fee(g))
            self.assertEqual(fairnet._main(["new", "old rule", "--out", out, "--price", "wage"]), 0)
            self.assertFalse(fairnet.price_fee(fairnet.load(out)))
        finally:
            shutil.rmtree(d, ignore_errors=True)


def config(folder, name, app_port, **kw):
    """A node config without a price of its own: the defaults of the network's rule apply (no `markup`, no `wage`)."""
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "7d" * 32, "token": "t", "pause_relay": False,
         "app_port": app_port, "settings": {"profile": "cheapest"}, "contacts_only": False, "lab_loopback": True,
         "nearby": {"on": False, "allowed": ["wifi", "lan"]}, "crawler": {"first_s": 3600}, "listen": [], "connect": [],
         "privacy": {"relays": 0}}
    c.update(kw)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


class RealNodes(unittest.TestCase):
    """Visitor -Wi-Fi- Relay -Wi-Fi- Host, a lab genesis whose name carries «units:8» and «price:fee»."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-fee-rule-")
        a_h, l_h, a_r, l_r, a_v = free_ports(5)
        h = config(o, "Host", a_h, listen=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}])
        r = config(o, "Relay", a_r, connect=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                   listen=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}])
        v = config(o, "Visitor", a_v, connect=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("Visitor", v))}
        ns = list(cls.k.values())
        places = {x.account.id: "L:" + x.name for x in ns}   # relays are drawn only among verified chips (22.12.2026): lab places
        for x in ns:
            x.cfg["lab_places"] = places
        g = create_genesis(f"BYTE-fee-rule-test | {units.TAG} | {units.PRICE_TAG}", [[x.account.id, 5_000_000 * U] for x in ns])
        for x in ns:
            x.set_genesis(g)   # applies the unit and the price rule of this block (pricing.adopt + sync)
            x.online = True
            x.start()
        site = os.path.join(o, "site")
        os.makedirs(site)
        for n, t in (("index.html", INDEX), ("about.html", ABOUT)):
            with open(os.path.join(site, n), "w", encoding="utf-8") as f:
                f.write(t)
        V = cls.k["Visitor"]
        assert wait(lambda: len(V.topo) >= 3 and all(l.kbit for l in V.links.values()), 40), "topology"
        cls.view = cls.k["Host"].shares.create([os.path.join(site, "index.html"), os.path.join(site, "about.html")],
                                               "Garden World", "Tomatoes and compost", rights=True, topics=["site"])
        cls.sid = cls.view["id"]

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)
        units.configure(units.DECIMALS_NEW, price=units.PRICE_WAGE)

    def balances(self):
        return {n: x.ledger.balance() for n, x in self.k.items()}

    def quiet(self):
        """Waits until no invoice is open between the nodes (what a test before left is settled first)."""
        self.assertTrue(wait(lambda: all(sum(x.receivable.values()) < units.MIN_RECEIPT and sum(x.payable.values()) < units.MIN_RECEIPT
                                         for x in self.k.values()), 40), "open invoices")
        time.sleep(0.5)

    def settled(self, before, want, secs=40):
        """Waits until every node's balance moved by exactly `want` (invoices answered), returns the changes."""
        ok = wait(lambda: all(self.balances()[n] - before[n] == want[n] for n in want), secs)
        after = self.balances()
        d = {n: after[n] - before[n] for n in after}
        self.assertTrue(ok, (d, want))
        return d

    def test_1_every_node_starts_at_one_percent_and_hosts_at_one_to_one(self):
        self.assertTrue(pricing.FEE_ONLY)
        for n, x in self.k.items():
            self.assertEqual((x.cfg["wage_bp"], x.cfg["wage"], x.cfg[pricing.RULE_MARK], x.offer()["price"]), (100, 1, "fee", U // 100), n)
            self.assertEqual(x.status()["price_rule"], "fee")
            self.assertEqual(x.relay_state()["rule"], "fee")
            self.assertEqual(x.host_rate(), U)                                   # the host side: 1:1 by default
            self.assertEqual(x.cfg["exit"]["price"], U // 100)                   # the gateway: 1 % of the bytes, nothing underneath
        self.assertEqual(pricing.wage_text(self.k["Relay"].cfg["wage"]), "1 %")

    def test_2_visitor_pays_host_100_percent_and_relay_1_percent(self):
        V, R, H = self.k["Visitor"], self.k["Relay"], self.k["Host"]
        self.assertTrue(wait(lambda: self.sid[:16] in ((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("sites", []), 20),
                        "the host names the site in its signed offer")
        q = V.site_quote(self.sid)
        self.assertEqual(q["route"], ["Visitor", "Relay", "Host"], q)
        self.assertEqual(q["relays"], 1)
        rate_r, rate_h = R.offer()["price"], H.offer()["host"]["rate"]
        self.assertEqual((rate_r, rate_h), (U // 100, U))
        self.assertEqual(q["price_per_byte"], pricing.per_byte(rate_r + rate_h))   # 1.01 BYTE per byte: 1 to the host, 0.01 to the relay
        self.quiet()
        before = self.balances()
        r = V.site_fetch(self.sid, "index.html")
        self.assertEqual(base64.b64decode(r["data"]).decode("utf-8"), INDEX)
        st = r["stat"]
        self.assertEqual(st["route"], ["Visitor", "Relay", "Host"])
        n = st["bytes"]                                           # what every hop counts: request + reply
        self.assertGreater(n, 0)
        host_gets, relay_gets = rate_h * n, rate_r * n
        self.assertEqual(host_gets, n * U)                        # 100 %: one BYTE for every byte of the page
        self.assertEqual(relay_gets, n * U // 100)                # 1 % of the same bytes, nothing else
        self.assertEqual(st["cost"], pricing.to_byte(host_gets + relay_gets))   # 1.01 BYTE per byte, as the quote said
        d = self.settled(before, {"Host": host_gets, "Relay": relay_gets, "Visitor": -(host_gets + relay_gets)})
        self.assertEqual(d["Host"] * 1, 100 * d["Relay"])          # host 100 %, relay 1 %
        self.assertEqual(sum(d.values()), 0)

    def test_3_payment_receiver_gets_all_relay_one_percent_of_the_amount(self):
        V, R, H = self.k["Visitor"], self.k["Relay"], self.k["Host"]
        amount = 1000 * U
        q = V.pay_quote(H.signing_key.id, amount=amount)
        self.assertEqual((q["unit"], q["rule"], q["amount"]), (1000, "fee", amount))
        one = next(o for o in q["options"] if o["relays"] == 1)
        self.assertTrue(one["possible"], one)
        self.assertEqual((one["max_fee"], one["max_fee_byte"]), (10 * U, 10.0))    # 1 % of 1000 BYTE for one relay
        self.assertEqual(next(o for o in q["options"] if o["relays"] == 0)["max_fee"], 0)
        self.quiet()
        before = self.balances()
        r = V.pay(H.signing_key.id, amount, gift=True, relays=1, max_fee=one["max_fee"])
        self.assertTrue(r["head"].get("accepted"), r["head"])
        st = r["stat"]
        self.assertEqual(st["route"], ["Visitor", "Relay", "Host"])
        self.assertTrue(st["flat"])
        self.assertEqual(st["charged_bytes"], 1000)               # the payment counts as 1000 bytes: its amount in whole BYTE
        self.assertEqual(st["cost"], 10.0)                        # 1 % for the relay
        d = self.settled(before, {"Host": amount, "Relay": 10 * U, "Visitor": -(amount + 10 * U)})
        self.assertEqual(d["Host"], 1000 * U)                     # the receiver: 100 %
        # the same amount over a relay at 2.5 %: 25 BYTE; a bigger amount costs its percentage, never a flat BYTE
        R.settings({"wage_bp": 250})
        self.assertTrue(wait(lambda: V.topo.get(R.signing_key.id, {}).get("price") == U * 250 // 10000, 15), "offer not seen")
        q = V.pay_quote(H.signing_key.id, amount=4000 * U)
        self.assertEqual(next(o for o in q["options"] if o["relays"] == 1)["max_fee"], 100 * U)
        R.settings({"wage_bp": 100})
        self.assertTrue(wait(lambda: V.topo.get(R.signing_key.id, {}).get("price") == U // 100, 15), "offer not seen")

    def test_4_a_payment_announcing_less_than_its_amount_is_refused(self):
        """A changed sender tells the relays «1 byte» for a payment of 1000 BYTE: the receiver, who can read the amount,
        refuses it and credits nothing; the sender's receipt stays an unconfirmed one (its own problem)."""
        V, R, H = self.k["Visitor"], self.k["Relay"], self.k["Host"]
        before = H.ledger.balance()
        q = V.ledger.pay(H.account.id, 1000 * U)
        header, _, st = V.request([R.signing_key.id, H.signing_key.id], 0, {"kind": "payment", "receipt": q, "gift": True},
                                  pricing.PAY_REPLY_MAX, hide_sender=True, flat=True)   # no flat_units: announces PAY_UNITS = 1 byte
        self.assertFalse(header.get("accepted"), header)
        self.assertEqual(header.get("reason"), "fee")
        self.assertIn("percentage of the amount", header.get("text", ""))
        self.assertEqual(st["charged_bytes"], 1)
        time.sleep(1)
        self.assertEqual(H.ledger.balance(), before)
        # and the honest form: the same receipt announcing its amount is taken
        header, _, st = V.request([R.signing_key.id, H.signing_key.id], 0, {"kind": "payment", "receipt": q, "gift": True},
                                  pricing.PAY_REPLY_MAX, hide_sender=True, flat=True, flat_units=pricing.pay_units(1000 * U))
        self.assertTrue(header.get("accepted"), header)
        self.assertEqual(st["charged_bytes"], 1000)
        self.assertTrue(wait(lambda: H.ledger.balance() == before + 1000 * U, 20))


if __name__ == "__main__":
    unittest.main(verbosity=2)
