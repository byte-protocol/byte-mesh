"""Seller mode (mesh/seller.py, docs/SELLER.md, owner's idea 1.1.2027 15:45, task 6d91).

Records alone (no network): seller card, payment request (link / QR text round trip, the plain Receive code «@name?amount=»),
rating (only the payer's key, only the payee, stars 1-5, one per receipt, a seller never rates itself), the ledger proof
(known / settled by a checkpoint / conflict / not here yet), the store (parked until receipt and card are here, newest card
wins, the newest rating of a receipt replaces the older, different payers counted, deals, reload from disk).

Two real nodes on 127.0.0.1 (no speaker, no microphone): the seller switches the mode on, the card reaches the buyer; the
seller makes a request, the buyer previews and pays it: the receipt carries «sale:<id>», the seller's request shows paid,
both Histories carry the item; a wrong amount and a request of another wallet are refused; the buyer rates, the rating
reaches the seller and is counted there; a forged rating and a rating by a non-payer are refused; the buyer changes the
rating (still one); the switch off hides the badge.

python -I -X utf8 -m unittest tests.test_seller -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, seller, units  # noqa: E402
from mesh.balance import create_genesis, receipt_id  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_payment_fee import free_port, wait  # noqa: E402

NET = "BYTE-seller-test"


class FakeLedger:
    def __init__(self):
        self.redeemed, self.base, self.network = {}, {}, NET


MIN = units.MIN_RECEIPT   # the smallest receipt (1 BYTE in units of the rule in force)


def receipt(payer, payee, amount=None, counter=0, ref=""):
    return balance.sign_receipt(payer, NET, payee.id, 2 * MIN if amount is None else amount, counter, ref)


class Records(unittest.TestCase):
    def setUp(self):
        self.S, self.A, self.X = SigningKey(), SigningKey(), SigningKey()   # seller, buyer, a stranger

    # ---- seller card
    def test_card_signed_and_tamper_proof(self):
        c = seller.make_card(self.S, True)
        self.assertTrue(seller.card_ok(c))
        bad = dict(c, on=False)
        self.assertFalse(seller.card_ok(bad), "a changed flag must break the signature")
        self.assertFalse(seller.card_ok(dict(c, owner=self.X.id)))
        self.assertFalse(seller.card_ok(seller.make_card(self.S, True, t=int(time.time()) + 3600)), "dated in the future")
        self.assertFalse(seller.card_ok({"op": "seller", "owner": self.S.id, "on": True, "t": 1, "sig": "zz"}))

    # ---- payment request
    def test_request_link_round_trip(self):
        r = seller.make_request(self.S, "@hanspeter", 2 * units.UNITS_PER_BYTE, "Coffee and cake")
        self.assertIsNone(seller.request_check(r))
        link = seller.request_link(r)
        self.assertTrue(link.startswith("byte://pay/@hanspeter?"), link)
        p = seller.parse_link(link)
        self.assertEqual(p["name"], "@hanspeter")
        self.assertEqual(p["request"], r, "the link carries the whole signed request")
        self.assertIsNone(seller.request_check(p["request"]))
        self.assertEqual(seller.reference(r), "sale:" + r["r"])
        self.assertEqual(seller.rid_of_reference(seller.reference(r)), r["r"])
        self.assertEqual(seller.rid_of_reference("note:hello"), "")
        # tampered: another item, another amount, another seller
        self.assertEqual(seller.request_check(dict(r, i="Tea")), "The request is not signed by the seller")
        self.assertEqual(seller.request_check(dict(r, a=3 * MIN)), "The request is not signed by the seller")
        self.assertEqual(seller.request_check(dict(r, a=1)), "The request carries no valid amount")
        self.assertEqual(seller.request_check(dict(r, s=self.X.id)), "The request is not signed by the seller")
        self.assertIsNotNone(seller.request_check(dict(r, t=int(time.time()) + 3600)))
        self.assertIsNotNone(seller.request_check({"v": 2}))
        # a request without a name (no @name yet) still parses
        r2 = seller.make_request(self.S, "", 0, "Anything")
        self.assertEqual(seller.parse_link(seller.request_link(r2))["request"], r2)
        # special characters in the item survive the URL
        r3 = seller.make_request(self.S, "@shop", 0, "Cheese & bread 50% = «ok»?")
        self.assertEqual(seller.parse_link(seller.request_link(r3))["request"], r3)

    def test_request_rules(self):
        with self.assertRaises(ValueError):
            seller.make_request(self.S, "@x", 1, "too small")        # below the smallest receipt
        with self.assertRaises(ValueError):
            seller.make_request(self.S, "@x", 0, "   ")              # no item
        with self.assertRaises(ValueError):
            seller.make_request(self.S, "Hans Peter", 0, "x")        # not a name
        r = seller.make_request(self.S, "@x", 0, "  a   long\n item " + "x" * 200)
        self.assertEqual(len(r["i"]), seller.ITEM_MAX)
        self.assertTrue(r["i"].startswith("a long item"), r["i"])

    def test_plain_receive_code_parses_without_request(self):
        p = seller.parse_link("@hanspeter?amount=12")
        self.assertEqual((p["name"], p["request"], p["amount"]), ("@hanspeter", None, 12 * units.UNITS_PER_BYTE))
        p = seller.parse_link("byte://pay/@hanspeter")
        self.assertEqual((p["name"], p["request"], p["amount"]), ("@hanspeter", None, None))
        self.assertIsNone(seller.parse_link("hello world"))
        self.assertIsNone(seller.parse_link("@Hans Peter"))
        self.assertIsNone(seller.parse_link(""))

    # ---- rating
    def test_rating_only_by_the_payer_of_a_receipt_to_the_seller(self):
        q = receipt(self.A, self.S, ref="sale:0123456789abcdef")
        r = seller.make_rating(self.A, q, 5, "Great coffee", "Coffee")
        self.assertIsNone(seller.rating_check(r, NET))
        self.assertEqual(r["rid"], receipt_id(q))
        self.assertEqual(seller.rating_check(r, "other-net"), "The payment is from another network")
        with self.assertRaises(ValueError):
            seller.make_rating(self.X, q, 5)                          # not the payer
        with self.assertRaises(ValueError):
            seller.make_rating(self.A, q, 6)
        # forged by hand: a stranger signs a rating that names itself as rater over the buyer's receipt
        forged = {k: v for k, v in r.items() if k != "sig"}
        forged["rater"] = self.X.id
        forged["sig"] = self.X.sign(seller.RATING_CTX + seller.canonical(forged))
        self.assertEqual(seller.rating_check(forged, NET), "Only the payer may rate, and only the payee is rated")
        # the buyer names another seller than the receipt went to
        other = {k: v for k, v in r.items() if k != "sig"}
        other["seller"] = self.X.id
        other["sig"] = self.A.sign(seller.RATING_CTX + seller.canonical(other))
        self.assertEqual(seller.rating_check(other, NET), "Only the payer may rate, and only the payee is rated")
        # a changed word breaks the signature
        self.assertEqual(seller.rating_check(dict(r, text="Awful"), NET), "The rating is not signed by the payer")
        # a receipt the payer never signed (the stranger forged one)
        fake_q = dict(q, sig=self.X.sign(b"x"))
        fake = seller.make_rating(self.A, fake_q, 5)
        self.assertEqual(seller.rating_check(fake, NET), "The receipt is not signed by the payer")
        # the seller cannot rate itself
        own = receipt(self.S, self.S)
        self.assertEqual(seller.rating_check(seller.make_rating(self.S, own, 5), NET), "A seller cannot rate itself")
        # words are cut, never refused
        long_ = seller.make_rating(self.A, q, 4, "x" * 500)
        self.assertEqual(len(long_["text"]), seller.TEXT_MAX)
        self.assertIsNone(seller.rating_check(long_, NET))

    def test_receipt_proof(self):
        led = FakeLedger()
        q = receipt(self.A, self.S, counter=3)
        self.assertIsNone(seller.receipt_proof(led, q), "not here yet")
        led.redeemed[receipt_id(q)] = q
        self.assertEqual(seller.receipt_proof(led, q), "known")
        led.redeemed[receipt_id(q)] = dict(q, sig="00" * 64)     # another version of the same number
        self.assertEqual(seller.receipt_proof(led, q), "conflict")
        del led.redeemed[receipt_id(q)]
        led.base[self.A.id] = [0, 6 * MIN, 4]                          # a checkpoint settled numbers 0..3 of the payer
        self.assertEqual(seller.receipt_proof(led, q), "settled")
        led.base[self.A.id] = [0, 6 * MIN, 3]
        self.assertIsNone(seller.receipt_proof(led, q))
        self.assertIsNone(seller.receipt_proof(None, q))

    # ---- the store
    def test_store_parks_until_receipt_and_card_then_counts(self):
        folder = tempfile.mkdtemp(prefix="byte-seller-")
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "sellers.json")
        st = seller.Sellers(path, lambda: NET)
        led = FakeLedger()
        q1 = receipt(self.A, self.S, 3 * MIN, 0, "sale:0123456789abcdef")
        r1 = seller.make_rating(self.A, q1, 5, "Great")
        self.assertEqual(st.add_rating(r1, led), "parked", "no receipt, no card yet")
        self.assertEqual(st.summary(self.S.id, led)["ratings"], 0)
        c = seller.make_card(self.S, True)
        self.assertEqual(st.add_card(c), "new")
        self.assertEqual(st.add_card(c), "old")
        self.assertEqual(st.add_card(dict(c, on=False)), "bad")
        self.assertTrue(st.is_seller(self.S.id))
        self.assertEqual(st.summary(self.S.id, led)["ratings"], 0, "the card alone proves no payment")
        led.redeemed[receipt_id(q1)] = q1
        self.assertEqual([x["rid"] for x in st.recheck(led)], [r1["rid"]])
        s = st.summary(self.S.id, led)
        self.assertEqual((s["ratings"], s["stars"], s["buyers"], s["deals"], s["on"]), (1, 5.0, 1, 1, True))
        self.assertEqual(s["recent"][0]["text"], "Great")
        # the same rating again: old; a newer rating of the same receipt replaces it (still one)
        self.assertEqual(st.add_rating(r1, led), "old")
        r1b = seller.make_rating(self.A, q1, 2, "Cold after all", t=r1["t"] + 1)
        self.assertEqual(st.add_rating(r1b, led), "new")
        s = st.summary(self.S.id, led)
        self.assertEqual((s["ratings"], s["stars"]), (1, 2.0))
        # a second payment of the same buyer: two ratings, still one buyer; a sale receipt without a rating counts as a deal
        q2 = receipt(self.A, self.S, 3 * MIN, 1)
        led.redeemed[receipt_id(q2)] = q2
        self.assertEqual(st.add_rating(seller.make_rating(self.A, q2, 4), led), "new")
        q3 = receipt(self.X, self.S, 3 * MIN, 0, "sale:fedcba9876543210")
        led.redeemed[receipt_id(q3)] = q3
        s = st.summary(self.S.id, led)
        self.assertEqual((s["ratings"], s["stars"], s["buyers"], s["deals"]), (2, 3.0, 1, 3))
        # a rating over another version of a number the ledger holds: never counted
        q4 = receipt(self.X, self.S, 3 * MIN, 1)
        led.redeemed[receipt_id(q4)] = dict(q4, sig="11" * 64)
        self.assertEqual(st.add_rating(seller.make_rating(self.X, q4, 5), led), "conflict")
        # the seller's own receipt to itself
        self.assertTrue(st.add_rating(seller.make_rating(self.S, receipt(self.S, self.S), 5), led).startswith("bad"))
        # a newer card switches the mode off: the summary says so, the ratings stay
        self.assertEqual(st.add_card(seller.make_card(self.S, False, t=c["t"] + 1)), "new")
        self.assertFalse(st.is_seller(self.S.id))
        self.assertEqual(st.summary(self.S.id, led)["ratings"], 2)
        # own requests and what was paid on them
        req = seller.make_request(self.S, "@s", 3 * MIN, "Coffee")
        st.own_request(req)
        self.assertIsNone(st.note_paid(q1), "another request's id")
        q5 = receipt(self.A, self.S, 3 * MIN, 2, seller.reference(req))
        self.assertEqual(st.note_paid(q5)["paid"], [receipt_id(q5)])
        self.assertEqual(st.item_of(seller.reference(req)), "Coffee")
        # reload from disk
        st2 = seller.Sellers(path, lambda: NET)
        self.assertEqual(st2.summary(self.S.id, led)["ratings"], 2)
        self.assertFalse(st2.is_seller(self.S.id))
        self.assertEqual(st2.my_requests()[0]["paid"], [receipt_id(q5)])
        # gossip items are bounded and self-describing
        items = st2.sync_items()
        self.assertEqual(len(items["cards"]), 1)
        self.assertEqual(len(items["ratings"]), 2)
        self.assertEqual(st2.items_of(self.X.id), {"cards": [], "ratings": []})


class TwoNodes(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-seller-net-")
        self.nodes = {}

    def tearDown(self):
        for n in self.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def net(self):
        for name in ("Anna", "Shop"):
            d = os.path.join(self.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False}, f)   # never the PC's hotspot
            c = {"name": name, "data_dir": d, "join_key": "47" * 32, "token": "t", "pause_relay": False, "wage": 0,
                 "app_port": free_port(), "relay_free": True, "listen": [], "connect": [], "lab_loopback": True,
                 "lab_names": True, "privacy": {"relays": 0}, "contacts_only": False,   # BYTE to a @name without a contact (owner 1.1.2027 15:43)
                 "nearby": {"interval": 1, "allowed": ["wifi", "lan"], "on": False}}
            p = os.path.join(self.folder, name + ".json")
            json.dump(c, open(p, "w"))
            self.nodes[name] = Node(p)
        port = free_port()
        self.nodes["Shop"].cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        self.nodes["Anna"].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        ns = list(self.nodes.values())
        g = create_genesis("BYTE-seller-net-test", [[x.account.id, 10 ** 8] for x in ns])
        for n in ns:
            n.set_genesis(g)
            n.online = True
            n.start()
        a, s = self.nodes["Anna"], self.nodes["Shop"]
        self.assertTrue(wait(lambda: s.signing_key.id in a.topo and a.signing_key.id in s.topo, 40), "mesh did not come up")
        return a, s

    def test_seller_request_payment_and_rating(self):
        anna, shop = self.net()
        # 1) the switch: the card reaches the buyer
        self.assertFalse(shop.seller_state()["on"])
        st = shop.seller_set(True)
        self.assertTrue(st["on"])
        self.assertTrue(wait(lambda: anna.sellers.is_seller(shop.account.id), 10), "the seller card did not reach Anna")
        # 2) a request: 2 BYTE for a coffee
        amount = 2 * units.UNITS_PER_BYTE
        req = shop.seller_request(str(amount), "Coffee")
        self.assertEqual((req["item"], req["amount"], req["paid"]), ("Coffee", amount, []))
        link = req["link"]
        self.assertTrue(link.startswith("byte://pay/"), link)
        # 3) the buyer's preview: seller, item, amount, the device to pay
        pv = anna.seller_preview(link)
        self.assertNotIn("error", pv, pv)
        self.assertEqual((pv["request"]["item"], pv["amount"], pv["account"], pv["device"], pv["online"]),
                         ("Coffee", amount, shop.account.id, shop.signing_key.id, True))
        self.assertTrue(pv["seller"]["on"])
        self.assertEqual(pv["seller"]["ratings"], 0)
        with self.assertRaises(ValueError):   # the wrong amount
            anna.pay(shop.signing_key.id, amount + 1, request=link)
        other = seller.make_request(SigningKey(), "", amount, "Coffee")   # another wallet's request for this device
        with self.assertRaises(ValueError):
            anna.pay(shop.signing_key.id, amount, request=seller.request_link(other))
        with self.assertRaises(ValueError):
            anna.pay(shop.signing_key.id, amount, request="not a code")
        before = shop.ledger.balance()
        # 4) the payment: the receipt carries sale:<id>
        out = anna.pay(shop.signing_key.id, amount, request=link)
        rid = out["stat"]["rid"]
        self.assertEqual(out["stat"]["state"], balance.SECURE, out)
        q = anna.ledger.redeemed[rid]
        self.assertEqual(q["reference"], "sale:" + req["id"])
        self.assertEqual(q["to"], shop.account.id)
        self.assertTrue(wait(lambda: shop.ledger.balance() == before + amount, 10))
        self.assertTrue(wait(lambda: shop.seller_state()["requests"][0]["paid"] and shop.seller_state()["requests"][0]["paid"][0]["rid"] == rid, 10))
        po = anna.payments_out()[0]
        self.assertEqual((po["id"], po["item"], po["sale"], po["to_account"], po["rated"], po["seller"]),
                         (rid, "Coffee", req["id"], shop.account.id, False, True))
        self.assertTrue(any(e["type"] == "sent" and e.get("item") == "Coffee" and e.get("rid") == rid for e in anna.events))
        self.assertTrue(any(e["type"] == "received" and e.get("item") == "Coffee" and e.get("rid") == rid for e in shop.events),
                        [e["text"] for e in shop.events if e["type"] == "received"])
        # 5) the rating: only the payer, reaches the seller, counted on both sides
        with self.assertRaises(ValueError):
            shop.seller_rate(rid, 5)   # not the payer
        with self.assertRaises(ValueError):
            anna.seller_rate("nonsense", 5)
        with self.assertRaises(ValueError):
            anna.seller_rate(rid, 9)
        r = anna.seller_rate(rid, 5, "Great coffee, fast")
        self.assertEqual((r["rating"]["stars"], r["summary"]["ratings"], r["summary"]["stars"]), (5, 1, 5.0))
        self.assertTrue(wait(lambda: shop.sellers.rating_for(rid) is not None, 10), "the rating did not reach the shop")
        s = shop.seller_state()["summary"]
        self.assertEqual((s["ratings"], s["stars"], s["buyers"], s["deals"]), (1, 5.0, 1, 1))
        self.assertEqual(s["recent"][0]["item"], "Coffee")
        self.assertTrue(anna.payments_out()[0]["rated"])
        self.assertTrue(shop.seller_state()["requests"][0]["paid"][0]["rated"])
        # 6) a forged rating from a third key over a receipt it never paid: refused at the shop
        x = SigningKey()
        fake_q = balance.sign_receipt(x, anna.ledger.network, shop.account.id, amount, 0, "sale:" + req["id"])
        fake = seller.make_rating(x, fake_q, 5, "fake")
        self.assertEqual(shop.sellers.add_rating(fake, shop.ledger), "parked", "no such payment here: waits, never counted")
        self.assertEqual(shop.seller_state()["summary"]["ratings"], 1)
        # 7) the buyer changes the rating: still one, the new stars on both sides
        r2 = anna.seller_rate(rid, 3, "Coffee was cold")
        self.assertEqual((r2["summary"]["ratings"], r2["summary"]["stars"]), (1, 3.0))
        self.assertTrue(wait(lambda: shop.sellers.rating_for(rid)["stars"] == 3, 10))
        # 8) the lookup of a buyer who knows nothing yet asks the neighbours: Anna forgets, asks, knows again
        anna.sellers.cards.clear()
        anna.sellers.ratings.clear()
        lk = anna.seller_lookup(account=shop.account.id)
        self.assertEqual((lk["on"], lk["ratings"], lk["stars"]), (True, 1, 3.0), lk)
        # 9) off: the badge goes, the rating stays
        shop.seller_set(False)
        self.assertTrue(wait(lambda: not anna.sellers.is_seller(shop.account.id), 10))
        self.assertEqual(anna.seller_lookup(account=shop.account.id)["ratings"], 1)
        with self.assertRaises(ValueError):
            shop.seller_request("0", "Tea")   # the mode is off


if __name__ == "__main__":
    unittest.main()
