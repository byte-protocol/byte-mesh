"""Profile fields (task 2b3b W3, docs/PROFILE-FIELDS.md): private / contacts / free / paid per field, private from the
factory, precision per field, consent before going public, no public field under 16, the paid field only after a signed
payment of the asking device's account to the owner, and the buyer keeps what it bought (no second payment).
python -X utf8 -m unittest tests.test_profile_fields -v
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import apps, profilefields as pf, units  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402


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
    return cond()


class FakeBook:
    def __init__(self, accepted=()):
        self.accepted = set(accepted)

    def my_profile(self):
        return {"name": "fox", "pic": ""}

    def is_blocked(self, d):
        return False

    def is_accepted(self, d):
        return d in self.accepted


def fake_node(folder, accepted=()):
    n = types.SimpleNamespace(data_dir=folder, contact_book=FakeBook(accepted), own=types.SimpleNamespace(members=lambda: []),
                              identity_accepted=lambda d: False, account=types.SimpleNamespace(id="acc-me"),
                              events=[], topo={}, known_offers={}, ledger=None, name_of=lambda d: d)
    n.event = lambda t, text, **kw: n.events.append(dict(kw, type=t, text=text))
    return n


class Unit(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="byte-pf-")
        self.n = fake_node(self.dir, accepted={"friend"})
        self.p = pf.ProfileFields(self.n)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_everything_private_from_the_factory(self):
        v = self.p.view()
        self.assertEqual({f["who"] for f in v["fields"]}, {"private"})
        self.p.set_field({"field": "address", "value": {"country": "Switzerland", "city": "Bern", "street": "Main 1"}})
        self.assertEqual(self.p.offer(contact=True), [])   # a value alone shares nothing
        self.assertEqual(self.p.serve({}, "friend", True)["fields"], [])
        with self.assertRaises(ValueError):
            self.p.serve({"field": "address"}, "friend", True)
        self.assertEqual(v["risk"]["level"], "none")

    def test_consent_needed_when_going_public_or_more_precise(self):
        self.p.set_field({"field": "address", "value": {"country": "Switzerland", "city": "Bern", "street": "Main 1"}})
        with self.assertRaisesRegex(ValueError, "consent needed"):
            self.p.set_field({"field": "address", "who": "free"})
        self.assertEqual(self.p._f("address")["who"], "private")   # nothing changed without the consent
        self.p.set_field({"field": "address", "who": "free", "consent": True})
        c = self.p._f("address")["consent"]
        self.assertEqual((c["v"], c["who"], c["precision"]), (pf.CONSENT_V, "free", "city"))
        self.p.set_field({"field": "address", "who": "contacts"})   # less public: no new consent
        with self.assertRaisesRegex(ValueError, "consent needed"):
            self.p.set_field({"field": "address", "who": "free", "precision": "street"})   # more precise: asks again
        self.p.set_field({"field": "address", "who": "free", "precision": "street", "consent": True})

    def test_levels_and_precision_in_what_others_get(self):
        s = self.p.set_field
        s({"field": "address", "value": {"country": "Switzerland", "city": "Bern", "street": "Main 1"}, "who": "free", "consent": True})
        s({"field": "name", "value": {"real": "Anna Example"}, "who": "contacts", "precision": "real", "consent": True})
        s({"field": "birthday", "value": {"date": "1990-05-17"}, "who": "paid", "price": 5 * units.UNITS_PER_BYTE, "consent": True})
        s({"field": "company", "value": {"company": "Acme", "city": "Zug", "street": "Road 2"}})   # stays private
        stranger = {e["id"]: e for e in self.p.serve({}, "someone", True)["fields"]}
        self.assertEqual(stranger["address"]["value"], "Bern, Switzerland")       # city precision: no street
        self.assertNotIn("name", stranger)                                          # contacts only
        self.assertNotIn("company", stranger)                                       # private: not even named
        self.assertNotIn("value", stranger["birthday"])                             # paid: the price, not the value
        self.assertEqual(stranger["birthday"]["price"], 5 * units.UNITS_PER_BYTE)
        friend = {e["id"]: e for e in self.p.serve({}, "friend", True)["fields"]}
        self.assertEqual(friend["name"]["value"], "Anna Example")
        self.assertNotIn("name", {e["id"] for e in self.p.serve({}, "friend", False)["fields"]})   # unproven: no contact
        self.assertNotIn("value", friend["birthday"])                               # contacts pay like everyone
        self.assertRegex(self.p.shown("birthday"), r"^\d\d-\d\d$")                  # age group
        self.assertIn("Acme", json.dumps(self.p.view()))                            # the owner sees its own values

    def test_no_public_field_under_16(self):
        young = time.strftime("%Y-01-01", time.localtime(time.time() - 10 * 365 * 86400))
        self.p.set_field({"field": "birthday", "value": {"date": young}})
        for who in ("free", "paid"):
            with self.assertRaisesRegex(ValueError, "Under 16"):
                self.p.set_field({"field": "address", "who": who, "consent": True})
        self.p.set_field({"field": "address", "who": "contacts", "consent": True})   # contacts stays possible
        self.p.set_field({"field": "birthday", "value": {}})
        self.p.set_field({"field": "address", "who": "free", "consent": True})
        with self.assertRaisesRegex(ValueError, "Under 16"):   # a young birthday while a field is public
            self.p.set_field({"field": "birthday", "value": {"date": young}})

    def test_paid_field_refused_without_a_payment(self):
        self.p.set_field({"field": "birthday", "value": {"date": "1990-05-17"}, "who": "paid", "consent": True})
        self.n.ledger = types.SimpleNamespace(redeemed={}, waiting_state=lambda rid: None)
        with self.assertRaisesRegex(ValueError, "No payment"):
            self.p.serve({"field": "birthday", "rid": "nope"}, "someone", True)
        self.n.ledger = types.SimpleNamespace(redeemed={"r1": {"to": "acc-me", "from": "x", "amount": 10 ** 30,
                                                                "reference": "note:Profile view · Birthday · " + pf.tag_of("s1")}},
                                              waiting_state=lambda rid: "secure")
        self.n.account_name = lambda a: "account " + a
        with self.assertRaisesRegex(ValueError, "No payment"):   # the receipt id alone opens nothing: the secret is missing
            self.p.serve({"field": "birthday", "rid": "r1"}, None, False)
        self.assertEqual(self.p.serve({"field": "birthday", "rid": "r1", "secret": "s1"}, None, False)["value"], self.p.shown("birthday"))

    def test_panic_off_and_risk_line(self):
        s = self.p.set_field
        s({"field": "name", "value": {"real": "Anna Example"}, "who": "free", "precision": "real", "consent": True})
        s({"field": "address", "value": {"city": "Bern", "street": "Main 1"}, "who": "free", "precision": "street", "consent": True})
        self.assertEqual(self.p.risk()["level"], "high")
        v = self.p.all_private()
        self.assertEqual({f["who"] for f in v["fields"]}, {"private"})
        self.assertEqual(v["risk"]["level"], "none")
        self.assertEqual(self.p.serve({}, "friend", True)["fields"], [])

    def test_kept_across_restart_and_owner_only_api(self):
        self.p.set_field({"field": "address", "value": {"city": "Bern"}, "who": "contacts", "consent": True})
        again = pf.ProfileFields(self.n)
        self.assertEqual(again._f("address")["who"], "contacts")
        self.assertEqual(apps.group_of("/api/profile_fields", "GET"), "owner")
        self.assertEqual(apps.group_of("/api/profile_fields/buy", "POST"), "owner")


class RealNodes(unittest.TestCase):
    """A owns the profile; P looks it up and buys a paid field. A has three neighbours (P, C, D) so the payment is secure
    at once (the setup of test_pay_note)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-pfnodes-")
        cls.nodes = {}
        for name in ("A", "P", "C", "D"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": "BYTE-" + name, "data_dir": d, "join_key": "4a" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False,
                 "markup": 0, "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
                 "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        a, pn = cls.nodes["A"], cls.nodes["P"]
        for name in ("P", "C", "D"):
            port = free_port()
            a.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        g = create_genesis("BYTE-pfields-test", [[pn.account.id, 100000 * units.UNITS_PER_BYTE]])
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.start()
        assert wait(lambda: len(a.links) == 3 and pn.signing_key.id in a.topo and a.signing_key.id in pn.topo, 30), "no links"
        assert wait(lambda: a.online, 30), "A did not come online"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_look_up_and_buy_a_paid_field(self):
        a, p = self.nodes["A"], self.nodes["P"]
        price = 7 * units.UNITS_PER_BYTE
        a.pfields.set_field({"field": "address", "value": {"country": "Switzerland", "city": "Bern", "street": "Main 1"},
                             "who": "free", "consent": True})
        a.pfields.set_field({"field": "birthday", "value": {"date": "1990-05-17"}, "who": "paid", "precision": "date",
                             "price": price, "consent": True})
        a.pfields.set_field({"field": "company", "value": {"company": "Acme", "city": "Zug"}})   # private
        seen = p.pfields.look(a.signing_key.id)
        by = {e["id"]: e for e in seen["fields"]}
        self.assertEqual(by["address"]["value"], "Bern, Switzerland")
        self.assertEqual(by["birthday"]["price"], price)
        self.assertNotIn("value", by["birthday"])
        self.assertNotIn("company", by)
        self.assertNotIn("Acme", json.dumps(seen))
        with self.assertRaisesRegex(ValueError, "price changed"):
            p.pfields.buy(a.signing_key.id, "birthday", price - 1)
        a_before, p_before = a.ledger.balance(), p.ledger.balance()
        r = p.pfields.buy(a.signing_key.id, "birthday", price)
        self.assertEqual(r["value"], "1990-05-17")
        self.assertEqual(r["paid"], price)
        self.assertTrue(wait(lambda: a.ledger.balance() == a_before + price, 10))
        self.assertLessEqual(p.ledger.balance(), p_before - price)
        v = a.pfields.view()
        self.assertEqual((v["views"], int(v["earned"])), (1, price))
        self.assertTrue(any(e["type"] == "profile" and "Earned from profile views" in e["text"] for e in a.events))
        got = next(e for e in a.events if e["type"] == "received" and e.get("note", "").startswith("Profile view"))
        self.assertRegex(got["note"], r"^Profile view · Birthday · [0-9a-f]{12}$")
        self.assertNotIn(p.signing_key.id[:12], json.dumps(v["sales"]))   # the owner sees the paying account, not the device
        # bought once: shown again from the copy, a second tap fetches with the same receipt and pays nothing
        self.assertEqual({e["id"]: e for e in p.pfields.look(a.signing_key.id)["fields"]}["birthday"]["value"], "1990-05-17")
        p_mid = p.ledger.balance()
        r2 = p.pfields.buy(a.signing_key.id, "birthday", price)
        self.assertEqual(r2["rid"], r["rid"])
        self.assertEqual(p.ledger.balance(), p_mid)
        self.assertEqual(a.pfields.view()["views"], 1)
        # a receipt for one field opens no other field
        a.pfields.set_field({"field": "company", "who": "paid", "price": price, "consent": True})
        with self.assertRaisesRegex(ValueError, "No payment"):
            p.pfields._ask(a.signing_key.id, {"kind": "profile", "field": "company", "rid": r["rid"],
                                              "secret": p.pfields.bought[a.signing_key.id + "/birthday"]["secret"]})
        # switched off: the next fetch is refused
        a.pfields.all_private()
        self.assertEqual(p.pfields.look(a.signing_key.id)["fields"], [])
        with self.assertRaisesRegex(ValueError, "no longer shared"):
            p.pfields._ask(a.signing_key.id, {"kind": "profile", "field": "birthday", "rid": r["rid"], "secret": "x"})


if __name__ == "__main__":
    unittest.main()
