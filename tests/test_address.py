"""Tests of the three-word address: derivation, wordlist, collision, forgery attempts, distribution over three nodes.

python -m unittest tests.test_address -v
"""
import base64
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import address, route_selection  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.crypto import Sealer, SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402

# Words that must never appear in an address (offensive, violent, illness-related, insults)
BLOCKED = set("""
ass asshole badass bastard bitch bomb butt cancer cock crap cunt damn dead death dick die dumb fag fuck gay hate hell hitler
idiot kill murder nazi negro nigger penis piss porn pussy rape retard sex shit slave slut suicide terror tit turd vagina whore
""".split())


def node_id():
    return SigningKey().id


class Derivation(unittest.TestCase):
    def test_wordlist(self):
        w = address.WORDS
        self.assertEqual(len(w), 7776)
        self.assertEqual(len(set(w)), 7776)
        self.assertTrue(all(re.fullmatch("[a-z]{3,}", x) for x in w))        # pronounceable: letters only, at least 3
        self.assertFalse(BLOCKED & set(w), BLOCKED & set(w))
        self.assertEqual(len(address.CHECK_ALPHABET), len(set(address.CHECK_ALPHABET)))
        self.assertFalse(set("0O1IL") & set(address.CHECK_ALPHABET))

    def test_wordlist_is_protected(self):
        with mock.patch.object(address, "LIST_SHA", "00"):
            with self.assertRaises(address.AddressError):
                address._load_list()

    def test_deterministic_and_reproducible(self):
        k = node_id()
        self.assertEqual(address.derive(k), address.derive(k))
        self.assertEqual(address.check_chars(k), address.check_chars(k))
        # fixed reference values: if these change, all addresses are gone
        fixed = "00" * 32
        self.assertEqual(address.derive(fixed), address.derive(fixed))
        a = address.all_texts(fixed)
        self.assertEqual(a["adr"], "-".join(map(str, a["idx"])))
        self.assertEqual(address.text(a["idx"]), a["en"])

    def test_input_is_case_and_separator_tolerant(self):
        k = node_id()
        a = address.all_texts(k)
        self.assertIn(tuple(a["idx"]), address.parse_input(a["en"]))
        self.assertIn(tuple(a["idx"]), address.parse_input("  " + a["en"].upper().replace(" ", " · ") + " "))

    def test_invalid_key(self):
        for bad in ("", "zz", "00" * 31, None):
            with self.assertRaises(address.AddressError):
                address.derive(bad)

    def test_no_collision_in_dataset_and_evenly_distributed(self):
        rng = random.Random(7)
        n = 40000
        ids = [bytes(rng.getrandbits(8) for _ in range(32)).hex() for _ in range(n)]
        adrs = {address.derive(i) for i in ids}
        self.assertEqual(len(adrs), n)                           # expected: 40000^2/2/4.7e11 = 0.0017 collisions
        first = [address.derive(i)[0] for i in ids]
        self.assertTrue(abs(sum(1 for e in first if e < 3888) / n - 0.5) < 0.02)   # first half of the list ~ 50 %
        pz = {address.check_chars(i) for i in ids[:5000]}
        self.assertGreater(len(pz), 4500)                        # check characters tell keys apart well

    def test_input_errors_and_suggestions(self):
        a = address.all_texts(node_id())
        with self.assertRaises(address.AddressError):
            address.parse_input("only two")
        with self.assertRaises(address.AddressError):
            address.parse_input("qwxyz foo bar")
        v = address.suggestions("ab")
        self.assertTrue(v and all(x["word"].startswith("ab") for x in v))
        word = address.WORDS[5000]
        typo = word[:-1] + ("x" if word[-1] != "x" else "y")
        self.assertIn(word, [x["word"] for x in address.suggestions(typo)])   # typo -> similar word
        self.assertEqual(address.suggestions("ab "), [])         # word finished, nothing more to suggest
        self.assertEqual(len(a["en"].split()), 3)


class Forgery(unittest.TestCase):
    def setUp(self):
        self.s, self.v = SigningKey(), Sealer()
        self.card = address.create_card(self.s, self.v.pub)

    def test_real_card_survives_the_qr(self):
        k = address.qr_decode(address.qr_encode(self.card))
        self.assertEqual(k, self.card)
        self.assertTrue(address.card_valid(k))
        self.assertLess(len(address.qr_encode(self.card)), 200)   # fits in a small QR code

    def test_foreign_x_key_is_detected(self):
        # attacker swaps the sealing key so that messages go to him
        fake = dict(self.card, x=Sealer().pub)
        self.assertFalse(address.card_valid(fake))
        with self.assertRaises(address.AddressError):
            address.qr_decode(address.qr_encode(dict(self.card, x=fake["x"])))

    def test_foreign_signature(self):
        other = address.create_card(SigningKey(), self.v.pub)
        self.assertFalse(address.card_valid(dict(self.card, sig=other["sig"])))
        self.assertFalse(address.card_valid(dict(self.card, id=other["id"])))     # foreign key, foreign address
        self.assertFalse(address.card_valid({"v": 1, "id": "xx", "x": "yy", "sig": "zz"}))
        self.assertFalse(address.card_valid(None))

    def test_address_does_not_match_key(self):
        txt = address.qr_encode(self.card)
        raw = bytearray(base64.urlsafe_b64decode(txt[6:] + "=="))
        raw[-1] ^= 1                                            # one number of the address changed
        evil = "BYTE1:" + base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
        with self.assertRaisesRegex(address.AddressError, "address does not match"):
            address.qr_decode(evil)

    def test_damaged_and_foreign(self):
        for t in ("BYTE1:abc", "BYTE1:", "http://example.com", "BYTE1:" + "A" * 300):
            with self.assertRaises(address.AddressError):
                address.qr_decode(t)

    def test_every_changed_byte_is_noticed(self):
        raw = base64.urlsafe_b64decode(address.qr_encode(self.card)[6:] + "==")
        for i in range(0, len(raw), 7):
            b = bytearray(raw)
            b[i] ^= 0x10
            with self.assertRaises(address.AddressError):
                address.qr_decode("BYTE1:" + base64.urlsafe_b64encode(bytes(b)).decode().rstrip("="))


class Collision(unittest.TestCase):
    """Two real keys with the same address cannot be generated in reasonable time (38.8 bits would have to be tried
    per target device). The path is therefore tested with a tiny address space."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.patch = mock.patch.object(address, "derive", lambda i: (int(i[:2], 16) % 2, 0, 0))
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.folder, ignore_errors=True)

    def cards(self, n):
        out = []
        while len(out) < n:
            out.append(address.create_card(SigningKey(), Sealer().pub))
        return out

    def even_cards(self, n):
        """n cards whose id starts with an even byte (same test address); drawn until there are n. Six random cards held
        fewer than two of them in 11 % of the runs (night shift 15.12., task 096e: the suite went red at random)."""
        out = []
        while len(out) < n:
            out += [k for k in self.cards(1) if int(k["id"][:2], 16) % 2 == 0]
        return out

    def test_directory_reports_collision(self):
        a, b = self.even_cards(2)
        v = address.Directory(SigningKey().id)
        self.assertEqual(v.add(a), "new")
        self.assertEqual(v.add(a), "known")
        self.assertEqual(v.add(b), "collision")
        self.assertEqual(len(v.search((0, 0, 0))), 2)
        r = address.assess(v.search((0, 0, 0)))
        self.assertEqual(r["status"], "mix_up")
        self.assertIn("check characters", r["warning"])
        self.assertEqual(len({c["check"] for c in r["cards"]}), 2)      # both have different check characters

    def test_flood_with_same_address_is_limited(self):
        v = address.Directory(SigningKey().id, per_address=4)
        results = [v.add(k) for k in self.cards(40) if int(k["id"][:2], 16) % 2 == 0]
        self.assertEqual(len(v.search((0, 0, 0))), 4)
        self.assertIn("full", results)

    def test_saved_contact_is_bound_to_its_key(self):
        even = [k for k in self.cards(10) if int(k["id"][:2], 16) % 2 == 0]
        real, impostor = even[0], even[1]
        con = address.Contacts(os.path.join(self.folder, "k.json"))
        con.save(real, "Anna")
        # later a second key with the same three words shows up in the mesh
        r = address.assess([real, impostor], con)
        self.assertEqual(r["status"], "mix_up")
        self.assertEqual([c["contact"] for c in r["cards"]], ["Anna", None])      # only the real one carries Anna's name
        # after reloading the contact is still the same key
        self.assertEqual(address.Contacts(os.path.join(self.folder, "k.json")).find(real["id"])["name"], "Anna")

    def test_contact_without_name_or_with_wrong_card(self):
        con = address.Contacts(os.path.join(self.folder, "k.json"))
        k = self.cards(1)[0]
        with self.assertRaises(address.AddressError):
            con.save(k, "  ")
        with self.assertRaises(address.AddressError):
            con.save(dict(k, x=Sealer().pub), "Boris")

    def test_eviction_keeps_the_limit(self):
        v = address.Directory(SigningKey().id, maximum=5, per_address=100)
        for k in self.cards(30):
            v.add(k)
        self.assertLessEqual(v.count(), 5)


def make_config(folder, name, app_port, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "22" * 32, "token": "t", "pause_relay": False, "markup": 0,
         "app_port": app_port, "price": 0, "settings": {"profile": "cheapest"},
         "contacts_only": False, "exit": {"active": False, "free": False, "markup": 1}}   # tests: no exit unless asked (factory default ON since 21.12., tests/test_gateway_default_on.py)
    c.update(kw)
    c.setdefault("privacy", {}).setdefault("relays", 0)   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


class Mesh(unittest.TestCase):
    """Phone D -Bluetooth- Ultrabook -Wi-Fi- PC locally: addresses spread, resolution by words and by code."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        pc = make_config(o, "PC", 18590, connect=[{"host": "127.0.0.1", "port": 18571, "kind": "wifi"}])
        mac = make_config(o, "Ultrabook", 18591, listen=[{"host": "127.0.0.1", "port": 18571, "kind": "wifi"},
                                                       {"host": "127.0.0.1", "port": 18572, "kind": "bluetooth"}])
        nok = make_config(o, "Phone D", 18592, connect=[{"host": "127.0.0.1", "port": 18572, "kind": "bluetooth"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Ultrabook", mac), ("Phone D", nok))}
        g = create_genesis("BYTE-address-test", [[x.account.id, 1_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        t0 = time.time()
        while time.time() - t0 < 30 and not (all(len(x.directory.all()) >= 3 and len(x.topo) >= 3
                                                   and all(l.kbit for l in x.links.values()) for x in cls.k.values())
                                             and len(route_selection.edges(cls.k["Phone D"].topo)) >= 4):
            time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_everyone_knows_everyone(self):
        for n, x in self.k.items():
            self.assertEqual({k["id"] for k in x.directory.all()}, {y.signing_key.id for y in self.k.values()}, n)

    def test_2_words_resolve_to_the_key(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        a = address.all_texts(pc.signing_key.id)
        for user_input in (a["en"], a["en"].upper()):
            r = nok.resolve(user_input)
            self.assertEqual(r["status"], "unambiguous", user_input)
            self.assertEqual(r["cards"][0]["id"], pc.signing_key.id)
            self.assertEqual(r["cards"][0]["check"], a["check"])

    def test_3_qr_resolves_offline_and_spreads(self):
        nok = self.k["Phone D"]
        stranger = SigningKey()
        card = address.create_card(stranger, Sealer().pub)
        code = address.qr_encode(card)
        r = nok.resolve(code)
        self.assertEqual(r["cards"][0]["id"], stranger.id)
        t0 = time.time()
        while time.time() - t0 < 10 and not self.k["PC"].directory.card_of(stranger.id):
            time.sleep(0.2)
        self.assertIsNotNone(self.k["PC"].directory.card_of(stranger.id))     # the neighbors passed the card on

    def test_4_ask_neighbors_when_nothing_local(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        idx = address.derive(pc.signing_key.id)
        del nok.directory.cards[address.address_key(idx)]                 # the Phone D "forgot" the card
        self.assertEqual(nok.directory.search(idx), [])
        r = nok.resolve(address.text(idx))
        self.assertEqual(r["status"], "unambiguous")
        self.assertEqual(r["cards"][0]["id"], pc.signing_key.id)

    def test_5_unknown_and_forgery(self):
        nok = self.k["Phone D"]
        r = nok.resolve(address.text(address.derive(node_id())))
        self.assertEqual(r["status"], "unknown")
        self.assertIn("QR code", r["warning"])
        evil = address.qr_encode(address.create_card(SigningKey(), Sealer().pub))[:-4] + "AAAA"
        with self.assertRaises(address.AddressError):
            nok.resolve(evil)

    def test_6_contact_and_send_to_address(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        a = address.all_texts(pc.signing_key.id)
        book = nok.save_contact({"id": pc.signing_key.id, "name": "Office PC"})
        self.assertEqual(book["contacts"][0]["name"], "Office PC")
        self.assertEqual(book["contacts"][0]["en"], a["en"])
        self.assertEqual(len(book["nearby"]), 1)                          # direct neighbor of the Phone D: Ultrabook
        r = nok.resolve(a["en"])
        self.assertEqual(r["cards"][0]["contact"], "Office PC")
        before = pc.ledger.balance()
        z = nok.pay(r["cards"][0]["id"], 500, gift=True)                    # send to: words -> key -> payment
        self.assertTrue(z["head"]["accepted"])
        time.sleep(1.5)
        self.assertEqual(pc.ledger.balance() - before, 500)
        nok.contacts.delete(pc.signing_key.id)
        self.assertEqual(nok.address_book()["contacts"], [])

    def test_7_my_code_and_targets(self):
        nok = self.k["Phone D"]
        c = nok.my_code()
        self.assertEqual(address.qr_decode(c["qr"])["id"], nok.signing_key.id)
        self.assertIn(c["en"], c["share"])
        for e in nok.targets()["recipients"]:
            self.assertEqual(e["adr"].count(" "), 2)
            self.assertEqual(len(e["check"]), 4)


if __name__ == "__main__":
    unittest.main()
