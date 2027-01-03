"""Security audit of 26.12.2026 (task 6373, docs/SECURITY-AUDIT-6373.md): the small fixes, each with the attack it closes.
Every test here is RED on 0.129 (be632f9) where it touches the old behaviour.

- D1 beacon: a copy of a phone's commitment with «chip» stripped or spoiled no longer takes the phone's place for good;
  the same message again costs no signature check; a message for a round far ahead is dropped.
- C2 certificates: two certificates for one receipt id with two commitments slash every confirmer that signed both.
- D2 identity: junk certificates/revocations cannot push a founder's real revocation out of the 32 slots.
- D3 identity cards: a full store makes room (a card without entries goes) instead of refusing every new identity.
- E2 hub: only the access point of my own Wi-Fi (x.x.x.1) is a hub; a neighbour in the same /24 is not.
- E5 reply parts: a part that is not the destination's sealed answer is never booked (first hop sends bytes of its own).
- E6 link: a handshake frame of any length but 37 is refused after its length, not after 4 MB.
- E10 error texts from the route are bounded.
- F1 names: a certified bundle fits however many free records a stranger piled on the name; one key fills no name.
- F2 programs: a drive letter in a zip entry or in the module name never leaves the package folder.
- F3/F6 apps: search/submit, contacts/request, contacts/retry, sms/confirm|number|send are the owner's.
- B3 ledger: the «fees» claim of a rule receipt is bounded by what was ever paid into the rule account.
- C7 stakes: a statement dated more than an epoch ahead is refused.
- D4 attestation book: a record dated more than an hour ahead is refused.
- A7 ledger: a receipt whose text cannot be encoded is refused as malformed, not raised.

python -I -X utf8 -m unittest discover -s tests -t . -p test_security_6373.py
"""
import base64
import os
import secrets
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from mesh import apps as appsmod, attest, balance, hub, identity, link, lottery, notary, reward, rounds as roundsmod  # noqa: E402
from mesh import names as N  # noqa: E402
from mesh import programs as progmod  # noqa: E402
from mesh.balance import Ledger, Rejected, commitment, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import CryptoError, SigningKey, random_bytes, sym_encrypt  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402
from tests.test_attest import b64, make_chain  # noqa: E402
from tests.test_audit_gaps import FakeNode, genesis  # noqa: E402
from tests.test_notary import setup as notary_setup  # noqa: E402


def chip_sig(leaf_key, text: bytes) -> str:
    return base64.b64encode(leaf_key.sign(text, ec.ECDSA(hashes.SHA256()))).decode()


class BeaconChipCopy(unittest.TestCase):
    """D1: the account key signs the beacon message WITHOUT the «chip» field, and the first copy stayed for good."""

    def setUp(self):
        self.g = genesis()
        self.net = self.g["network"]
        self.x = FakeNode(self.g)
        self.R = roundsmod.Rounds(self.x)
        self.phone = SigningKey()
        chain, roots, self.leaf, _ = make_chain(attest.challenge(self.net, self.phone.id))
        self.book = attest.Book(self.net, None, roots)
        self.assertTrue(self.book.take(attest.sign_record(self.phone, self.net, b64(chain), 1000)))
        self.R.place_of, self.R.chip_key_of = self.book.place_of, self.book.chip_key
        self.r = self.R.now() + 1
        self.c = lottery.commit(self.phone, self.net, self.r, secrets.token_bytes(32))
        self.sig = chip_sig(self.leaf, lottery.commit_text(self.c))

    def test_a_stripped_copy_heard_first_is_replaced_by_the_chip_signed_one(self):
        stripped = dict(self.c)
        self.assertTrue(self.R._take(stripped, self.R.now()))
        self.assertNotIn("chip", self.R.msgs[self.r][self.phone.id]["c"])
        self.assertTrue(self.R._take(dict(self.c, chip=self.sig), self.R.now()), "the chip-signed copy must get in")
        self.assertEqual(self.R.msgs[self.r][self.phone.id]["c"].get("chip"), self.sig)

    def test_a_spoiled_chip_signature_is_replaced_too_and_never_replaces_a_good_one(self):
        bad = base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x01").decode()
        self.assertTrue(self.R._take(dict(self.c, chip=bad), self.R.now()))
        self.assertTrue(self.R._take(dict(self.c, chip=self.sig), self.R.now()))
        self.assertEqual(self.R.msgs[self.r][self.phone.id]["c"].get("chip"), self.sig)
        self.assertFalse(self.R._take(dict(self.c, chip=bad), self.R.now()), "a good copy is never replaced by a bad one")
        self.assertFalse(self.R._take(dict(self.c), self.R.now()), "nor by a stripped one")
        self.assertEqual(self.R.msgs[self.r][self.phone.id]["c"].get("chip"), self.sig)

    def test_the_same_message_again_is_a_duplicate(self):
        good = dict(self.c, chip=self.sig)
        self.assertTrue(self.R._take(good, self.R.now()))
        self.assertFalse(self.R._take(dict(good), self.R.now()))
        self.assertFalse(self.R._take(dict(good), None, True), "also as history")

    def test_a_message_for_a_round_far_ahead_is_dropped(self):
        far = lottery.commit(self.phone, self.net, self.R.now() + 50, secrets.token_bytes(32))
        self.assertFalse(self.R._take(far, None, True))
        self.assertNotIn(self.R.now() + 50, self.R.msgs)
        nxt = lottery.commit(self.phone, self.net, self.R.now() + 1, secrets.token_bytes(32))
        self.assertTrue(self.R._take(nxt, None, True), "the commitment for the next round is history like any other")


class CertificateEquivocation(unittest.TestCase):
    """C2: two certificates for one receipt id, two versions: the confirmers that signed both lose their stake."""

    def test_two_certificates_of_one_slot_slash_the_double_signers(self):
        g, clk, payer, b, c, keys, L = notary_setup()
        q1 = sign_receipt(payer, g["network"], b.id, 900 * UNITS_PER_BYTE, 0)
        q2 = sign_receipt(payer, g["network"], c.id, 900 * UNITS_PER_BYTE, 0)
        com = L[b.id].committee()
        honest1 = L[keys[0].id].vote_for(q1, keys[0])
        honest2 = L[keys[1].id].vote_for(q2, keys[1])
        both = []
        for k in keys[2:]:   # two confirmers of four sign both versions (they do not run the honest code)
            both.append((notary.sign_vote(k, g["network"], com.epoch, receipt_id(q1), commitment(q1)),
                         notary.sign_vote(k, g["network"], com.epoch, receipt_id(q2), commitment(q2))))
        cert1 = notary.make_cert(q1, "receipt", [honest1] + [a for a, _ in both], com)
        cert2 = notary.make_cert(q2, "receipt", [honest2] + [v for _, v in both], com)
        self.assertIsNotNone(cert1)
        self.assertIsNotNone(cert2)
        W = L[b.id]
        self.assertTrue(W.take_cert(cert1))
        self.assertEqual(W.pop_new_slashes(), [])
        self.assertFalse(W.take_cert(cert2), "the second certificate of the slot is not taken")
        proofs = W.pop_new_slashes()
        self.assertEqual(sorted(p["notary"] for p in proofs), sorted(k.id for k in keys[2:]))
        for p in proofs:
            self.assertTrue(notary.check_equivocation(p, g["network"]))
        later = W.committee(com.epoch + 1).weights
        self.assertNotIn(keys[2].id, later)
        self.assertNotIn(keys[3].id, later)
        self.assertIn(keys[0].id, later, "an honest confirmer keeps its weight")
        self.assertIn(keys[1].id, later)
        self.assertEqual(W.pop_new_slashes(), [], "popped once")


class IdentityJunk(unittest.TestCase):
    """D2: 32 junk revocations arrived before the founder's real one and pushed it out of the cut for good."""

    def setUp(self):
        from tests.test_wallet_audit import add, device, sync
        self.folder = tempfile.mkdtemp(prefix="byte-6373-id-")
        self.pc, self.phone = device(self.folder, "PC"), device(self.folder, "Phone")
        add(self.pc, self.phone)
        sync(self.pc, self.phone)
        self.group = self.pc["own"].group()
        self.certs_before = list(self.pc["own"].certs)
        self.pc["own"].revoke(self.phone["node"].id)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def junk_revokes(self, n=32):
        return [{"group": self.group, "device": self.phone["node"].id, "by": f"{i:064x}", "t": 1 + i, "sig": "00" * 64}
                for i in range(n)]

    def test_junk_before_the_real_revocation_does_not_shield_the_stolen_phone(self):
        fourth = identity.Peers(os.path.join(self.folder, "identities.json"))
        g = fourth.learn(self.certs_before, self.junk_revokes())   # the thief's proof: the old chain plus junk
        self.assertEqual(g, self.group)
        self.assertIn(self.phone["node"].id, fourth.devices(g))
        self.assertEqual(fourth.groups[g]["revokes"], [], "nothing unsigned is kept")
        certs, revokes = self.pc["own"].snapshot()
        fourth.learn(certs, revokes)                                # the PC's message brings the real revocation
        self.assertNotIn(self.phone["node"].id, fourth.devices(g), "the real revocation counts although junk came first")
        fourth.learn(self.certs_before, self.junk_revokes(64))      # the thief again, with twice the junk
        self.assertNotIn(self.phone["node"].id, fourth.devices(g))

    def test_members_of_cuts_after_the_check(self):
        certs, revokes = self.pc["own"].snapshot()
        junk = [{"group": self.group, "device": self.phone["node"].id, "name": "x", "os": "x", "by": "00" * 32, "t": 5,
                 "root": False, "sig_by": "00" * 64, "sig_dev": "00" * 64} for _ in range(40)]
        self.assertEqual(identity.members_of(junk + certs, self.junk_revokes(40) + revokes, self.group),
                         identity.members_of(certs, revokes, self.group))


class IdentityCardsRoom(unittest.TestCase):
    """D3: a full card store refused every new identity; now a card without entries makes room."""

    def test_full_store_makes_room(self):
        folder = tempfile.mkdtemp(prefix="byte-6373-cards-")
        try:
            cards = identity.Cards(os.path.join(folder, "idcards.json"))
            old_max, identity.MAX_CARDS = identity.MAX_CARDS, 6
            try:
                keys = [SigningKey() for _ in range(8)]
                for k in keys[:6]:
                    self.assertEqual(cards.add(identity.make_card(k, k.id, {}, certs=None, revokes=[])), "new")
                self.assertEqual(len(cards.cards), 6)
                full = identity.make_card(keys[6], keys[6].id, {"": [{"kind": "content", "value": "ab" * 32}]}, certs=None, revokes=[])
                self.assertEqual(cards.add(full), "new", "a card with something at its address gets in")
                self.assertEqual(len(cards.cards), 6)
                self.assertIn(keys[6].id, cards.cards)
            finally:
                identity.MAX_CARDS = old_max
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class HubAccessPoint(unittest.TestCase):
    """E2: any neighbour in the /24 could call itself the hub and every direct link was closed."""

    def test_only_the_access_point_is_a_hub(self):
        class S:
            def __init__(self, me, other):
                self.me, self.other = me, other

            def getsockname(self):
                return (self.me, 1)

            def getpeername(self):
                return (self.other, 2)

        class L:
            def __init__(self, me, other):
                self.kind, self.sock = "wifi", S(me, other)
        self.assertTrue(hub.is_access_point(L("192.168.43.20", "192.168.43.1")))       # the hotspot phone
        self.assertTrue(hub.is_access_point(L("192.168.137.78", "192.168.137.1")))     # the Windows hotspot
        self.assertFalse(hub.is_access_point(L("192.168.1.5", "192.168.1.7")))         # a neighbour in the home Wi-Fi
        self.assertFalse(hub.is_access_point(L("192.168.1.5", "192.168.2.1")))         # the .1 of another subnet
        self.assertTrue(hub.is_access_point(L("", "")), "unknown addresses: as before (tests)")


class ReplyParts(unittest.TestCase):
    """E5: a relay sent bytes of its own as the reply and the sender booked them before the seal was checked."""

    def test_only_the_destinations_sealed_parts_count(self):
        key = random_bytes(32)
        w = {"parts": [], "key": key}
        good = sym_encrypt(key, 0, b"hello", b"BYTE-reply")
        self.assertEqual(Node._reply_part(w, 0, good), b"hello")
        w["parts"].append((0, b"hello"))
        self.assertIsNone(Node._reply_part(w, 0, good), "the same number twice is never paid twice")
        self.assertIsNone(Node._reply_part(w, 1, os.urandom(len(good))), "random bytes of a relay")
        self.assertIsNone(Node._reply_part(w, 1, sym_encrypt(random_bytes(32), 1, b"x", b"BYTE-reply")), "another key")
        self.assertIsNone(Node._reply_part(w, "1", sym_encrypt(key, 1, b"x", b"BYTE-reply")), "nr must be an int")
        self.assertEqual(Node._reply_part(w, 1, sym_encrypt(key, 1, b"world", b"BYTE-reply")), b"world")


class ErrorText(unittest.TestCase):
    """E10: the error text of a relay reached the app as it came (any type, up to the frame size)."""

    def test_error_text_is_bounded(self):
        class L:
            id = "aa" * 32

        class F:
            pending = {("aa" * 32, "r1"): {"error": None, "done": threading.Event()}}
            lock = threading.Lock()
            circuits = {}
            links = {}
        f = F()
        Node._error_back(f, L(), {"rid": "r1", "text": "x" * 5000})
        self.assertEqual(len(f.pending[("aa" * 32, "r1")]["error"]), 300)
        f.pending[("aa" * 32, "r2")] = {"error": None, "done": threading.Event()}
        Node._error_back(f, L(), {"rid": "r2", "text": {"a": 1}})
        self.assertIsInstance(f.pending[("aa" * 32, "r2")]["error"], str)


class LinkHandshakeLength(unittest.TestCase):
    """E6: the listener read a whole announced frame (up to 4 MB) before it looked whether it was a handshake."""

    def test_wrong_length_is_refused_after_four_bytes(self):
        a, b = socket.socketpair()
        try:
            err = []

            class Me:
                updates = None

            def responder():
                try:
                    link.handshake(b, Me(), b"k" * 32, False, "wifi", "test")
                except Exception as e:   # noqa: BLE001
                    err.append(e)
            t = threading.Thread(target=responder, daemon=True)
            t.start()
            a.sendall(struct.pack(">I", 4 * 1024 * 1024))   # «4 MB follow»: nothing follows
            t.join(5)
            self.assertFalse(t.is_alive(), "the responder must give up at the length, not wait for the body")
            self.assertTrue(err and isinstance(err[0], CryptoError), err)
        finally:
            a.close()
            b.close()


class NamesFlood(unittest.TestCase):
    """F1: 60 free records of strangers on a name shut out the owner's certified bundle; one key filled a name alone."""

    def setUp(self):
        from tests.test_names import World, sr, T0, CLOCK
        self.World, self.sr, self.T0, self.CLOCK = World, sr, T0, CLOCK

    def test_certified_bundle_fits_and_one_key_fills_no_name(self):
        w = self.World(n=N.MAX_RECS_PER_NAME + 2)
        n = w.names()
        for i in range(N.MAX_RECS_PER_NAME):
            self.assertEqual(n.add(w.claim(i, "umkaempft", t=self.T0 + i)), "new", i)
        self.assertEqual(n.add(w.claim(N.MAX_RECS_PER_NAME, "umkaempft", t=self.T0 + 99)), "invalid:full")
        owner = w.keys[0]
        certified = self.sr(owner, "set", "umkaempft", seq=1, entries={"": [{"kind": "node", "value": "66" * 32}]}, t=self.T0 + 100)
        self.assertEqual(n.add(certified, check_ledger=False, certified=True), "new", "the confirmers' bundle always fits")
        # one key alone: at most MAX_RECS_PER_SIGNER uncertified records on one name
        w2 = self.World(n=2)
        n2 = w2.names()
        self.assertEqual(n2.add(w2.claim(0, "einer", t=self.T0)), "new")
        ent = lambda i: {"": [{"kind": "node", "value": f"{i:064x}"}]}   # noqa: E731
        for i in range(1, N.MAX_RECS_PER_SIGNER):
            self.assertEqual(n2.add(self.sr(w2.keys[0], "set", "einer", seq=i, entries=ent(i), t=self.T0 + i)), "new", i)
        self.assertEqual(n2.add(self.sr(w2.keys[0], "set", "einer", seq=99, entries=ent(99), t=self.T0 + 99)), "invalid:full")


class ProgramPaths(unittest.TestCase):
    """F2: a zip entry «C:/…» survived the filter and os.path.join wrote the module to that path."""

    def test_drive_letters_never_leave_the_package(self):
        from tests.test_programs import zip_of, wat_const
        wasm = wat_const({"status": 200, "body": "x"})
        z = zip_of(wasm, manifest={"wasm": "C:/evil.wasm"}, extra={"C:/evil.wasm": wasm})
        with self.assertRaises(progmod.ProgramError):
            progmod.read_manifest(z)
        z = zip_of(wasm, manifest={"wasm": "../evil.wasm"}, extra={"../evil.wasm": wasm})
        with self.assertRaises(progmod.ProgramError):
            progmod.read_manifest(z)
        man, _, www = progmod.read_manifest(zip_of(wasm, extra={"www/C:/evil.txt": b"y", "C:/x/evil.txt": b"y", "www/ok.txt": b"z"}))
        self.assertEqual(sorted(www), ["ok.txt"], "entries with a drive letter are dropped")
        self.assertEqual(man["wasm"], "main.wasm")


class AppRights(unittest.TestCase):
    """F3/F6: paths that move BYTE or cost the owner money belong to the owner, whatever right an app holds."""

    def test_owner_paths(self):
        for path in ("/api/search/submit", "/api/contacts/request", "/api/contacts/retry",
                     "/api/sms/confirm", "/api/sms/number", "/api/sms/send"):
            self.assertEqual(appsmod.group_of(path, "POST"), "owner", path)
            ok, _ = appsmod.allowed(appsmod.clean_rights({"services": True, "settings": True, "pay": {"on": True}}), "POST", path)
            self.assertFalse(ok, path)
        self.assertEqual(appsmod.group_of("/api/sms/x", "POST"), "settings")
        self.assertEqual(appsmod.group_of("/api/contacts", "GET"), "service")


class LedgerBounds(unittest.TestCase):
    def test_rule_receipt_fees_claim_is_bounded(self):
        """B3: the «fees» field of a minting receipt is its own claim; the round cap held only up to that claim."""
        led = FakeNode(genesis()).ledger
        r = 7
        base = {"network": led.network, "from": reward.RULE_ACCOUNT, "to": "ab" * 32, "counter": 0, "reference": f"reward:{r}", "sig": "00"}
        q = dict(base, amount=reward.reward(r) + 1, chip={"kind": "rule", "round": r, "role": "relay", "fees": 10 ** 30})
        self.assertFalse(led._rule_covers(q), "nothing was ever paid into the rule account: no fee adds to the round")
        with led.lock:
            led.incoming[reward.RULE_ACCOUNT] = 10
        self.assertFalse(led._rule_covers(dict(q, amount=reward.reward(r) + 11)))
        self.assertTrue(led._rule_covers(dict(q, amount=reward.reward(r) + 10)))

    def test_stake_statement_dated_ahead_is_refused(self):
        """C7: a statement dated a day ahead kept a dead device «fresh» for a day («stake:live»)."""
        g, clk, payer, b, c, keys, L = notary_setup()
        now = clk[0]
        clk[0] = now + 86400
        s = L[payer.id].stake(10 * UNITS_PER_BYTE)     # signed by a holder whose clock is a day ahead
        clk[0] = now
        self.assertFalse(L[b.id].take_stake(s))
        clk[0] = now + 86400 - notary.EPOCH_S + 5      # within one epoch of its date: taken
        self.assertTrue(L[b.id].take_stake(s))

    def test_unencodable_receipt_text_is_malformed(self):
        """A7: a lone surrogate in the reference raised UnicodeEncodeError past every «except Rejected»."""
        led = FakeNode(genesis()).ledger
        k = SigningKey()
        q = sign_receipt(k, led.network, "ab" * 32, UNITS_PER_BYTE, 0)
        q["reference"] = "\udc00"
        with self.assertRaises(Rejected):
            led._check_format(q)
        self.assertEqual(led.absorb_list([q]).get("new"), 0)


class AttestationBookTime(unittest.TestCase):
    """D4: a record dated far ahead pushed every other phone of a full place out for good."""

    def test_record_dated_ahead_is_refused(self):
        net = "net-6373"
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(net, acc.id))
        book = attest.Book(net, None, roots)
        self.assertFalse(book.take(attest.sign_record(acc, net, b64(chain), 2 ** 40)))
        self.assertTrue(book.take(attest.sign_record(acc, net, b64(chain), int(time.time()) + 60)))


if __name__ == "__main__":
    unittest.main()
