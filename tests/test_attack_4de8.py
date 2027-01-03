"""Anti-fraud audit of the relay reward and the round reward (task 4de8, 20.12.2026): seven attack families tried as tests.

the owner's rule: only a device with a CHECKED hardware chip (TPM with an EK chain to its maker's root and an enrolled AK;
Android key attestation to Google's root, app org.bytenet.app, locked boot loader, verified boot, not revoked) earns the
relay round reward and takes part in the round; the place is the chip's attestation key; the chip signs commit and
reveal of every round. One chip = one place. Opening a relay stays free, no stake, no caps.

1  emulator / software node without a chip
2  forged attestation (self-signed, foreign root, broken signature, revoked, other app, unlocked, root of trust only in
   software, attestation above the leaf, challenge of another account or network, TPM AK without enrollment, stamp replay)
3  one chip, many identities (accounts, app installs, proposer slots)
4  copied chains without the chip key, chip signatures re-used in another round or network
5  Sybil: many keys without a chip
6  forged or repeated receipts and wage tickets, late tickets, a proposer that leaves the honest places out
7  relaying to oneself (own account, own devices, circle)

Gaps found by this audit (RED on main 6bf47d0 = 0.78, green with the fixes of task 4de8):
G1 a proposer's body that left the honest places out of the closing list was verified and signed by those very places
   (only «revealers I know» was checked): one chip as first proposer took the whole round. A place now refuses a body
   that leaves out its own chip-signed, timely reveal (Proposer.test_body_without_the_voters_own_reveal_gets_no_vote).
G2 a ticket heard late (after seed_{s+1} was public) counted when the PROPOSER carried it: the confirmer checked only
   «known here», not «in time here» (K1 bypass, grinding a ticket onto three own places = the whole relay pot).
G3 the proposer time was drawn per ACCOUNT: one chip with k accounts held k proposer times (first proposer almost every
   round). Now it is drawn per place.
G4 an Android attestation whose root of trust sat only in the software-enforced list (written by the OS, not the chip)
   gave a place.
Open (concept question for the owner, expectedFailure): a proposer may still leave out wage tickets (also selectively,
after the seed: pay many small tickets in time, keep only those drawn onto its own places).

python -I -X utf8 -m unittest discover -s tests -t . -p test_attack_4de8.py
"""
import base64
import datetime
import os
import secrets
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from mesh import attest, balance, lottery, notary, places, reward, rounds as roundsmod, tpmchip, tpmproof as tp, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attest import (b64, ctx, der_bool, der_enum, der_int, der_oct, der_seq, der_set,  # noqa: E402
                               key_description, make_chain)
from tests.test_audit_gaps import FakeNode, beacon_pairs, beacons, feed, fund, genesis, lap_end, steps, ticket  # noqa: E402
from tests.test_tpm_purse import FakeTpm  # noqa: E402

NET = "net-4de8"
S = 5


def record(acc, net=NET, **kw):
    chain, roots, leaf_key, root = make_chain(attest.challenge(net, acc.id), **kw)
    return attest.sign_record(acc, net, b64(chain), 1000), roots, leaf_key, root, chain


def chip_signer(leaf_key):
    return lambda text: base64.b64encode(leaf_key.sign(text, ec.ECDSA(hashes.SHA256()))).decode()


def place_net(n_places, views=None, extra=0):
    """n_places relay nodes with chip places (L:chip-i) plus `extra` nodes without; every node saw the beacon pairs of
    round S+1 given by views(pairs)[i] (default: all), every commitment in time; clocks past every proposer time."""
    g = genesis()
    nodes = [FakeNode(g) for _ in range(n_places + extra)]
    pl = {nodes[i].account.id: f"L:chip-{i}" for i in range(n_places)}
    pairs = beacon_pairs(g["network"], [x.account for x in nodes[:n_places]], S + 1)
    seen = views(pairs) if views else [pairs] * len(nodes)
    Rs = []
    for x, v in zip(nodes, seen):
        R = roundsmod.Rounds(x)
        R.place_of = pl.get
        for c, _ in pairs:
            R._take(c, S)
        for _, rv in v:
            R._take(rv, S + 1)
        R.now = lambda t=None: S + 2
        R.clock = lap_end(R, S)
        Rs.append(R)
    return g, nodes, Rs, pl


def ask_all(P, Rs, body, tickets=()):
    """P proposes `body` to every other node in the two steps a real ask takes (evidence and tickets carried, task gp7);
    returns the binding votes (none when fewer than two thirds of the places could verify the body)."""
    return steps(P, [R for R in Rs if R is not P], S, tickets, body=body)[2]


def cert_of(P, body, votes):
    """The round certificate of the slot the votes name (notary.make_cert needs it since 1.0)."""
    return notary.make_cert(body, "round", votes, P.round_committee(S, body), slot=votes[0]["rid"].split("/", 1)[1]) if votes else None


# ---------------------------------------------------------------- 1 no chip
class A1NoChip(unittest.TestCase):
    def test_software_key_emulator_gets_no_place(self):
        acc = SigningKey()
        r, roots, _, _, _ = record(acc, level=0)            # an emulator: the key is attested in software
        book = attest.Book(NET, None, roots)
        self.assertTrue(book.take(r))
        self.assertIsNone(book.place_of(acc.id))
        self.assertIsNone(book.chip_key(acc.id))
        self.assertIn("software", book.state(acc.id)["why"])

    def test_node_without_tpm_binding_or_attestation_has_no_place(self):
        place_of = places.device_place_of(NET, bindings={}, aks={})
        self.assertIsNone(place_of(SigningKey().id))

    def test_no_chip_no_lot_no_wage_no_start_share_no_vote(self):
        chip, emu = SigningKey().id, SigningKey().id
        pl = {chip: "L:chip"}.get
        seed = secrets.token_bytes(32)
        self.assertEqual(lottery.taking_part(seed, S, [chip, emu], pl), [chip])
        tickets = [(SigningKey().id, 1, 300 * lottery.MIN_LOT) for _ in range(30)]
        rr = lottery.derive(NET, S, seed, [chip, emu], tickets, pl, {}, True)
        self.assertTrue(rr)
        self.assertEqual({q["to"] for q in rr}, {chip}, "the emulator got a relay, route or start receipt")
        # the emulator alone on the closing list: nothing is minted for it
        self.assertEqual(lottery.derive(NET, S, seed, [emu], tickets, pl, {}, True), [])
        # it is no voter of the round
        g, nodes, Rs, _ = place_net(3, extra=1)
        Rs[3].settle(S)
        self.assertNotIn(nodes[3].account.id, Rs[3].round_committee(S, Rs[3].open[S]).weights)
        self.assertIsNone(Rs[3].propose(S))


# ---------------------------------------------------------------- 2 forged attestation
def _cert(subject, issuer_name, pub, sign_key, serial, ca, ext=None, days=3650, start=None):
    now = start or datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
         .issuer_name(issuer_name).public_key(pub).serial_number(serial).not_valid_before(now)
         .not_valid_after(now + datetime.timedelta(days=days)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if ext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(attest.OID_ATTESTATION), ext), critical=False)
    return b.sign(sign_key, hashes.SHA256())


def _der(c):
    return c.public_bytes(serialization.Encoding.DER)


class A2ForgedAttestation(unittest.TestCase):
    def check(self, acc, chain_der, roots, net=NET):
        return attest.check_record(attest.sign_record(acc, net, b64(chain_der), 1000), net, roots)

    def test_self_signed_chain_and_foreign_root_refused(self):
        acc = SigningKey()
        _, _, _, _, chain = record(acc)
        google = make_chain(b"x")[1]                       # the roots this node trusts (another root)
        c = self.check(acc, chain, google)
        self.assertFalse(c["ok"])
        self.assertIn("root", c["why"])
        # a single self-signed «leaf» with a perfect attestation
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "me")])
        leaf = _cert("me", name, k.public_key(), k, 7, False, key_description(attest.challenge(NET, acc.id)))
        c = self.check(acc, [_der(leaf)], google)
        self.assertFalse(c["ok"], c)

    def test_valid_root_but_broken_signature_refused(self):
        acc = SigningKey()
        _, roots, _, _, chain = record(acc)
        mid = bytearray(chain[1])
        mid[-5] ^= 0x01                                    # a bit of the chip certificate's signature
        c = self.check(acc, [chain[0], bytes(mid), chain[2]], roots)
        self.assertFalse(c["ok"])
        leaf = bytearray(chain[0])
        leaf[-5] ^= 0x01
        c = self.check(acc, [bytes(leaf), chain[1], chain[2]], roots)
        self.assertFalse(c["ok"])
        # the chip certificate replaced by one with the same name but another key (not signed by the root)
        k = ec.generate_private_key(ec.SECP256R1())
        fake_mid = _cert("Test Keymaster CA", x509.load_der_x509_certificate(chain[2]).subject, k.public_key(), k, 2, True)
        c = self.check(acc, [chain[0], _der(fake_mid), chain[2]], roots)
        self.assertFalse(c["ok"])

    def test_revoked_other_app_unlocked_unverified_self_signed_boot_give_no_place(self):
        acc = SigningKey()
        r, roots, _, _, _ = record(acc)
        self.assertFalse(attest.check_record(r, NET, roots, revoked_list={"2": "KEY_COMPROMISE"})["own_place"])
        self.assertFalse(attest.check_record(r, NET, roots, revoked_list={"3": "KEY_COMPROMISE"})["own_place"], "leaf serial")
        for kw, why in ((dict(app="org.evil.clone"), "another app"), (dict(locked=False, boot=0), "unlocked"),
                        (dict(locked=True, boot=2), "unlocked"), (dict(locked=True, boot=1), "unlocked"),
                        (dict(locked=False, boot=3), "unlocked")):
            r2, roots2, _, _, _ = record(acc, **kw)
            c = attest.check_record(r2, NET, roots2)
            self.assertTrue(c["ok"], (kw, c))
            self.assertFalse(c["own_place"], kw)
            self.assertIn(why, c["why"])
        # the same chain without any fault holds the place (the faults above are what refuses it)
        chain, roots3, _, _ = make_chain(attest.challenge(NET, acc.id))
        self.assertTrue(attest.check_record(attest.sign_record(acc, NET, b64(chain), 1), NET, roots3)["own_place"])

    def test_root_of_trust_only_in_the_software_list_gives_no_place(self):
        """G4: the software-enforced list is written by Android, not by the chip; on a changed system it can say
        anything. A locked boot loader counts only from the chip's own (hardware-enforced) list."""
        acc = SigningKey()
        rot = der_seq(der_oct(b"\x22" * 32), der_bool(True), der_enum(0), der_oct(b"\x33" * 32))
        app_id = der_seq(der_set(der_seq(der_oct(attest.APP_PACKAGE.encode()), der_int(68))), der_set(der_oct(b"\x11" * 32)))
        sw = der_seq(ctx(attest.TAG_APP_ID, der_oct(app_id)), ctx(attest.TAG_ROOT_OF_TRUST, rot))
        kd = der_seq(der_int(4), der_enum(1), der_int(41), der_enum(1), der_oct(attest.challenge(NET, acc.id)), der_oct(b""),
                     sw, der_seq())
        chain, roots, _, (root_cert, root_key) = make_chain(attest.challenge(NET, acc.id))
        mid_cert, mid_key = make_chain.last_mid
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = _cert("Android Keystore Key", mid_cert.subject, leaf_key.public_key(), mid_key, 9, False, kd)
        c = self.check(acc, [_der(leaf), _der(mid_cert), _der(root_cert)], roots)
        self.assertTrue(c["ok"], c)
        self.assertFalse(c["own_place"], c)
        self.assertIn("root of trust", c["why"])

    def test_attestation_above_the_leaf_refused(self):
        """An attested app key (unlocked phone) signs a made-up leaf that claims a locked boot loader (task 61b2)."""
        acc = SigningKey()
        chain, roots, app_key, _ = make_chain(attest.challenge(NET, acc.id), locked=False, boot=2)
        app_cert = x509.load_der_x509_certificate(chain[0])
        k = ec.generate_private_key(ec.SECP256R1())
        fake = _cert("Android Keystore Key", app_cert.subject, k.public_key(), app_key, 11, False,
                     key_description(attest.challenge(NET, acc.id)))
        c = self.check(acc, [_der(fake)] + chain, roots)
        self.assertFalse(c["ok"])
        self.assertIn("above the leaf", c["why"])

    def test_expired_certificates_are_not_judged_by_date(self):
        """Documented (mesh/attest.verify_chain): dates are not judged, attestation certificates in the field carry odd
        validity periods; the pinned roots and the revocation snapshot are what counts, the place lives only while the
        chip signs every round. Kept as a test so a change is a decision, not an accident."""
        acc = SigningKey()
        chain, roots, _, (root_cert, root_key) = make_chain(attest.challenge(NET, acc.id))
        old = datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc)
        mid_key = ec.generate_private_key(ec.SECP256R1())
        mid = _cert("Old CA", root_cert.subject, mid_key.public_key(), root_key, 2, True, days=30, start=old)
        lk = ec.generate_private_key(ec.SECP256R1())
        leaf = _cert("Key", mid.subject, lk.public_key(), mid_key, 3, False, key_description(attest.challenge(NET, acc.id)),
                     days=30, start=old)
        self.assertTrue(self.check(acc, [_der(leaf), _der(mid), _der(root_cert)], roots)["own_place"])

    def test_record_replayed_for_another_account_or_network_refused(self):
        victim, me = SigningKey(), SigningKey()
        r, roots, _, _, chain = record(victim)
        c = attest.check_record(attest.sign_record(me, NET, r["chain"], 2000), NET, roots)
        self.assertFalse(c["ok"])
        self.assertIn("challenge", c["why"])
        # the victim's own record in another network
        c = attest.check_record(attest.sign_record(victim, "other-net", r["chain"], 2000), "other-net", roots)
        self.assertFalse(c["ok"])
        # the victim's record under my name (account field changed, signature kept)
        self.assertFalse(attest.check_record(dict(r, account=me.id), NET, roots)["ok"])
        # the same record again (old t) changes nothing in the book
        book = attest.Book(NET, None, roots)
        self.assertTrue(book.take(r))
        self.assertFalse(book.take(r))

    def test_tpm_ak_without_enrollment_or_with_a_replayed_stamp(self):
        acc, other = SigningKey(), SigningKey()
        tpm = FakeTpm(start=10)
        trusted = {tp.name_of(tpm.ak_public).hex(): {"tpm": "fake"}}
        b = tpmchip.make_binding(acc, NET, tpm.ak_public, tpm.cpub, tpm.value + 2, 0, [], stamp=tpm.proof)
        tpmchip.ready(b, trusted, stamped=True)
        self.assertEqual(places.tpm_place(b, trusted), places.DEVICE + tp.name_of(tpm.ak_public).hex())
        # a software «TPM» (any ECDSA key in the AK format) that nobody enrolled: no place, no binding
        soft = FakeTpm(start=10)
        bs = tpmchip.make_binding(acc, NET, soft.ak_public, soft.cpub, soft.value + 2, 0, [], stamp=soft.proof)
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.ready(bs, trusted, stamped=True)
        self.assertIsNone(places.tpm_place(bs, trusted))
        # the real TPM's stamp (quote) copied onto a binding of another account: the stamp is bound to the text
        b2 = tpmchip.make_binding(other, NET, tpm.ak_public, tpm.cpub, b["v0"], 0, [])
        b2["stamp"] = b["stamp"]
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.ready(b2, trusted, stamped=True)
        # and onto the same account with another counter value
        b3 = tpmchip.make_binding(acc, NET, tpm.ak_public, tpm.cpub, b["v0"] + 5, 0, [])
        b3["stamp"] = b["stamp"]
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.ready(b3, trusted, stamped=True)


# ---------------------------------------------------------------- 3 one chip, many identities
class A3OneChipManyIdentities(unittest.TestCase):
    def test_one_chip_many_accounts_is_one_place_one_participant_one_vote(self):
        _, roots, _, root, _ = record(SigningKey())
        chip = make_chain.last_mid
        book = attest.Book(NET, None, roots)
        accs = []
        for i in range(20):   # 20 accounts, re-installs, profiles of the app on one chip
            a = SigningKey()
            ch, _, _, _ = make_chain(attest.challenge(NET, a.id), root=root, mid=chip, digest=bytes([i]) * 32)
            self.assertTrue(book.take(attest.sign_record(a, NET, b64(ch), 1000 + i)))
            accs.append(a)
        # the book keeps at most PLACE_MAX records of one chip (audit dc24), the newest; every kept one is the same place
        self.assertLessEqual(len(book.recs), attest.PLACE_MAX)
        accs = [a for a in accs if book.place_of(a.id)]
        self.assertEqual(len(accs), attest.PLACE_MAX)
        self.assertEqual(len({book.place_of(a.id) for a in accs}), 1)
        other = SigningKey()
        ch, _, _, _ = make_chain(attest.challenge(NET, other.id), root=root)
        self.assertTrue(book.take(attest.sign_record(other, NET, b64(ch), 1000)))
        ids = [a.id for a in accs] + [other.id]
        part = lottery.taking_part(secrets.token_bytes(32), S, ids, book.place_of)
        self.assertEqual(len(part), 2)
        com = roundsmod.PlaceCommittee(NET, 0, {a: book.place_of(a) for a in ids})
        self.assertEqual(com.total, 2)
        self.assertEqual(com.weight([a.id for a in accs]), 1, "the accounts of one chip are one vote")
        # the relay pot: 20 accounts of one chip vs one honest chip, many tickets: about half each, not 20/21
        seed = secrets.token_bytes(32)
        tickets = [(SigningKey().id, 1, 300 * lottery.MIN_LOT) for _ in range(200)]
        rr = lottery.derive(NET, S, seed, ids, tickets, book.place_of, {}, True)
        mine = sum(q["amount"] for q in rr if q["to"] in {a.id for a in accs})
        theirs = sum(q["amount"] for q in rr if q["to"] == other.id)
        self.assertLess(mine, 1.5 * theirs)

    def test_same_tpm_under_two_accounts_is_one_place(self):
        tpm = FakeTpm(start=10)
        trusted = {tp.name_of(tpm.ak_public).hex(): {}}
        a, b = SigningKey(), SigningKey()
        ba = tpmchip.make_binding(a, NET, tpm.ak_public, tpm.cpub, tpm.value + 2, 0, [], stamp=tpm.proof)
        bb = tpmchip.make_binding(b, NET, tpm.ak_public, tpm.cpub, tpm.value + 2, 0, [], stamp=tpm.proof)
        place_of = places.device_place_of(NET, {a.id: tpmchip.ready(ba, trusted), b.id: tpmchip.ready(bb, trusted)}, trusted)
        self.assertEqual(place_of(a.id), place_of(b.id))
        self.assertEqual(len(lottery.taking_part(secrets.token_bytes(32), S, [a.id, b.id], place_of)), 1)

    def test_many_accounts_of_one_chip_hold_one_proposer_time(self):
        """G3: the proposer time was drawn per account, so one chip with 200 accounts was the first proposer of nearly
        every round (and the first proposer decides the body the others verify). Now it is drawn per place."""
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        sybil = [SigningKey().id for _ in range(200)]
        honest = [SigningKey().id for _ in range(9)]
        pl = dict({a: "L:attacker" for a in sybil}, **{a: f"L:h{i}" for i, a in enumerate(honest)})
        R.place_of = pl.get
        first = 0
        for s in range(40):
            t = {a: R.proposer_at(s, a) for a in sybil + honest}
            if min(t, key=t.get) in set(sybil):
                first += 1
        self.assertLess(first, 15, f"the chip with 200 accounts proposed first in {first} of 40 rounds (fair: 4)")
        self.assertEqual(len({R.proposer_at(7, a) for a in sybil}), 1)


# ---------------------------------------------------------------- 4 copied chains, re-used chip signatures
class A4CopiedChains(unittest.TestCase):
    def setUp(self):
        self.g = genesis()
        self.net = self.g["network"]
        self.phone = SigningKey()
        r, roots, self.leaf_key, _, _ = record(self.phone, net=self.net)
        self.book = attest.Book(self.net, None, roots)
        self.assertTrue(self.book.take(r))

    def rounds(self):
        R = roundsmod.Rounds(FakeNode(self.g))
        R.place_of, R.chip_key_of = self.book.place_of, self.book.chip_key
        return R

    def test_copied_chain_without_the_chip_key_holds_no_place_in_the_round(self):
        """Whoever copies the phone's record (and even its account key) but has no chip key cannot sign the beacon."""
        stranger = ec.generate_private_key(ec.SECP256R1())
        R = self.rounds()
        beacons(R, [self.phone], S + 1, chip_sign=lambda a, t: base64.b64encode(stranger.sign(t, ec.ECDSA(hashes.SHA256()))).decode())
        self.assertEqual(R.closing(S + 1), [])
        R = self.rounds()
        beacons(R, [self.phone], S + 1, chip_sign=lambda a, t: chip_signer(self.leaf_key)(t))
        self.assertEqual(R.closing(S + 1), [self.phone.id])

    def test_chip_signature_of_another_round_or_network_does_not_count(self):
        sign = chip_signer(self.leaf_key)
        nonce = secrets.token_bytes(32)
        # signatures made for round S (an old round) put on the messages of round S+1
        old_c = lottery.commit(self.phone, self.net, S, nonce)
        old_v = lottery.reveal(self.phone, self.net, S, nonce)
        c = lottery.commit(self.phone, self.net, S + 1, nonce)
        v = lottery.reveal(self.phone, self.net, S + 1, nonce)
        c["chip"], v["chip"] = sign(lottery.commit_text(old_c)), sign(lottery.reveal_text(old_v))
        R = self.rounds()
        R._take(c, S)
        R._take(v, S + 1)
        self.assertEqual(R.closing(S + 1), [])
        # signatures made for another network on the same round
        oc = lottery.commit(self.phone, "other-net", S + 1, nonce)
        ov = lottery.reveal(self.phone, "other-net", S + 1, nonce)
        c2 = lottery.commit(self.phone, self.net, S + 1, nonce)
        v2 = lottery.reveal(self.phone, self.net, S + 1, nonce)
        c2["chip"], v2["chip"] = sign(lottery.commit_text(oc)), sign(lottery.reveal_text(ov))
        R = self.rounds()
        R._take(c2, S)
        R._take(v2, S + 1)
        self.assertEqual(R.closing(S + 1), [])
        # the commitment signed, the reveal not: no place
        c3 = lottery.commit(self.phone, self.net, S + 1, nonce)
        v3 = lottery.reveal(self.phone, self.net, S + 1, nonce)
        c3["chip"] = sign(lottery.commit_text(c3))
        v3["chip"] = c3["chip"]
        R = self.rounds()
        R._take(c3, S)
        R._take(v3, S + 1)
        self.assertEqual(R.closing(S + 1), [])


# ---------------------------------------------------------------- 5 Sybil
class A5Sybil(unittest.TestCase):
    def test_thousand_keys_without_chip_get_zero_one_chip_one_place(self):
        chip = SigningKey().id
        sybil = [SigningKey().id for _ in range(1000)]
        pl = {chip: "L:chip"}.get
        seed = secrets.token_bytes(32)
        self.assertEqual(lottery.taking_part(seed, S, sybil + [chip], pl), [chip])
        tickets = [(a, 1, lottery.MIN_LOT) for a in sybil[:300]]   # the Sybil keys even pay wage tickets
        rr = lottery.derive(NET, S, seed, sybil + [chip], tickets, pl, {a: 0 for a in sybil}, True)
        self.assertEqual({q["to"] for q in rr}, {chip})
        self.assertEqual(lottery.derive(NET, S, seed, sybil, tickets, pl, {}, True), [])


# ---------------------------------------------------------------- 6 receipts, tickets, the proposer's body
class A6Receipts(unittest.TestCase):
    def setUp(self):
        self.g = genesis()
        self.net = self.g["network"]
        self.n = FakeNode(self.g)
        self.led = self.n.ledger

    def test_forged_changed_or_repeated_ticket(self):
        payer = SigningKey()
        fund(self.led, payer.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(payer, self.net, S, 1, lottery.MIN_LOT)
        forged = dict(ticket(SigningKey(), self.net, S, 1, lottery.MIN_LOT), **{"from": payer.id})   # signed by another key
        self.assertEqual(self.led.absorb_list([forged])["new"], 0)
        more = dict(q, amount=q["amount"] * 1000)                                # amount changed after signing
        self.assertEqual(self.led.absorb_list([more])["new"], 0)
        self.assertEqual(self.led.absorb_list([q])["new"], 1)
        self.assertEqual(self.led.absorb_list([q, q])["new"], 0, "the same ticket twice")
        other_round = dict(q, reference=lottery.route_reference(S + 1))          # moved to another round
        self.assertEqual(self.led.absorb_list([other_round])["new"], 0)
        recs = self.led.entries()
        self.assertEqual(lottery.ticket_tuples(recs, S), [(payer.id, 1, lottery.MIN_LOT)])
        self.assertEqual(lottery.ticket_tuples(recs, S + 1), [])
        # one ticket pays one round: rounds before and after see nothing
        self.assertEqual(lottery.ticket_tuples(recs, S - 1), [])

    def test_relay_receipt_with_a_forged_payer_is_refused(self):
        relay, payer = SigningKey(), SigningKey()
        fund(self.led, payer.id, 10 ** 6 * units.UNITS_PER_BYTE)
        fake = balance.sign_receipt(SigningKey(), self.net, relay.id, 5 * lottery.MIN_LOT, 1, lottery.relay_reference(S, "ab"))
        fake["from"] = payer.id
        self.assertEqual(self.led.absorb_list([fake])["new"], 0)

    def test_late_ticket_in_own_settlement_does_not_count(self):
        R = roundsmod.Rounds(self.n)
        late = SigningKey()
        fund(self.led, late.id, 10 ** 9 * units.UNITS_PER_BYTE)
        R.now = lambda t=None: S + 1
        q = ticket(late, self.net, S, 1, 10 ** 8)
        self.led.absorb_list([q])
        R.park([q])
        self.assertFalse(R.in_time(S)(q))
        self.assertEqual(lottery.ticket_tuples(self.led.entries(), S, R.in_time(S)), [])

    def test_late_ticket_carried_by_the_proposer_gets_no_vote(self):
        """G2 (K1 bypass): the proposer waits for seed_{s+1}, grinds an account whose three drawn relays are its own
        places, pays a huge ticket for round s and carries it in its body and in the ask. Before, the confirmer
        absorbed it in catch_up and voted (only «known here» was checked)."""
        g, nodes, Rs, pl = place_net(6)
        for R in Rs:
            R.settle(S)
        P = Rs[0]
        body = dict(P.open[S])
        seed_close = bytes.fromhex(body["seed"])
        own = {nodes[i].account.id for i in range(3)}
        while True:
            a = SigningKey()
            drawn = lottery.route(seed_close, f"{a.id}:1", body["relays"], lottery.HOPS, pl.get, True)
            if all(x in own for x in drawn):
                break
        big = 10 ** 12 * units.UNITS_PER_BYTE
        for x in nodes:
            fund(x.ledger, a.id, big)
        q = ticket(a, g["network"], S, 1, big)
        P.k.ledger.absorb_list([q])
        body["tickets"] = [[a.id, 1, big]]
        votes = ask_all(P, Rs, body, tickets=[q])
        self.assertEqual(votes, [], "honest places voted for a body with a ticket they heard after the seed")
        self.assertIn("in time", Rs[1].incompatible(S, body))

    def test_body_without_the_voters_own_reveal_gets_no_vote(self):
        """G1: the attacker's body names only its own reveal (it «missed» the others): 100 % of the round for one chip.
        Before, every honest place verified it (its revealers were known, the seed matched) and signed it."""
        g, nodes, Rs, pl = place_net(4, views=lambda p: [p[:1], p, p, p])
        for R in Rs:
            R.settle(S)
        A = Rs[0]
        body = A.open[S]
        self.assertEqual(body["relays"], [nodes[0].account.id])
        votes = ask_all(A, Rs, body)
        # the honest places sign no body that leaves them out; and since task 0242 (0.179) the attacker, who knows only
        # its own place, cannot even vote alone: its committee is `lone` (threshold two places), no polka of one
        self.assertEqual([v["notary"] for v in votes], [], "nobody signs a body that leaves the honest places out")
        self.assertTrue(A.round_committee(S, body).lone)
        self.assertIn("own reveal", Rs[1].incompatible(S, body))
        # the honest body still certifies (the three honest places are at least two thirds of four)
        P = Rs[1]
        votes = ask_all(P, Rs[1:], P.open[S])
        cert = cert_of(P, P.open[S], votes)
        self.assertIsNotNone(cert)
        self.assertTrue(Rs[2].take_round_cert(P.seal(cert)))

    def test_a_proposer_that_missed_one_reveal_still_certifies(self):
        """Liveness after G1: a proposer that honestly missed one reveal (the Phone B of 16.12.) still gets more than 2/3:
        only the left-out place refuses."""
        g, nodes, Rs, pl = place_net(4, views=lambda p: [p[:3], p, p, p])
        for R in Rs:
            R.settle(S)
        P = Rs[0]
        body = P.open[S]
        votes = ask_all(P, Rs, body)
        self.assertEqual(len(votes), 3)
        cert = cert_of(P, body, votes)
        self.assertIsNotNone(cert)
        for R in Rs[1:]:
            self.assertTrue(R.take_round_cert(P.seal(cert)))

    @unittest.expectedFailure
    def test_proposer_may_not_leave_out_tickets_heard_in_time(self):
        """OPEN, concept question for the owner (task 4de8): a proposer may leave out wage tickets that every confirmer
        heard in time; selectively too (pay many small tickets in time, keep after the seed only those drawn onto its
        own places). A fix needs a rule on which tickets a body must hold (e.g. a confirmer refuses a body that leaves
        out a ticket it heard in time, at the price of rounds staying open when views of tickets differ)."""
        g, nodes, Rs, pl = place_net(4)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, 10 * lottery.MIN_LOT)
        for R in Rs:
            R.now = lambda t=None: S
            R.k.ledger.absorb_list([q])
            R.park([q])
            R.now = lambda t=None: S + 2
            R.settle(S)
        P = Rs[0]
        body = dict(P.open[S], tickets=[])
        self.assertEqual(len(P.open[S]["tickets"]), 1)
        votes = ask_all(P, Rs, body)
        self.assertEqual(votes, [], "the places signed a body without the ticket they all heard in time")


# ---------------------------------------------------------------- 7 relaying to oneself
class A7SelfRelay(unittest.TestCase):
    def test_paying_the_own_relay_directly_earns_no_round_reward(self):
        """Fees paid directly to a relay (reference relay:<r>:<nonce>, the sender chose it) are only the fee: no wage
        weight, no route payout, whoever owns both ends (own account, own devices, a circle)."""
        me, relay = SigningKey(), SigningKey()
        recs = [balance.sign_receipt(me, NET, relay.id, 10 ** 6, i, lottery.relay_reference(S, secrets.token_hex(8)))
                for i in range(1, 50)]
        self.assertEqual(lottery.ticket_tuples(recs, S), [])
        seed = secrets.token_bytes(32)
        pl = {relay.id: "L:mine", me.id: "L:mine"}.get
        rr = lottery.derive(NET, S, seed, [relay.id], [], pl, {}, True, place_lot=True)
        self.assertEqual([q["chip"]["role"] for q in rr], ["relay"], "only the free place lot of its own place (0.89)")
        self.assertEqual(rr[0]["chip"]["lots"], lottery.PLACE_LOT, "no wage weight from the self-paid fees")

    def test_circle_wage_tickets_bring_back_the_fair_share_only(self):
        """The owner of 2 of 10 places pays wage tickets himself: the draw sends them to all places alike, so he gets
        back about 20 % of his own money and about 20 % of the relay weight, never more (a loss of 80 %)."""
        mine = [SigningKey().id for _ in range(2)]
        others = [SigningKey().id for _ in range(8)]
        relays = mine + others
        pl = {a: f"L:{a[:8]}" for a in relays}.get
        seed = secrets.token_bytes(32)
        payer = mine[0]
        tickets = [(payer, i, 10 ** 6) for i in range(1, 400)]
        pay = lottery.payouts_of(tickets, seed, relays, pl, True)
        back = sum(a // h for to, a, h in pay if to in mine)
        paid = sum(a for _, _, a in tickets)
        self.assertLess(back / paid, 0.3)
        w = lottery.wage_weights(pay)
        self.assertLess(sum(w.get(a, 0) for a in mine) / sum(w.values()), 0.3)


if __name__ == "__main__":
    unittest.main()
