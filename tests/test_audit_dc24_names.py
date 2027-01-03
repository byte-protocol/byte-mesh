"""Audit dc24 (25.12.2026): names, name price and the attestation book, the findings pinned as tests.

1. A chained claim/renewal that embeds a self-signed «fee» receipt is refused (check «fee», no vote, no bundle): the
   confirmed form pays only with its certificate; a confirmer who sees a reveal cannot take the name with such a record.
2. A record dated in the future gets no vote and no bundle; a certified record counts from its certificate at the latest.
3. The daily relay wage behind the name price survives a checkpoint (Ledger.rule_day): the price is the same before and
   after `adopt_checkpoint`, known, and the same after a save/load of the ledger state.
4. The attestation book is bounded: at most attest.PLACE_MAX records per place, records without a place only in memory.
5. set/transfer records are kept only from the owner of a claimed name.
6. A string «t» for a known account does not raise in Book.take.
7. The skeleton applies single characters before digraphs: «c1oud» = «cloud», «vvorld» = «w0rld».
8. Every certificate above the leaf of an attestation chain must be a CA.

python -I -X utf8 -m unittest discover -s tests -t . -p test_audit_dc24_names.py
"""
import datetime
import json
import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from mesh import attest, fairnet, nameprice, names, notary, reward  # noqa: E402
from mesh.balance import Ledger, commitment as rcommit, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_attest import b64, key_description, make_chain  # noqa: E402
from tests.test_names_confirm import E, NET, WAGE, World  # noqa: E402


class ChainedRecordsPayOnlyWithTheCertificate(unittest.TestCase):
    """Finding 1 (critical)."""

    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.mallory = SigningKey(), SigningKey()

    def test_embedded_fee_in_a_chained_claim_is_refused_everywhere(self):
        q = sign_receipt(self.mallory, NET, names.FEE_TO, 10 ** 9, 1, reference="namefee:none")   # self-signed, no ledger
        r = self.w.record(self.mallory, "claim", "market", "", fee=q)
        self.assertTrue(names.needs_fee(r), "a chained record owes the fee whatever it carries")
        self.assertTrue(names.needs_commit(r), "and a paid chained claim needs a commit")
        self.assertEqual(self.cs[0].check(r, check_ledger=False), "fee")
        self.assertEqual(self.cs[0].add(r), "invalid:fee")
        com = self.w.committee(self.w.epoch())
        for k, st in zip(self.w.conf, self.cs):
            self.assertIsNone(st.vote_for(r, k, com, self.w.epoch()), "no confirmer votes")
        self.assertIsNone(self.w.certify(self.cs, r))
        fake = {"record": r, "cert": {"epoch": self.w.epoch(), "votes": []}}
        for st in self.cs:
            self.assertFalse(st.add_bundle(fake))
            self.assertEqual(st.state("market")["status"], "free")
            self.assertEqual(st.recs.get("market"), None, "nothing stored")
        # the same for a chained renewal
        rn = self.w.record(self.mallory, "renew", "market", "ab" * 12, fee=q)
        self.assertEqual(self.cs[0].check(rn, check_ledger=False), "fee")
        # the older, unchained form still carries its receipt (tests.test_names, tests.test_names_fee_older)
        old = names.sign_record(self.mallory, "claim", "market", fee=q, t=int(self.w.clk[0]))
        self.assertFalse(names.chained(old))
        self.assertFalse(names.needs_fee(old))

    def test_a_confirmer_cannot_front_run_an_honest_reveal_with_an_embedded_fee(self):
        h, salt = self.w.commit(self.alice, "market", self.cs)
        r_alice = self.w.record(self.alice, "claim", "market", "", commit=h, salt=salt)
        mallory = self.w.conf[0]   # a confirmer: sees the name in the vote request
        q = sign_receipt(mallory, NET, names.FEE_TO, self.cs[0].price_now("market")["price"], 1,
                         reference=names.FEE_REF + "x" * 24)
        r_m = self.w.record(mallory, "claim", "market", "", fee=q)
        self.assertIsNone(self.w.certify(self.cs, r_m), "the chained claim with an embedded fee gets no vote")
        b = self.w.certify(self.cs, r_alice)
        self.assertIsNotNone(b, "Alice's honest reveal is certified")
        full = self.w.fee(self.alice, r_alice, b, self.cs)
        self.assertIsNotNone(full)
        for st in self.cs:
            st.add_bundle(full)
        self.assertEqual(self.cs[1].state("market")["owner"], self.alice.id)
        self.assertEqual(full["fee"]["amount"], nameprice.of_wage(WAGE, "owner"), "the fee went into the pot with the certificate")


class FutureDatedRecords(unittest.TestCase):
    """Finding 2 (high)."""

    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.bob = SigningKey(), SigningKey()

    def test_future_dated_claim_gets_no_vote_and_no_bundle(self):
        h, salt = self.w.commit(self.alice, "zukunft", self.cs)   # moves the clock one epoch on
        ahead = int(self.w.clk[0]) + names.WINDOW + 1
        r = self.w.record(self.alice, "claim", "zukunft", "", commit=h, salt=salt, t=ahead)
        self.assertIsNone(self.w.certify(self.cs, r))
        for st in self.cs:
            self.assertNotIn(names.rec_id(r), st.recs.get("zukunft", {}), "a confirmer stores nothing of it")
            self.assertFalse(st.add_bundle({"record": r, "cert": {"epoch": self.w.epoch(), "votes": []}}))
        free = names.free_names(self.alice.id)[0]
        rf = self.w.record(self.alice, "claim", free, "", t=ahead)
        self.assertIsNone(self.w.certify(self.cs, rf), "a free name from the future neither")
        # the slot was never locked: Bob's honest claim of the same name passes now
        r2 = self.w.paid_claim(self.bob, "zukunft", self.cs)
        self.assertIsNotNone(self.w.certify(self.cs, r2))

    def test_a_certified_record_counts_from_its_certificate_at_the_latest(self):
        """A record with a date ahead of its certificate (slipped in before this fix, or within the tolerance): its year
        starts at the end of the certificate's epoch, never at its own date."""
        st = self.w.store()
        e = self.w.epoch()
        r = self.w.record(self.alice, "claim", "voraus", "", commit="00" * 32, salt="11" * 16, t=int(self.w.clk[0]) + 10 * names.DAY)
        cert = {"epoch": e, "votes": []}
        q = sign_receipt(self.alice, NET, names.FEE_TO, st.fee_due(r, {"cert": cert}), 1, reference=names.FEE_REF + names.rec_id(r))
        com = self.w.committee(e)
        fc = notary.make_cert(q, "receipt", [notary.sign_vote(k, NET, e, receipt_id(q), rcommit(q)) for k in self.w.conf], com)
        self.assertIsNotNone(fc)
        st.certs["voraus"] = {names.rec_id(r): {"record": r, "cert": cert, "fee": q, "fee_cert": fc}}
        s = st.state("voraus")
        self.assertEqual((s["status"], s["owner"], s["confirmed"]), ("active", self.alice.id, True))
        self.assertEqual(s["since"], (e + 1) * E, "from the end of the certificate's epoch")
        self.assertEqual(s["expires"], (e + 1) * E + names.YEAR, "one year after the certificate, not after the date")
        self.assertLess(s["expires"], r["t"] + names.YEAR)


class RelayWageSurvivesCheckpoints(unittest.TestCase):
    """Finding 3 (high, verified with a real Ledger): before this fix the price doubled to the whole pot (known False,
    0 places) once the first checkpoint of the next day pruned the day's rule receipts."""

    def setUp(self):
        self.g = fairnet.make("Audit dc24", seed=None)
        self.led = Ledger(self.g, SigningKey(), bindings={})
        self.a, self.b = SigningKey(), SigningKey()
        for r in range(0, nameprice.DAY_ROUNDS):   # day 0: two places, role relay
            self.led.record_rule(reward.rule_receipts(self.led.network, r, {self.a.id: 1, self.b.id: 1}, "ab" * 32))
        self.r_now = nameprice.DAY_ROUNDS + 56   # window = (0, DAY_ROUNDS): the first complete day (200 at 144 rounds a day)

    def price(self, led):
        fake = types.SimpleNamespace(ledger=led)
        return nameprice.price("daniel", self.r_now, lambda r0, r1: Node._relay_wage(fake, r0, r1))

    def checkpoint(self, led):
        start, rs = self.g["start"], fairnet.round_s(self.g)
        epoch = (start + (nameprice.DAY_ROUNDS + 2) * rs + 2 * rs + 31) // notary.EPOCH_S + 1
        self.assertGreaterEqual(led.rule_round_bound(epoch), nameprice.DAY_ROUNDS - 1, "the whole day is settled")
        led.clock = lambda: epoch * notary.EPOCH_S
        self.assertTrue(led.adopt_checkpoint({"checkpoint": led.checkpoint_body(epoch)}, trusted=True))
        self.assertEqual(sum(1 for q in led.redeemed.values() if reward.is_rule(q)), 0, "every rule receipt of the day is pruned")

    def test_price_is_the_same_before_and_after_the_checkpoint(self):
        self.assertEqual(nameprice.window(self.r_now), (0, nameprice.DAY_ROUNDS))
        before = self.price(self.led)
        self.assertEqual((before["known"], before["places"]), (True, 2))
        self.assertEqual(before["wage"], sum(reward.pots(r)[0] // 2 for r in range(nameprice.DAY_ROUNDS)), "half the relay pot a round, for a day")
        self.assertEqual(before["price"], nameprice.of_wage(before["wage"], "owner"))
        self.checkpoint(self.led)
        after = self.price(self.led)
        self.assertEqual(after, before)
        self.assertTrue(after["known"])

    def test_the_wage_table_is_saved_with_the_ledger_state(self):
        self.checkpoint(self.led)
        st = json.loads(json.dumps(self.led.state()))   # through the file
        led2 = Ledger(self.g, SigningKey(), state=st, bindings={})
        self.assertEqual(led2.rule_day, self.led.rule_day)
        self.assertEqual(self.price(led2), self.price(self.led))
        self.assertEqual(len(self.led.rule_day), nameprice.DAY_ROUNDS)
        # a receipt recorded twice (a checkpoint rebuilds the list) counts once; the table holds three days at most
        for r in range(self.led.rule_pruned_round() + 1, 4 * nameprice.DAY_ROUNDS + 5):
            self.led.record_rule(reward.rule_receipts(self.led.network, r, {self.a.id: 1}, "ab" * 32))
        self.assertLessEqual(len(self.led.rule_day), 3 * nameprice.DAY_ROUNDS)
        self.assertNotIn(0, self.led.rule_day)
        self.assertEqual(Node._relay_wage(types.SimpleNamespace(ledger=self.led), 300, 302),
                         (reward.pots(300)[0] + reward.pots(301)[0], 1, 2))


class AttestationBookIsBounded(unittest.TestCase):
    """Findings 4 and 6."""

    def test_a_thousand_accounts_of_one_chip_keep_at_most_place_max_records(self):
        acc0 = SigningKey()
        chain0, roots, _, root = make_chain(attest.challenge(NET, acc0.id))
        chip = make_chain.last_mid
        d = tempfile.mkdtemp()
        path = os.path.join(d, "attest.json")
        book = attest.Book(NET, path, roots)
        self.assertTrue(book.take(attest.sign_record(acc0, NET, b64(chain0), 1000)))
        place = book.place_of(acc0.id)
        kept = [acc0.id]
        for i in range(1, 1000):
            a = SigningKey()
            ch, _, _, _ = make_chain(attest.challenge(NET, a.id), root=root, mid=chip, digest=i.to_bytes(32, "big"))
            self.assertTrue(book.take(attest.sign_record(a, NET, b64(ch), 1000 + i), save=(i % 100 == 0)))
            kept.append(a.id)
        self.assertLessEqual(len(book.recs), attest.PLACE_MAX)
        self.assertEqual(sorted(book.recs), sorted(kept[-attest.PLACE_MAX:]), "the newest by t")
        for a in book.recs:
            self.assertEqual(book.place_of(a), place)
        self.assertIsNone(book.place_of(acc0.id), "an evicted account has no place here any more")
        book._save()
        with open(path, encoding="utf-8") as f:
            self.assertLessEqual(len(json.load(f)["recs"]), attest.PLACE_MAX)
        # an older record than everything the full place holds is refused
        a = SigningKey()
        ch, _, _, _ = make_chain(attest.challenge(NET, a.id), root=root, mid=chip)
        self.assertFalse(book.take(attest.sign_record(a, NET, b64(ch), 5)))
        # another chip is another place with its own PLACE_MAX
        other = SigningKey()
        ch, _, _, _ = make_chain(attest.challenge(NET, other.id), root=root)
        self.assertTrue(book.take(attest.sign_record(other, NET, b64(ch), 1)))
        self.assertEqual(len(book.recs), attest.PLACE_MAX + 1)

    def test_records_without_a_place_stay_in_memory_only(self):
        acc = SigningKey()
        chain, roots, _, root = make_chain(attest.challenge(NET, acc.id))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "attest.json")
        book = attest.Book(NET, path, roots)
        self.assertTrue(book.take(attest.sign_record(acc, NET, b64(chain), 10)))
        unlocked = SigningKey()
        ch, _, _, _ = make_chain(attest.challenge(NET, unlocked.id), root=root, locked=False, boot=2)
        self.assertTrue(book.take(attest.sign_record(unlocked, NET, b64(ch), 10)))
        self.assertTrue(book.state(unlocked.id)["have"], "the node knows it (the app shows why there is no place)")
        self.assertEqual([r["account"] for r in book.records()], [acc.id], "not gossiped")
        with open(path, encoding="utf-8") as f:
            self.assertEqual([r["account"] for r in json.load(f)["recs"]], [acc.id], "not saved")
        for i in range(attest.NOPLACE_MAX + 10):
            u = SigningKey()
            ch, _, _, _ = make_chain(attest.challenge(NET, u.id), root=root, locked=False, boot=2)
            self.assertTrue(book.take(attest.sign_record(u, NET, b64(ch), 20 + i)))
        self.assertEqual(sum(1 for c in book.checked.values() if not c.get("own_place")), attest.NOPLACE_MAX)
        self.assertEqual(book.place_of(acc.id) is not None, True, "the placed record is untouched")

    def test_a_string_t_for_a_known_account_does_not_raise(self):
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id))
        book = attest.Book(NET, None, roots)
        r = attest.sign_record(acc, NET, b64(chain), 10)
        self.assertTrue(book.take(r))
        self.assertFalse(book.take(dict(r, t="2000")))
        self.assertFalse(book.take({"account": acc.id, "t": "x"}))
        self.assertFalse(book.take({"account": ["a"], "t": 5}))
        self.assertEqual(book.records(), [r])


class SetAndTransferNeedAnOwner(unittest.TestCase):
    """Finding 5 (medium)."""

    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.bob, self.eve = SigningKey(), SigningKey(), SigningKey()
        self.ent = lambda v: {"": [{"kind": "node", "value": v * 32}]}

    def test_a_stranger_fills_no_unclaimed_name(self):
        st = self.w.store()
        for i in range(5):
            r = self.w.record(self.eve, "set", f"leer-{i}", "", seq=i, entries=self.ent("11"))
            self.assertEqual(st.add(r), "invalid:owner")
            t = self.w.record(self.eve, "transfer", f"leer-{i}", "", to=self.bob.id)
            self.assertEqual(st.add(t), "invalid:owner")
        self.assertEqual(st.recs, {}, "nothing stored")
        self.assertEqual(st.all_records(), [])

    def test_only_the_owner_of_a_claimed_name_sets_and_transfers(self):
        st = self.w.store()
        r = self.w.paid_claim(self.alice, "laden", self.cs)
        self.assertEqual(st.add(r), "new")   # provisional on this device
        self.assertEqual(st.add(self.w.record(self.eve, "set", "laden", names.rec_id(r), seq=0, entries=self.ent("66"))), "invalid:owner")
        s1 = self.w.record(self.alice, "set", "laden", names.rec_id(r), seq=0, entries=self.ent("11"))
        self.assertEqual(st.add(s1), "new", "the provisional owner may set")
        self.assertEqual(st.state("laden")["entries"][""][0]["value"], "11" * 32)
        self.w.clk[0] += 1
        tr = self.w.record(self.alice, "transfer", "laden", names.rec_id(s1), to=self.bob.id)
        self.assertEqual(st.add(tr), "new")
        self.assertEqual(st.state("laden")["owner"], self.bob.id)
        self.w.clk[0] += 1
        self.assertEqual(st.add(self.w.record(self.alice, "set", "laden", names.rec_id(tr), seq=5, entries=self.ent("22"))), "invalid:owner",
                         "the old owner has no say any more")
        self.assertEqual(st.add(self.w.record(self.bob, "set", "laden", names.rec_id(tr), seq=0, entries=self.ent("33"))), "new")
        self.assertEqual(st.state("laden")["entries"][""][0]["value"], "33" * 32)

    def test_free_name_and_certified_bundles_keep_working(self):
        st = self.w.store()
        free = names.free_names(self.alice.id)[0]
        r = self.w.record(self.alice, "claim", free, "")
        self.assertEqual(st.add(r), "new")
        self.assertEqual(st.add(self.w.record(self.alice, "set", free, names.rec_id(r), seq=0,
                                              entries={"": [{"kind": "wallet", "value": self.alice.id}]})), "new")
        # a certified set reaches a cache before the claim it follows: taken (its confirmers checked the owner)
        rc = self.w.paid_claim(self.alice, "blog", self.cs)
        b = self.w.certify(self.cs, rc)
        full = self.w.fee(self.alice, rc, b, self.cs)
        for s in self.cs:
            s.add_bundle(full)
        rs = self.w.record(self.alice, "set", "blog", names.rec_id(rc), seq=0, entries=self.ent("ab"))
        bs = self.w.certify(self.cs, rs)
        self.assertIsNotNone(bs)
        cache = self.w.store()
        self.assertTrue(cache.add_bundle(bs))
        self.assertTrue(cache.add_bundle(full))
        self.assertEqual(cache.state("blog")["entries"][""][0]["value"], "ab" * 32)
        # the confirmers still refuse a stranger's set (vote_for checks the certified owner)
        theft = self.w.record(self.eve, "set", "blog", names.rec_id(rs), seq=1, entries=self.ent("66"))
        self.assertIsNone(self.w.certify(self.cs, theft))


class SkeletonOrder(unittest.TestCase):
    """Finding 7 (low)."""

    def test_single_characters_before_digraphs(self):
        self.assertTrue(names.same_word("cloud", "c1oud"))
        self.assertTrue(names.same_word("vvorld", "w0rld"))
        self.assertTrue(names.same_word("@cloud", "cl0ud"))
        self.assertEqual(names.skeleton("c1oud"), names.skeleton("cloud"))
        self.assertEqual(names.skeleton("rnodern"), names.skeleton("modern"))
        self.assertEqual(names.skeleton("he1lo"), names.skeleton("hello"))
        self.assertFalse(names.same_word("cloud", "clouds"))
        w = World()
        st = w.store()
        st.add(w.record(SigningKey(), "claim", "cloud", "", commit="00" * 32, salt="11" * 16))
        self.assertIn("Too similar", st.can_claim("c1oud", SigningKey().id))
        self.assertTrue(names.free_like(names.free_names(SigningKey().id)[0]), "the free form still reads as free")


class IntermediatesMustBeCAs(unittest.TestCase):
    """Finding 8 (low)."""

    def test_a_chain_with_a_non_ca_intermediate_is_refused(self):
        acc = SigningKey()
        chain, roots, _, (root_cert, root_key) = make_chain(attest.challenge(NET, acc.id))
        self.assertEqual(len(attest.verify_chain(chain, roots)), 3, "the test chain's intermediate is a CA")
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        mid_key = ec.generate_private_key(ec.SECP256R1())
        mid_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Not a CA")])
        mid = (x509.CertificateBuilder().subject_name(mid_name).issuer_name(root_cert.subject).public_key(mid_key.public_key())
               .serial_number(7).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
               .sign(root_key, hashes.SHA256()))   # no BasicConstraints at all
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Key")]))
                .issuer_name(mid_name).public_key(leaf_key.public_key()).serial_number(8)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(attest.OID_ATTESTATION),
                                                          key_description(attest.challenge(NET, acc.id))), critical=False)
                .sign(mid_key, hashes.SHA256()))
        bad = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, mid, root_cert)]
        with self.assertRaises(attest.Bad) as cm:
            attest.verify_chain(bad, roots)
        self.assertIn("not a CA", str(cm.exception))
        c = attest.check_record(attest.sign_record(acc, NET, b64(bad), 1), NET, roots)
        self.assertFalse(c["ok"])
        # an explicit cA FALSE is refused as well
        mid2 = (x509.CertificateBuilder().subject_name(mid_name).issuer_name(root_cert.subject).public_key(mid_key.public_key())
                .serial_number(9).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(root_key, hashes.SHA256()))
        with self.assertRaises(attest.Bad):
            attest.verify_chain([bad[0], mid2.public_bytes(serialization.Encoding.DER), bad[2]], roots)


if __name__ == "__main__":
    unittest.main()
