"""Confirmed names (owner 14.12.2026, task e220): name records are certified by the confirmers with a stake like online
payments (mesh/names.py chain + slots, mesh/notary.py votes).

Unit level, no sockets (the real nodes are in test_names_confirm_nodes.py):
- Split network: the same name claimed in two parts; the certified claim wins after the merge, the provisional one is
  «lost» and paid nothing (no fee receipt exists).
- A certified name works offline from the cache (a fresh store with only the bundle resolves it, confirmed).
- A provisional record is shown as such (confirmed False) and works on top of the certified state.
- One record per slot: a confirmer never votes for a second claim of the same slot; a reservation without fee opens the
  slot again after FEE_EPOCHS; after the fee vote it stays for good.
- Fee only with the reservation: a fee receipt without the certified reservation (or after the confirmer gave the slot to
  another record) gets no vote.
- Withholding: a newer certified set wins over the older one wherever it arrives; a stale branch never applies.
- A record that does not follow the certified head gets no vote (no fork from an old state).
- Back-dating: a provisional claim made long ago counts from its certificate on.

python -X utf8 -m unittest tests.test_names_confirm
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names, notary  # noqa: E402
from mesh.balance import commitment as rcommit, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

B = UNITS_PER_BYTE
E = notary.EPOCH_S
NET = "BYTE-names-confirm"
WAGE = B                # the test network's daily wage of one relay place: 1 BYTE, so a 6+ name costs 1 BYTE, 4-5: 30, 1-3: 365
ROUND = 10_000          # the reward round the test world stands in (far past the first day: a full reference day exists)


def wage_fn(r0, r1):
    """Reward receipts of the test world: three places, together WAGE x 3 per round-day (nameprice normalises to a day)."""
    return WAGE * 3 * (r1 - r0) // nameprice.DAY_ROUNDS, 3


class World:
    """n confirmers with equal stakes, a shared clock, any number of name stores (one per device)."""

    def __init__(self, n=3, money=1000 * B):
        self.clk = [10_000 * E + 5]
        self.conf = [SigningKey() for _ in range(n)]
        self.money = money
        self.counter = {}

    def committee(self, e):
        return notary.Committee(NET, e, {k.id: 100 * B for k in self.conf})

    def store(self, path=None):
        return names.Names(path, lambda: NET, None, clock=lambda: self.clk[0], committee_fn=self.committee,
                           cover_fn=lambda acc: self.money, wage_fn=wage_fn, round_fn=lambda t: ROUND)

    def epoch(self):
        return notary.epoch_of(self.clk[0])

    def record(self, key, op, name, prev, **kw):
        t = kw.pop("t", int(self.clk[0]))
        return names.sign_record(key, op, name, prev=prev, t=t, **kw)

    def commit(self, key, name, stores, salt=None):
        """Commit-reveal, step one: the owner's commit «#<hash>» is certified by the confirmers; then one epoch passes
        (a reveal needs a commit from an EARLIER epoch). Returns (hash, salt)."""
        salt = salt or names.new_salt()
        h = names.commit_hash(name, salt, key.id)
        c = names.sign_record(key, "commit", names.COMMIT + h, prev="", t=int(self.clk[0]))
        b = self.certify(stores, c)
        assert b is not None, "the confirmers certify a covered commit"
        for st in stores:
            st.add_bundle(b)
        self.clk[0] += E
        return h, salt

    def paid_claim(self, key, name, stores, prev="", **kw):
        """A claim of a name of one's own choice: commit certified, one epoch later the reveal (claim with commit + salt)."""
        h, salt = self.commit(key, name, stores)
        return self.record(key, "claim", name, prev, commit=h, salt=salt, **kw)

    def certify(self, stores, r, voters=None):
        """Every confirmer votes with its own store (the one in `stores`, same index); returns the bundle or None."""
        com = self.committee(self.epoch())
        votes = [st.vote_for(r, k, com, self.epoch()) for k, st in zip(voters or self.conf, stores)]
        cert = names.make_cert(r, votes, com)
        return {"record": r, "cert": cert} if cert else None

    def fee(self, owner, r, b, stores, amount=None):
        """The owner pays the fee for the certified reservation b; the confirmers vote it only through fee_vote_ok."""
        n = self.counter.get(owner.id, 1)
        self.counter[owner.id] = n + 1
        q = sign_receipt(owner, NET, names.FEE_TO, amount or stores[0].fee_due(r, b), n, reference=names.FEE_REF + names.rec_id(r))
        com = self.committee(self.epoch())
        votes = []
        for k, st in zip(self.conf, stores):
            if st.fee_vote_ok(q, b, self.epoch()):
                votes.append(notary.sign_vote(k, NET, com.epoch, receipt_id(q), rcommit(q)))
                st.fee_voted(q, b, self.epoch())
        fc = notary.make_cert(q, "receipt", votes, com)
        return dict(b, fee=q, fee_cert=fc) if fc else None


class ConfirmedNames(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]   # the confirmers' own stores
        self.alice, self.bob = SigningKey(), SigningKey()

    def claim_confirmed(self, key, name, store=None):
        r = self.w.paid_claim(key, name, self.cs)
        b = self.w.certify(self.cs, r)
        self.assertIsNotNone(b)
        full = self.w.fee(key, r, b, self.cs)
        self.assertIsNotNone(full, "fee certified")
        for st in self.cs + ([store] if store else []):
            self.assertTrue(st.add_bundle(full) or names.rec_id(r) in st.certs.get(name, {}))
        return r, full

    def test_no_total_of_certified_names(self):
        """No cap over all names (owner 15.12.2026 17:15): a store already holding more certified records than the old
        MAX_BUNDLES still takes a new certified name (every device has a free name, the 4001st device must get its own)."""
        st = self.w.store()
        for i in range(names.MAX_BUNDLES + 1):
            st.certs[f"@filler{i}"] = {f"r{i}": {}}
        self.claim_confirmed(self.alice, "@daniel", store=st)
        self.assertTrue(st.state("@daniel")["confirmed"])

    def test_split_network_certified_claim_wins_and_the_loser_paid_nothing(self):
        part_b = self.w.store()          # Bob's half of the network: no confirmer in reach
        rb = self.w.paid_claim(self.bob, "@daniel", self.cs)   # Bob's commit got through before the split
        self.assertEqual(part_b.add(rb), "new")
        sb = part_b.state("@daniel")
        self.assertEqual((sb["status"], sb["owner"], sb["confirmed"]), ("active", self.bob.id, False), "provisional in B's half")
        self.assertEqual(part_b.pending(self.bob.id)[0]["stage"], "provisional")
        self.assertNotIn("fee", rb, "a provisional claim carries no fee receipt: no money moved")
        # Alice, in the half with the confirmers, claims the same name: certified + fee
        ra, full = self.claim_confirmed(self.alice, "@daniel")
        # the halves meet: B's store hears Alice's certified record
        self.assertTrue(part_b.add_bundle(full))
        s = part_b.state("@daniel")
        self.assertEqual((s["owner"], s["confirmed"]), (self.alice.id, True))
        p = part_b.pending(self.bob.id)
        self.assertEqual([(x["name"], x["stage"]) for x in p], [("@daniel", "lost")])
        # Bob's claim can never be certified any more: the confirmers hold the slot for Alice
        self.assertIsNone(self.w.certify(self.cs, rb))
        # and Bob never paid: no receipt of Bob exists anywhere, the only fee is Alice's
        self.assertEqual(full["fee"]["from"], self.alice.id)
        self.assertNotIn(self.bob.id, self.w.counter)

    def test_certified_name_works_offline_from_the_cache(self):
        ra, full = self.claim_confirmed(self.alice, "shop")
        rs = self.w.record(self.alice, "set", "shop", names.rec_id(ra), seq=0,
                           entries={"": [{"kind": "wallet", "value": self.alice.id}]})
        bs = self.w.certify(self.cs, rs)
        for st in self.cs:
            st.add_bundle(bs)
        cache = self.w.store()     # a device that is offline now and only holds the two certified records
        self.assertTrue(cache.add_bundle(full) and cache.add_bundle(bs))
        res = cache.resolve("shop.byte")
        self.assertEqual((res["status"], res["owner"], res["confirmed"]), ("active", self.alice.id, True))
        self.assertEqual(res["targets"][0]["value"], self.alice.id)

    def test_provisional_set_on_top_of_a_certified_name(self):
        ra, full = self.claim_confirmed(self.alice, "blog")
        dev = self.w.store()
        dev.add_bundle(full)
        rs = self.w.record(self.alice, "set", "blog", names.rec_id(ra), seq=0,
                           entries={"": [{"kind": "node", "value": "ab" * 32}]})
        self.assertEqual(dev.add(rs), "new")
        s = dev.state("blog")
        self.assertEqual((s["entries"][""][0]["value"], s["confirmed"]), ("ab" * 32, False))
        self.assertEqual(dev.head("blog"), names.rec_id(rs))
        self.assertEqual(dev.head("blog", certified_only=True), names.rec_id(ra))

    def test_one_record_per_slot_and_the_reservation_expires_without_fee(self):
        r1 = self.w.paid_claim(self.alice, "kiosk", self.cs)
        r2 = self.w.paid_claim(self.bob, "kiosk", self.cs)
        b1 = self.w.certify(self.cs, r1)
        self.assertIsNotNone(b1)
        for st in self.cs:
            st.add_bundle(b1)
        self.assertIsNone(self.w.certify(self.cs, r2), "the slot is reserved for Alice")
        self.assertFalse(self.cs[0].state("kiosk")["confirmed"], "a reservation without fee is not confirmed")
        self.assertEqual(self.cs[0].state("kiosk", certified_only=True)["status"], "free")
        self.w.clk[0] += (names.FEE_EPOCHS + 1) * E   # Alice never pays
        b2 = self.w.certify(self.cs, r2)
        self.assertIsNotNone(b2, "after FEE_EPOCHS the slot opens again")
        # Alice's late fee gets no vote: the confirmers gave the slot to Bob
        self.assertIsNone(self.w.fee(self.alice, r1, b1, self.cs))
        full = self.w.fee(self.bob, r2, b2, self.cs)
        self.assertIsNotNone(full)
        for st in self.cs:
            st.add_bundle(full)
        self.assertEqual(self.cs[1].state("kiosk")["owner"], self.bob.id)

    def test_after_the_fee_vote_the_slot_stays(self):
        r1 = self.w.paid_claim(self.alice, "kasse", self.cs)
        b1 = self.w.certify(self.cs, r1)
        full = self.w.fee(self.alice, r1, b1, self.cs)
        self.assertIsNotNone(full)
        self.w.clk[0] += 100 * E
        r2 = self.w.paid_claim(self.bob, "kasse", self.cs)
        self.assertIsNone(self.w.certify(self.cs, r2))

    def test_fee_without_reservation_gets_no_vote(self):
        r1 = self.w.paid_claim(self.alice, "markt", self.cs)
        fake = {"record": r1, "cert": {"epoch": self.w.epoch(), "votes": []}}
        self.assertIsNone(self.w.fee(self.alice, r1, fake, self.cs))
        b1 = self.w.certify(self.cs, r1)
        self.assertIsNone(self.w.fee(self.alice, r1, b1, self.cs, amount=1), "too small a fee")
        # a fee that names another record
        other = self.w.paid_claim(self.alice, "markt2", self.cs)
        q = sign_receipt(self.alice, NET, names.FEE_TO, self.cs[0].fee_due(r1, b1), 99, reference=names.FEE_REF + names.rec_id(other))
        self.assertFalse(self.cs[0].fee_vote_ok(q, b1, self.w.epoch()))
        # ordinary payments are not touched
        q2 = sign_receipt(self.alice, NET, self.bob.id, 5 * B, 100)
        self.assertTrue(self.cs[0].fee_vote_ok(q2, None, self.w.epoch()))

    def test_withheld_newer_set_wins_wherever_it_arrives(self):
        ra, full = self.claim_confirmed(self.alice, "@alice")
        s1 = self.w.record(self.alice, "set", "@alice", names.rec_id(ra), seq=0,
                           entries={"": [{"kind": "node", "value": "11" * 32}]})
        b1 = self.w.certify(self.cs, s1)
        for st in self.cs:
            st.add_bundle(b1)
        s2 = self.w.record(self.alice, "set", "@alice", names.rec_id(s1), seq=1,
                           entries={"": [{"kind": "node", "value": "22" * 32}]})
        b2 = self.w.certify(self.cs, s2)
        self.assertIsNotNone(b2)
        hider = self.w.store()      # a neighbour that hides s2 serves only the older chain
        for b in (full, b1):
            hider.add_bundle(b)
        victim = self.w.store()
        for b in hider.bundles():
            victim.add_bundle(b)
        self.assertEqual(victim.state("@alice")["entries"][""][0]["value"], "11" * 32)
        # the victim asks again (names_query reaches a confirmer or any honest device): the newer certified set wins
        victim.add_bundle(b2)
        self.assertEqual(victim.state("@alice")["entries"][""][0]["value"], "22" * 32)
        # a stale provisional set on the old head never applies again
        stale = self.w.record(self.alice, "set", "@alice", names.rec_id(s1), seq=5,
                              entries={"": [{"kind": "node", "value": "33" * 32}]})
        victim.add(stale)
        self.assertEqual(victim.state("@alice")["entries"][""][0]["value"], "22" * 32)

    def test_no_vote_for_a_record_that_does_not_follow_the_head(self):
        ra, full = self.claim_confirmed(self.alice, "fork")
        bad = self.w.record(self.alice, "transfer", "fork", "", to=self.bob.id)   # follows the empty root, not the claim
        self.assertIsNone(self.w.certify(self.cs, bad))
        theft = self.w.record(self.bob, "set", "fork", names.rec_id(ra), seq=0, entries={"": [{"kind": "wallet", "value": self.bob.id}]})
        self.assertIsNone(self.w.certify(self.cs, theft), "only the owner")

    def test_provisional_claim_counts_from_its_certificate(self):
        old_t = int(self.w.clk[0]) - 300 * names.DAY
        r = self.w.paid_claim(self.alice, "spaet", self.cs, t=old_t)
        b = self.w.certify(self.cs, r)
        full = self.w.fee(self.alice, r, b, self.cs)
        st = self.w.store()
        st.add_bundle(full)
        s = st.state("spaet")
        self.assertGreaterEqual(s["since"], self.w.epoch() * E)
        self.assertGreater(s["expires"], self.w.clk[0] + 360 * names.DAY)

    def test_uncovered_provisional_claim_is_refused(self):
        self.w.money = 0
        st = self.w.store()
        r = self.w.record(self.bob, "claim", "gratis", "", commit="00" * 32, salt="11" * 16)
        self.assertEqual(st.add(r), "invalid:uncovered")
        self.assertIsNone(self.w.certify(self.cs, r), "a confirmer does not reserve for an empty account")
        c = names.sign_record(self.bob, "commit", names.COMMIT + "00" * 32, prev="", t=int(self.w.clk[0]))
        self.assertEqual(st.add(c), "invalid:uncovered", "nor does a commit of an empty account get in")
        self.assertIsNone(self.w.certify(self.cs, c))

    def test_certified_name_beats_provisional_look_alike(self):
        st = self.w.store()
        st.add(self.w.record(self.bob, "claim", "@h0lger", "", commit="00" * 32, salt="11" * 16))   # provisional, no commit
        ra, full = self.claim_confirmed(self.alice, "@holger")
        st.add_bundle(full)
        self.assertEqual(st.state("@holger")["owner"], self.alice.id)

    def test_store_survives_a_restart(self):
        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "names.json")
        st = self.w.store(p)
        ra, full = self.claim_confirmed(self.alice, "dauer", st)
        st2 = self.w.store(p)
        self.assertEqual(st2.state("dauer")["confirmed"], True)
        self.assertEqual(st2.state("dauer")["expires"], ra["t"] + names.YEAR, "one year from the payment (claim at its certificate)")


if __name__ == "__main__":
    unittest.main()
