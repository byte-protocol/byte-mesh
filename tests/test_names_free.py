"""Free names and the relay pot (owner 15.12.2026 16:53 «Ja», task 8723).

- Every wallet gets a random handle for free («@<word><6 digits>» from its key); the claim and the renewal cost nothing,
  also certified by the confirmers (no fee stage).
- Nobody can claim another wallet's free name, nor a look-alike of the free form («glen4829l3», «glen-482913»).
- The free name never expires and costs nothing; a chosen name (the price of mesh/nameprice.py, no cap, no ladder) becomes
  the main handle before the free one.
- A fee for a chosen name goes to the rule account without a key (reward.RULE_ACCOUNT); confirmers vote for no new fee to
  the Team account, but a fee certified to the Team account before (names bought before 15.12.) stays valid.
- A node claims its free name by itself when its wallet holds no handle.

python -X utf8 -m unittest tests.test_names_free
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names, notary, reward  # noqa: E402
from mesh.balance import commitment as rcommit, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_names_confirm import NET, WAGE, World  # noqa: E402


class FreeNames(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.bob = SigningKey(), SigningKey()

    def test_free_names_are_stable_valid_and_of_the_free_form(self):
        f = names.free_names(self.alice.id)
        self.assertEqual(f, names.free_names(self.alice.id))
        self.assertEqual(len(set(f)), names.FREE_TRIES)
        for n in f:
            self.assertIsNone(names.check_name(n), n)
            self.assertTrue(names.free_form(n) and names.free_like(n) and names.is_nick(n))
        self.assertNotEqual(f[0], names.free_names(self.bob.id)[0])

    def test_free_claim_costs_nothing_and_is_certified_without_fee(self):
        name = names.free_names(self.alice.id)[0]
        st = self.w.store()
        self.assertEqual(st.price(name, self.alice.id), 0)
        r = self.w.record(self.alice, "claim", name, "")
        self.assertFalse(names.needs_fee(r))
        self.assertEqual(st.add(r), "new")
        b = self.w.certify(self.cs, r)
        self.assertIsNotNone(b, "confirmers certify the free claim")
        self.assertTrue(st.add_bundle(b))
        s = st.state(name)
        self.assertEqual((s["owner"], s["confirmed"]), (self.alice.id, True), "confirmed without any fee receipt")
        self.assertTrue(s["never_expires"] and s["expires"] >= names.NEVER, "the free name never lapses (owner 16.12.2026 15:33)")
        self.assertEqual(st.state(name, self.w.clk[0] + 50 * names.YEAR)["status"], "active")
        self.assertEqual(st.pending(self.alice.id), [])
        # the free renewal too
        rn = self.w.record(self.alice, "renew", name, names.rec_id(r))
        self.assertFalse(names.needs_fee(rn))

    def test_nobody_else_can_take_a_free_name_or_a_look_alike(self):
        name = names.free_names(self.alice.id)[0]
        st = self.w.store()
        self.assertEqual(st.add(self.w.record(self.bob, "claim", name, "")), "invalid:name")
        self.assertIsNotNone(st.can_claim(name, self.bob.id))
        word = names.label(name)
        for alike in (word[:-6] + word[-6:].replace("1", "l").replace("0", "o"), word[:-6] + "-" + word[-6:]):
            if alike != word:
                self.assertTrue(names.free_like(names.NICK + alike), alike)
                self.assertEqual(st.add(self.w.record(self.bob, "claim", names.NICK + alike, "")), "invalid:name")
        # an unowned free-form name is nobody's to take either (it may be a wallet's free name later)
        self.assertEqual(st.add(self.w.record(self.bob, "claim", "@glen123456", "")),
                         "new" if "@glen123456" in names.free_names(self.bob.id) else "invalid:name")
        # ordinary names stay free to choose
        self.assertIsNone(st.can_claim("@hanspeter", self.bob.id))

    def test_the_chosen_name_replaces_the_free_one_web_names_have_no_cap(self):
        """One @name per wallet (owner 1.1.2027 16:38): the chosen name replaces the free one (the node gives it up with
        the claim, tests/test_names_one_handle.py); web names (word.byte) have no cap and cost the same."""
        st = self.w.store()
        free = names.free_names(self.alice.id)[0]
        st.add(self.w.record(self.alice, "claim", free, ""))
        self.assertEqual(st.paid_count(self.alice.id, nick=True), 0)
        self.assertEqual(st.price("@wanderer", self.alice.id), nameprice.of_wage(WAGE, "wanderer"), "a 6+ name: 10^5 s of a relay place, no ladder step")
        self.w.clk[0] += 5
        st.add(self.w.record(self.alice, "give", free, ""))
        st.add(self.w.record(self.alice, "claim", "@wanderer", "", commit="00" * 32, salt="11" * 16))
        self.assertEqual(st.nick_of_wallet(self.alice.id), "@wanderer", "the chosen name is the handle now")
        self.assertEqual([s["name"] for s in st.owned_by(self.alice.id, nick=True)], ["@wanderer"], "the free one was given up")
        self.assertEqual(st.state(free)["status"], "free")
        more = [f"wander-{i:02d}" for i in range(12)]   # web names: no cap per wallet (owner 15.12.2026 17:15, 1.1.2027 16:38)
        for n in more:
            self.w.clk[0] += 5
            self.assertIsNone(st.can_claim(n, self.alice.id))
            self.assertEqual(st.add(self.w.record(self.alice, "claim", n, "", commit="00" * 32, salt="11" * 16)), "new")
            self.assertEqual(st.price(n, self.alice.id), nameprice.of_wage(WAGE, "wanderer"), "the 12th web name costs the same as a handle")
        self.assertEqual(len(st.owned_by(self.alice.id)), 12, "twelve web names, all owned")
        self.assertEqual(st.state(more[-1])["owner"], self.alice.id)
        self.assertEqual(st.other_nick(self.alice.id, "@something"), "@wanderer", "a second handle would replace @wanderer")


class RelayPot(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice = SigningKey()

    def _fee(self, r, b, to):
        q = sign_receipt(self.alice, NET, to, self.cs[0].fee_due(r, b), 7, reference=names.FEE_REF + names.rec_id(r))
        return q, [st.fee_vote_ok(q, b, self.w.epoch()) for st in self.cs]

    def test_the_fee_goes_to_the_rule_account_without_a_key(self):
        self.assertEqual(names.FEE_TO, reward.RULE_ACCOUNT)
        self.assertNotEqual(names.FEE_TO, names.TEAM_ACCOUNT)
        r = self.w.paid_claim(self.alice, "@daniel", self.cs)
        b = self.w.certify(self.cs, r)
        _, ok_team = self._fee(r, b, names.TEAM_ACCOUNT)
        self.assertEqual(ok_team, [False] * 3, "no confirmer votes for a new fee to the Team account")
        _, ok_pot = self._fee(r, b, names.FEE_TO)
        self.assertEqual(ok_pot, [True] * 3)
        full = self.w.fee(self.alice, r, b, self.cs)
        self.assertEqual(full["fee"]["to"], reward.RULE_ACCOUNT)
        st = self.w.store()
        self.assertTrue(st.add_bundle(full))
        self.assertEqual(st.state("@daniel")["confirmed"], True)
        log = st.fee_log()
        self.assertEqual((log["to"], log["count"], log["total"]), (reward.RULE_ACCOUNT, 1, st.fee_due(r, b)))
        self.assertEqual(st.fee_due(r, b), nameprice.of_wage(WAGE, "owner"), "@owner: six letters = 10^5 s of a relay place")

    def test_a_fee_certified_to_the_team_before_stays_valid(self):
        """@jesus and the other names bought before 15.12.2026 keep working: their fee certificate names the Team."""
        r = self.w.paid_claim(self.alice, "@jesus", self.cs)
        b = self.w.certify(self.cs, r)
        q = sign_receipt(self.alice, NET, names.TEAM_ACCOUNT, self.cs[0].fee_due(r, b), 3, reference=names.FEE_REF + names.rec_id(r))
        com = self.w.committee(self.w.epoch())
        votes = [notary.sign_vote(k, NET, com.epoch, receipt_id(q), rcommit(q)) for k in self.w.conf]   # the old rule
        full = dict(b, fee=q, fee_cert=notary.make_cert(q, "receipt", votes, com))
        st = self.w.store()
        self.assertTrue(st.add_bundle(full))
        s = st.state("@jesus")
        self.assertEqual((s["owner"], s["confirmed"]), (self.alice.id, True))
        self.assertEqual(st.fee_log()["team"], st.fee_due(r, b))
        self.assertEqual(st.fee_due(r, b), nameprice.of_wage(WAGE, "jesus"), "@jesus: five letters = 10^6 s of a relay place")


class FeesReachTheRelays(unittest.TestCase):
    def test_a_receipt_to_the_rule_account_is_taken_over_and_nobody_can_spend_it(self):
        from mesh.balance import Ledger, create_genesis
        a, b = SigningKey(), SigningKey()
        g = create_genesis("pot-test", [[a.id, 10_000], [b.id, 10_000]])
        la, lb = Ledger(g, a), Ledger(g, b)
        q = la.pay(names.FEE_TO, 400, reference="name:wanderer")
        lb.absorb_list([q])
        self.assertEqual((la.balance(names.FEE_TO), lb.balance(names.FEE_TO)), (400, 400), "the pot holds the fee")
        self.assertEqual(la.balance(), 9_600)
        forged = sign_receipt(SigningKey(), g["network"], b.id, 400, 0)
        forged["from"] = names.FEE_TO     # nobody has the key: a receipt «from the pot» is refused unless the rule made it
        self.assertEqual(lb.absorb_list([forged])["new"], 0)
        self.assertEqual(lb.balance(names.FEE_TO), 400)

    def test_fees_join_the_next_rounds_reward_split_like_it(self):
        """owner 16.12.2026 15:07 (task 0e32, replaces «burned» of task 85c1): the fees a round pays out again are added
        to its reward and split 20 % stakers / 80 % relays; the chip names them, so a chip claiming other fees fails the
        arithmetic; without fees the chip has no «fees» at all (0.67-0.70 receipts stay valid)."""
        r = 7
        lots = {"aa" * 32: 3, "bb" * 32: 1}
        plain = reward.rule_receipts("net", r, lots, "00" * 32)
        self.assertEqual([q["amount"] for q in plain], [reward.pots(r)[0] * 3 // 4, reward.pots(r)[0] // 4])
        self.assertTrue(all("fees" not in q["chip"] for q in plain))
        with_fees = reward.rule_receipts("net", r, lots, "00" * 32, fees=4_000)
        relay_pot, stake_pot = reward.pots(r, 4_000)
        self.assertEqual(relay_pot + stake_pot, reward.reward(r) + 4_000)
        self.assertEqual(stake_pot, (reward.reward(r) + 4_000) * reward.STAKE_PERMILLE // 1000)
        self.assertEqual([q["amount"] for q in with_fees], [relay_pot * 3 // 4, relay_pot // 4])
        self.assertTrue(all(q["chip"]["fees"] == 4_000 for q in with_fees))
        for q in with_fees:
            reward.check_receipt(q, "net")
        bad = dict(with_fees[0], chip=dict(with_fees[0]["chip"], fees=8_000))   # other fees, same pot: refused
        bad["sig"] = reward._proof(bad)
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(bad, "net")
        com = {"cc" * 32: 1}
        rr = reward.rule_receipts("net", r, lots, "00" * 32, notaries=com, fees=4_000)
        for q in rr:
            reward.check_receipt(q, "net")
        conf = [q for q in rr if q["chip"].get("role") == "confirm"]
        self.assertEqual(conf[0]["amount"], stake_pot)   # the stakers get their 20 % of reward + fees

    def test_pot_fees_counts_the_certified_fees_for_the_first_round_after_their_epoch(self):
        """A fee certified in epoch e is paid out by the first round that opens at or after the end of e (15:07)."""
        w = World()
        cs = [w.store() for _ in w.conf]
        alice = SigningKey()
        rr = w.paid_claim(alice, "@wanderer", cs)
        full = w.fee(alice, rr, w.certify(cs, rr), cs)
        st = w.store()
        st.add_bundle(full)
        e = full["fee_cert"]["epoch"]
        start = (e - 3) * notary.EPOCH_S      # 10-minute rounds = epochs: the epoch after e is round 4 of this start
        self.assertEqual(st.pot_fees(4, start), st.fee_due(rr, full))
        self.assertEqual((st.pot_fees(3, start), st.pot_fees(5, start)), (0, 0))
        # lab rounds of 20 s: the first round that opens at or after (e + 1) * EPOCH_S
        start = (e + 1) * notary.EPOCH_S - 50
        self.assertEqual(st.pot_fees(3, start, 20), st.fee_due(rr, full))   # rounds 0..2 lie before the boundary, 3 opens at +60
        self.assertEqual((st.pot_fees(2, start, 20), st.pot_fees(4, start, 20)), (0, 0))


class NodeTakesItsFreeName(unittest.TestCase):
    def test_a_node_claims_its_free_name_and_a_chosen_one_costs_the_fee(self):
        from mesh.balance import create_genesis
        from mesh.node import Node
        from tests.test_address import make_config
        d = tempfile.mkdtemp()
        n = Node(make_config(d, "Free", 18591))
        try:
            n.set_genesis(create_genesis("free-names", [[n.account.id, 1_000_000]]))
            n.free_name_auto = True
            got = n.names_free()
            self.assertIsNotNone(got, "the wallet held no handle, the free one is claimed")
            free = n.names_free_name()
            self.assertEqual(free, names.free_names(n.account.id)[0])
            self.assertEqual(got["price"], 0)
            self.assertEqual(n.names.state(free)["owner"], n.account.id)
            self.assertIsNone(n.names_free(), "only once: the wallet holds a handle now")
            info = n.names_info()
            self.assertEqual((info["free"], info["fee_to"], info["nick"]), (free, reward.RULE_ACCOUNT, free))
            # without reward receipts (no rounds in this test network, no place known) one place gets the whole relay pot
            # of a day: the formula with a denominator of one (mesh/nameprice.py; with places the expected wage, task b07f)
            c = n.names_check("wanderer")
            self.assertEqual((c["price"], c["known"], c["seconds"], c["basis"]),
                             (nameprice.of_wage(reward.pots(0)[0] * nameprice.DAY_ROUNDS, "wanderer"), False, nameprice.SECONDS_LONG, "pot"))
            n.names.wage_fn, n.names.round_fn = (lambda r0, r1: (WAGE * (r1 - r0) // nameprice.DAY_ROUNDS, 1)), (lambda t: 10_000)
            c = n.names_check("wanderer")
            self.assertEqual((c["price"], c["days_text"], c["known"]), (nameprice.of_wage(WAGE, "wanderer"), "≈ 1 day", True),
                             "a chosen name costs 10^5 s of a relay place, no ladder step")
        finally:
            n.running = False
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
