"""A round certificate that arrives late, after later rounds were minted, still mints (release watch run 22, task 06b2).

What happened on the real network (dress rehearsal 10, 31.12.2026/1.1.2027): rounds 2, 3, 6, 7 and 8 were certified in
time, rounds 0 and 1 minted nothing (no chip place took part) and round 4 got its certificate only at 00:27, when the
rounds up to 8 were settled. The ledger's schedule bound (`balance.Ledger._rule_covers`, a rule without a total: the
fine halving with a tail) was `reward.cap_at(round of the receipt)` = emitted(5) = 160 EB; the ledger already held
160 EB from the five rounds, so every running node refused the certified body of round 4 («more than the reward of
the round or than the cap of the rule»: PC, entry-point server, laptop, phone B, phone C, both phone A), while a node that
replays the same certificates in order (a stranger minting the history) takes round 4 without a hitch. Two honest
nodes with the same certificates and a different supply: a divergence. Since 0.183 the bound is the schedule up to the
highest round minted (or the receipt's round, whichever is later); every round is still bounded by its own reward.
"""
import unittest

from mesh import fairnet, reward
from mesh.balance import Ledger, Rejected
from mesh.crypto import SigningKey

SEED = "cd" * 32


def acc(i):
    return f"{i:064x}"


def minted(qs):
    return sum(q["amount"] for q in qs if reward.is_mint(q))


def ledger():
    g = fairnet.make("Late certificate lab", start=reward.START, payout="whole", seed=None)
    return Ledger(g, SigningKey(), bindings={})


def mint(L, r, parts):
    """The whole reward of round r to the accounts in `parts` (the certified body of the round, derived here)."""
    return L.record_rule(reward.rule_receipts(L.network, r, parts, SEED, notaries={acc(9): 0}, whole=fairnet.payout_whole(L.g)))


class LateCertificate(unittest.TestCase):
    def setUp(self):
        if reward.TOTAL is not None:
            self.skipTest("the bound under test is the schedule bound of a rule without a total")

    def test_round_4_mints_after_rounds_6_to_8(self):
        """The real case: 2, 3, 6, 7, 8 minted (160 EB = emitted(5)), then the certificate of round 4."""
        L = ledger()
        total = 0
        for r in (2, 3, 6, 7, 8):
            total += minted(mint(L, r, {acc(1): 1, acc(2): 1, acc(3): 1}))
        self.assertEqual(total, reward.emitted(5), "five whole rounds, as much as the schedule up to round 4")
        self.assertEqual(L.top_minted_round(), 8)
        late = mint(L, 4, {acc(1): 1, acc(2): 1, acc(3): 1})          # refused up to 0.182
        self.assertEqual(minted(late), reward.reward(4))
        self.assertEqual(L.minted_round[4], reward.reward(4))
        self.assertEqual(L.total_supply(), reward.emitted(5) + reward.reward(4))

    def test_the_late_round_ends_where_the_ordered_replay_ends(self):
        """No divergence: a node that took the certificate late holds the same supply as one that replayed them in order."""
        late, ordered = ledger(), ledger()
        for r in (2, 3, 6, 7, 8):
            mint(late, r, {acc(1): 1, acc(2): 1})
        mint(late, 4, {acc(1): 1, acc(2): 1})
        for r in (2, 3, 4, 6, 7, 8):
            mint(ordered, r, {acc(1): 1, acc(2): 1})
        self.assertEqual(late.total_supply(), ordered.total_supply())
        self.assertEqual(late.minted_round, ordered.minted_round)
        self.assertEqual(sorted(late.redeemed), sorted(ordered.redeemed))

    def test_a_round_still_never_mints_more_than_its_reward(self):
        """The late bound opens nothing else: a second body's money for a minted round is refused as before."""
        L = ledger()
        for r in (2, 3, 6, 7, 8):
            mint(L, r, {acc(1): 1})
        mint(L, 4, {acc(1): 1})
        more = reward.rule_receipts(L.network, 4, {acc(5): 1}, SEED, notaries={acc(9): 0}, whole=True)
        more = [dict(m, counter=m["counter"] + 50) for m in more]
        for m in more:
            m["sig"] = reward._proof(m)
        with self.assertRaises(Rejected):
            L.record_rule(more)
        self.assertEqual(L.minted_round[4], reward.reward(4))
        self.assertEqual(L.total_supply(), 6 * reward.reward(2))

    def test_the_schedule_bound_still_holds(self):
        """The bound is emitted(top + 1): a receipt that would take the rule past it is refused (checked on the bound itself)."""
        L = ledger()
        for r in range(0, 6):
            mint(L, r, {acc(1): 1})
        self.assertEqual(L.total_supply(), reward.emitted(6))
        q = dict(reward.rule_receipts(L.network, 5, {acc(2): 1}, SEED, notaries={acc(9): 0}, whole=True)[0])
        self.assertFalse(L._rule_covers(q), "round 5 is full and the schedule up to round 5 is spent")
        q9 = dict(q, chip=dict(q["chip"], round=9))                 # a receipt naming a later round lifts the bound only for ITS round
        q9["reference"] = "reward:9"
        self.assertTrue(L._rule_covers(q9))                          # inside emitted(10), inside reward(9)
        self.assertFalse(L._rule_covers(dict(q9, amount=reward.reward(9) + 1)))

    def test_an_empty_ledger_keeps_the_bound_of_the_receipt_round(self):
        L = ledger()
        self.assertEqual(L.top_minted_round(), -1)
        q = reward.rule_receipts(L.network, 3, {acc(1): 1}, SEED, notaries={acc(9): 0}, whole=True)[0]
        self.assertTrue(L._rule_covers(q))
        self.assertFalse(L._rule_covers(dict(q, amount=reward.reward(3) + 1)))


if __name__ == "__main__":
    unittest.main()
