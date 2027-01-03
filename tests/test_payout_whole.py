"""The whole round is paid out (task 4de8, docs/REWARD.md §17): a network whose genesis name carries «payout:whole».

Audit 4de8 on the real ledger of the dress rehearsal 5: with one chip place and nobody staking, every round minted
40 EB of its 50 EB (the stakers' 20 % stayed unminted), and the division remainders of every pot and every wage ticket
(100 over 3 relays: 33 + 33 + 33) stayed unminted too, so the circulation could never reach 21 YB. With the rule:
- a side without weight gives its pot to the other side (nobody staked: the relays take 100 %, no wage weight: the
  stakers take 100 %); both sides with weight keep 20:80;
- the remainder of every pot goes one unit each to the largest remainders (then by account), the remainder of a wage
  ticket to its first drawn relays: every round mints exactly reward + fees, every ticket is paid out whole;
- the ledger takes these receipts (no round over its reward) and refuses a forged «extra» or a whole pot without the tag;
- the tag sits in the NAME of the genesis block (= in the network id): no field anybody could add or drop for an existing
  network, and a node without the rule refuses the block instead of minting differently. Networks made before keep
  their rule unchanged (the receipts are bit for bit those of before).

python -X utf8 -m unittest discover -s tests -t . -p test_payout_whole.py
"""
import random
import unittest

from mesh import fairnet, reward
from mesh.balance import Ledger, Rejected
from mesh.crypto import SigningKey

SEED = "cd" * 32


def acc(i):
    return f"{i:064x}"


def minted(qs):
    return sum(q["amount"] for q in qs if reward.is_mint(q))


class Rule(unittest.TestCase):
    def test_nobody_staked_the_relays_take_the_whole_round(self):
        # the real case of the dress rehearsal 5: one chip place, two wage tickets of 1.00 BYTE drawn to it, no stake
        pc = acc(1)
        old = reward.rule_receipts("n", 430, {pc: 200}, SEED, payouts=[(pc, 100, 1), (pc, 100, 1)])
        new = reward.rule_receipts("n", 430, {pc: 200}, SEED, payouts=[(pc, 100, 1), (pc, 100, 1)], whole=True)
        self.assertEqual(minted(old), reward.pots(430)[0])          # 40 EB: the 20 % stayed unminted
        self.assertEqual(minted(new), reward.reward(430))                      # 50 EB: the whole round
        self.assertEqual(sum(q["amount"] for q in new if q["chip"]["role"] == "route"), 200)

    def test_no_wage_weight_the_stakers_take_the_whole_round(self):
        a, b = acc(2), acc(3)
        new = reward.rule_receipts("n", 5, {acc(9): 0}, SEED, notaries={a: 3, b: 7}, whole=True)
        self.assertEqual(minted(new), reward.reward(5))
        self.assertEqual({q["chip"]["role"] for q in new}, {"confirm"})

    def test_both_sides_keep_20_80(self):
        new = reward.rule_receipts("n", 5, {acc(1): 10}, SEED, notaries={acc(2): 1}, whole=True)
        by = {q["chip"]["role"]: q["amount"] for q in new}
        self.assertEqual(by["confirm"], reward.pots(5)[1])
        self.assertEqual(by["relay"], reward.pots(5)[0])

    def test_every_round_mints_exactly_reward_plus_fees(self):
        rng = random.Random(4)
        for _ in range(300):
            r = rng.choice([0, 1, 209_999, 210_000, 5_000_000, (reward.LAST_ROUND or 10 ** 7) - 3])   # no last round under the fine halving: a far round
            lots = {acc(rng.randrange(1, 50)): rng.choice([0, 1, 7, 33, 10 ** 6]) for _ in range(rng.randrange(1, 9))}
            stakes = {acc(rng.randrange(50, 99)): rng.choice([0, 3, 11, 10 ** 9]) for _ in range(rng.randrange(0, 5))}
            fees = rng.choice([0, 1, 7, 10 ** 5])
            relays = sorted(lots)
            payouts = []
            for _ in range(rng.randrange(0, 4)):
                hops = rng.sample(relays, min(3, len(relays)))
                amount = rng.choice([100, 101, 7])
                payouts += [(h, amount, len(hops)) for h in hops]
            qs = reward.rule_receipts("n", r, lots, SEED, notaries=stakes, payouts=payouts, fees=fees, whole=True)
            for q in qs:
                reward.check_receipt(q, "n")                                       # every receipt has the rule's shape
            self.assertEqual(minted(qs), reward.reward(r) + fees, (r, lots, stakes, fees))
            want, j = 0, 0
            for _, a, h in payouts:          # the hops of one ticket stand one after the other: count each ticket once
                want += a if j == 0 else 0
                j = (j + 1) % h
            self.assertEqual(sum(q["amount"] for q in qs if q["chip"]["role"] == "route"), want)   # every ticket whole

    def test_ticket_remainder_goes_to_the_first_drawn_relays(self):
        a, b, c = acc(1), acc(2), acc(3)
        qs = reward.rule_receipts("n", 9, {a: 1, b: 1, c: 1}, SEED, payouts=[(b, 100, 3), (a, 100, 3), (c, 100, 3)],
                                  whole=True)
        route = [(q["to"], q["amount"]) for q in qs if q["chip"]["role"] == "route"]
        self.assertEqual(route, [(b, 34), (a, 33), (c, 33)])
        old = reward.rule_receipts("n", 9, {a: 1, b: 1, c: 1}, SEED, payouts=[(b, 100, 3), (a, 100, 3), (c, 100, 3)])
        self.assertEqual(sum(q["amount"] for q in old if q["chip"]["role"] == "route"), 99)   # 1 unit stayed before

    def test_networks_made_before_keep_their_rule_bit_for_bit(self):
        lots, stakes = {acc(1): 3, acc(2): 4}, {acc(5): 2}
        self.assertEqual(reward.rule_receipts("n", 3, lots, SEED, notaries=stakes),
                         reward.rule_receipts("n", 3, lots, SEED, notaries=stakes, whole=False))
        self.assertNotIn("whole", reward.rule_receipts("n", 3, lots, SEED)[0]["chip"])

    def test_forged_extra_or_whole_pot_without_the_tag_is_refused(self):
        q = reward.rule_receipts("n", 2, {acc(1): 1, acc(2): 2}, SEED, whole=True)[0]
        for bad in ({"extra": 2}, {"extra": True}):
            x = dict(q, chip=dict(q["chip"], **bad))
            x["sig"] = reward._proof(x)
            with self.assertRaises(reward.BadRule):
                reward.check_receipt(x, "n")
        plain = reward.rule_receipts("n", 2, {acc(1): 1, acc(2): 2}, SEED)[0]
        x = dict(plain, chip=dict(plain["chip"], extra=1), amount=plain["amount"] + 1)
        x["sig"] = reward._proof(x)
        with self.assertRaises(reward.BadRule):                                # extra only in a whole network
            reward.check_receipt(x, "n")
        one = reward.rule_receipts("n", 2, {acc(1): 1}, SEED, notaries={acc(3): 0}, whole=True)[0]
        self.assertEqual(one["chip"]["pot"], reward.reward(2))                  # the whole round to one relay
        bare = dict(one, chip={k: v for k, v in one["chip"].items() if k != "whole"})
        bare["sig"] = reward._proof(bare)
        with self.assertRaises(reward.BadRule):                                # a whole pot without the tag
            reward.check_receipt(bare, "n")
        # however a receipt is shaped, the ledger never lets a round mint more than reward + fees (balance._rule_covers)
        g = fairnet.make("Whole payout cap", start=reward.START, payout="whole", seed=None)
        L = Ledger(g, SigningKey(), bindings={})
        L.record_rule(reward.rule_receipts(L.network, 2, {acc(1): 1, acc(2): 2}, SEED, whole=True))
        self.assertEqual(L.minted_round[2], reward.reward(2))
        more = reward.rule_receipts(L.network, 2, {acc(4): 1}, SEED, whole=True)
        more = [dict(m, counter=m["counter"] + 50) for m in more]
        for m in more:
            m["sig"] = reward._proof(m)
        with self.assertRaises(Rejected):
            L.record_rule(more)
        self.assertEqual(L.minted_round[2], reward.reward(2))


class Network(unittest.TestCase):
    def test_tag_in_the_name_and_the_network_id(self):
        g = fairnet.make("Main network", start=reward.START, payout="whole", seed=None, stake=None)   # «| stake:live» would follow since 0.112 (task 4616)
        self.assertTrue(g["name"].endswith(" | payout:whole | lot:place | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node"))   # place lot by default since 0.90 (task a2db), eight decimals since 0.118 (task 44bc), 2^80 units a round since 0.125 (task 0a10), bound commitment since 0.132 (task 3812)
        self.assertTrue(fairnet.make("Main network", start=reward.START, payout="whole", lot=None, seed=None, stake=None)["name"].endswith(" | payout:whole | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node"))
        fairnet.check(g)
        self.assertTrue(fairnet.payout_whole(g))
        plain = fairnet.make("Main network", start=reward.START, seed=None)
        fairnet.check(plain)
        self.assertFalse(fairnet.payout_whole(plain))
        self.assertNotEqual(g["network"], plain["network"])                  # another network, not another field
        # a node of 0.80 (without the rule) builds the name without the tag: it refuses this block, never splits
        self.assertNotEqual(g["name"], fairnet.name_for("Main network", reward.START))
        # nobody can bolt the tag onto an existing network: the name is part of the id
        forged = dict(plain, name=plain["name"] + " | payout:whole")
        with self.assertRaises(Rejected):
            fairnet.check(forged)

    def test_ledger_of_a_whole_network_mints_every_round_whole(self):
        g = fairnet.make("Whole payout lab", start=reward.START, payout="whole", seed=None)
        L = Ledger(g, SigningKey(), bindings={})
        pc = acc(7)
        total = 0
        for r in range(6):
            total += minted(L.record_rule(reward.rule_receipts(L.network, r, {pc: 1}, SEED, notaries={acc(8): 0},
                                                               whole=fairnet.payout_whole(L.g))))
            self.assertEqual(L.minted_round[r], reward.reward(r))
        self.assertEqual(total, reward.emitted(6))                             # exactly the schedule
        self.assertEqual(L.total_supply(), reward.emitted(6))


if __name__ == "__main__":
    unittest.main()
