"""The simple payout model of the round reward (owner 15.12.2026 19:47, task fe48).

- 20 % of every round's reward to the stakers by stake, 80 % to the relays by lots (reward.STAKE_PERMILLE, pots).
- Staking and relaying with 0 is allowed. Nobody has weight (the start): every taking part account gets the same share of
  the whole reward (role «start»). Afterwards an account with 0 gets nothing, a side without weight mints nothing.
- Splitting a stake over many accounts adds nothing; 1000 empty accounts win only while everybody is at 0.
- check_receipt refuses receipts that claim the wrong pot or role.
- notary: a stake statement of 0 is valid (taking part), gives no vote weight, counts in stake_weights; Ledger.stake(0).
- Wage traffic with drawn relays (owner 15.12.2026 20:08): tickets to the rule account, three relays of different
  places drawn by the closing seed, the same for everyone; whoever pays, a share x of the places gets x of the money
  (circle traffic gains nothing: tests/sim_circle.py); ids on one line are one place; wrong tickets are no tickets.
- The simulation that chose 20:80 (tests/sim_payout_ratio.py) still picks it on a reduced set of scenarios.

python -X utf8 -m unittest discover -s tests -p test_payout_split.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import lottery, notary, reward  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

NET = "n" * 64
SEED = "ab" * 32
A, B, C, D = ("aa" * 32), ("bb" * 32), ("cc" * 32), ("dd" * 32)


class Split(unittest.TestCase):
    def test_twenty_eighty(self):
        relay_pot, stake_pot = reward.pots(9)
        self.assertEqual(reward.STAKE_PERMILLE, 200)
        self.assertEqual(stake_pot, reward.reward(9) // 5)
        self.assertEqual(relay_pot + stake_pot, reward.reward(9))
        rr = reward.rule_receipts(NET, 9, {A: 3, B: 1}, SEED, notaries={C: 600, D: 200})
        got = {q["to"]: (q["chip"]["role"], q["amount"]) for q in rr}
        self.assertEqual(got, {A: ("relay", relay_pot * 3 // 4), B: ("relay", relay_pot // 4),
                               C: ("confirm", stake_pot * 3 // 4), D: ("confirm", stake_pot // 4)})
        for q in rr:
            reward.check_receipt(q, NET)

    def test_everybody_zero_gets_the_same(self):
        # the start: relays on the closing list with 0 lots, stakers with stake 0; one account is both
        # audit K2 (0.74): the start share goes to the relays of the closing list only (= chip places); a staker named
        # with 0 takes part in nothing, so C (stake 0, no relay) gets nothing and B counts once as a relay
        rr = reward.rule_receipts(NET, 0, {A: 0, B: 0}, SEED, notaries={B: 0, C: 0})
        self.assertEqual([q["to"] for q in rr], [A, B])
        self.assertEqual({q["amount"] for q in rr}, {reward.reward(0) // 2})
        self.assertEqual({q["chip"]["role"] for q in rr}, {"start"})
        for q in rr:
            reward.check_receipt(q, NET)
        self.assertEqual(reward.rule_receipts(NET, 0, {}, SEED, notaries={}), [], "nobody taking part: nothing")
        self.assertEqual(reward.rule_receipts(NET, 0, {}, SEED, notaries={C: 0}), [], "a 0-stake statement alone: nothing")

    def test_once_there_is_weight_zero_gets_nothing(self):
        rr = reward.rule_receipts(NET, 4, {A: 1, B: 0}, SEED, notaries={C: 0, D: 0})
        self.assertEqual([(q["to"], q["chip"]["role"]) for q in rr], [(A, "relay")], "stake 0, lots 0: nothing")
        self.assertEqual(rr[0]["amount"], reward.pots(4)[0])                 # the staker pot stays unminted
        rr = reward.rule_receipts(NET, 4, {A: 0, B: 0}, SEED, notaries={C: 5, D: 0})
        self.assertEqual([(q["to"], q["chip"]["role"], q["amount"]) for q in rr], [(C, "confirm", reward.pots(4)[1])])

    def test_splitting_a_stake_adds_nothing(self):
        whole = reward.rule_receipts(NET, 4, {A: 1}, SEED, notaries={C: 1000, D: 1000})
        sybils = {f"{i:064x}": 1 for i in range(1000)}
        split = reward.rule_receipts(NET, 4, {A: 1}, SEED, notaries=dict(sybils, **{D: 1000}))
        mine = sum(q["amount"] for q in split if q["to"] in sybils)
        self.assertLessEqual(mine, next(q["amount"] for q in whole if q["to"] == C))

    def test_empty_accounts_win_only_at_the_start(self):
        # 1000 accounts on the closing list = 1000 chip places in the node (one per chip, mesh/rounds.py closing), so
        # these «sybils» cost 1000 chips; 1000 more 0-stake statements add nothing since 0.74 (audit K2)
        sybils = {f"{i:064x}": 0 for i in range(1000)}
        start = reward.rule_receipts(NET, 0, dict(sybils, **{A: 0}), SEED, notaries=dict(sybils, **{C: 0}))
        self.assertAlmostEqual(sum(q["amount"] for q in start if q["to"] in sybils) / reward.reward(0), 1000 / 1001, 6)
        self.assertNotIn(C, [q["to"] for q in start])
        later = reward.rule_receipts(NET, 1, dict(sybils, **{A: 1}), SEED, notaries=dict(sybils, **{C: 1}))
        self.assertEqual([q["to"] for q in later], [A, C])

    def test_wrong_pot_or_role_is_refused(self):
        start = reward.rule_receipts(NET, 0, {A: 0, B: 0}, SEED)[0]
        relay = reward.rule_receipts(NET, 0, {A: 1}, SEED)[0]
        for q, chip in ((start, dict(start["chip"], lots=2)),                       # a start share is one share
                        (start, dict(start["chip"], role="relay")),                 # start pot is not the relay pot
                        (relay, dict(relay["chip"], role="start")),                 # start share from the relay pot
                        (relay, dict(relay["chip"], role="confirm")),
                        (relay, dict(relay["chip"], role=None, pot=reward.reward(0)))):
            bad = dict(q, chip=chip)
            bad["amount"] = chip["pot"] * chip["lots"] // chip["total"]
            bad["sig"] = reward._proof(bad)
            with self.assertRaises(reward.BadRule, msg=str(chip)):
                reward.check_receipt(bad, NET)


class ZeroStake(unittest.TestCase):
    def test_statement_of_zero_takes_part_without_weight(self):
        k = SigningKey()
        s0 = notary.sign_stake(k, NET, 0, 1000)
        self.assertTrue(notary.check_stake(s0, NET))
        self.assertFalse(notary.check_stake(notary.sign_stake(k, NET, notary.MIN_STAKE - 1, 1000), NET))   # 0.99 BYTE
        e = notary.epoch_of(1000) + 1
        self.assertEqual(notary.build_committee(NET, e, {k.id: [s0]}, {}).weights, {})      # no vote weight
        self.assertEqual(notary.stake_weights(e, {k.id: [s0]}, {}), {k.id: 0})             # but taking part
        self.assertEqual(notary.stake_weights(e - 1, {k.id: [s0]}, {}), {}, "counts from the next epoch")

    def test_ledger_stakes_zero(self):
        k = SigningKey()
        g = create_genesis("payout-split", [[k.id, 10_000]])
        L = Ledger(g, k, bindings={})
        s = L.stake(0)
        self.assertEqual(s["amount"], 0)
        self.assertIn(k.id, L.reward_stakes(notary.epoch_of(s["t"]) + 1))
        with self.assertRaises(Rejected):
            L.stake(notary.MIN_STAKE - 1)


def wage(payer, counter, r=7, amount=1 * reward.UNITS_PER_BYTE, to=reward.RULE_ACCOUNT, ref=None):
    return {"network": NET, "from": payer, "to": to, "amount": amount, "counter": counter,
            "reference": ref or lottery.route_reference(r), "chip": None, "sig": "00" * 64}


class DrawnRelays(unittest.TestCase):
    relays = [f"{i:064x}" for i in range(1, 41)]

    def test_route_is_three_different_places_the_same_for_everyone(self):
        seed = bytes([5]) * 32
        r1 = lottery.route(seed, A + ":1", self.relays)
        self.assertEqual(len(r1), 3)
        self.assertEqual(len(set(r1)), 3)
        self.assertEqual(r1, lottery.route(seed, A + ":1", list(reversed(self.relays))))   # order of the list: no matter
        self.assertNotEqual(r1, lottery.route(bytes([6]) * 32, A + ":1", self.relays))      # another seed, other relays
        self.assertEqual(len(lottery.route(seed, A + ":1", self.relays[:2])), 2)           # fewer places than hops

    def test_whoever_pays_a_share_x_of_the_places_gets_x(self):
        mine = set(self.relays[:8])                                                   # 20 % of the places
        qs = [wage(A, i) for i in range(1500)]                                        # the attacker's own tickets
        payouts = lottery.route_payouts(qs, 7, bytes([9]) * 32, self.relays)
        w = lottery.wage_weights(payouts)
        share = sum(v for k, v in w.items() if k in mine) / sum(w.values())
        self.assertAlmostEqual(share, 0.2, delta=0.025)                              # his money: 80 % to strangers

    def test_ids_on_one_line_are_one_place(self):
        syb = [f"{i:064x}" for i in range(100, 130)]                                 # 30 ids on one attested line
        line = {x: "S" for x in syb} | {x: "L" + x[-2:] for x in self.relays[:9]}    # 9 honest lines
        qs = [wage(A, i) for i in range(1000)]
        w = lottery.wage_weights(lottery.route_payouts(qs, 7, bytes([10]) * 32, self.relays[:9] + syb, place_of=line.get))
        share = sum(v for k, v in w.items() if k in syb) / sum(w.values())
        self.assertAlmostEqual(share, 0.1, delta=0.03)                               # 1 place of 10, not 30 of 39
        # relays without an attested line are one place together once lines exist
        free = [f"{i:064x}" for i in range(200, 260)]
        w = lottery.wage_weights(lottery.route_payouts(qs, 7, bytes([11]) * 32, self.relays[:9] + free, place_of=line.get))
        share = sum(v for k, v in w.items() if k in free) / sum(w.values())
        self.assertAlmostEqual(share, 0.1, delta=0.03)

    def test_only_wage_tickets_count(self):
        ok = wage(A, 1)
        bad = [wage(A, 2, r=8),                                                       # another round
               wage(A, 3, amount=lottery.MIN_LOT - 1),                               # below 1.00 BYTE
               wage(A, 4, to=B),                                                      # paid to a chosen relay
               wage(A, 5, ref=lottery.relay_reference(7, "01" * 8)),                 # free traffic reference
               dict(wage(A, 6), **{"from": reward.RULE_ACCOUNT})]
        self.assertEqual(lottery.wage_tickets([ok] + bad, 7), [ok])
        self.assertEqual(lottery.wage_tickets([ok], 7, in_time=lambda q: False), [], "released after the seed: none")

    def test_route_receipts_follow_the_rule(self):
        rr = reward.rule_receipts(NET, 7, {A: 300}, SEED, payouts=[(A, 900, 3), (B, 900, 3)])
        route = [q for q in rr if q["chip"]["role"] == "route"]
        self.assertEqual([(q["to"], q["amount"]) for q in route], [(A, 300), (B, 300)])
        for q in rr:
            reward.check_receipt(q, NET)
        for chip in (dict(route[0]["chip"], lots=2), dict(route[0]["chip"], fees=5), dict(route[0]["chip"], pot=0)):
            bad = dict(route[0], chip=chip)
            bad["amount"] = max(1, chip["pot"] * chip["lots"] // chip["total"])
            bad["sig"] = reward._proof(bad)
            with self.assertRaises(reward.BadRule, msg=str(chip)):
                reward.check_receipt(bad, NET)


class Simulation(unittest.TestCase):
    def test_twenty_eighty_beats_the_neighbours_and_the_ends(self):
        import sim_payout_ratio as sim
        sim_scen = sim.scenarios
        sim.scenarios = lambda quick=False: [(10, 4, 0.2, 0.15), (10, 4, 0.5, 0.15), (100, 4, 0.5, 0.3)]
        try:
            rows = sim.table(600)
        finally:
            sim.scenarios = sim_scen
        score = {p: sim.score(w) for p, w in rows.items()}
        self.assertEqual(min(score, key=score.get), 20)
        for other in (0, 10, 30, 50, 100):
            self.assertLess(score[20], score[other])


if __name__ == "__main__":
    unittest.main()
