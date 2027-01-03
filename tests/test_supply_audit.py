"""Independent re-count of the issuance (task 9b08, 20.12.2026): the schedule of old networks mints EXACTLY 21 YB (1.585 ZB under the 2^80 rule since 0.125), a «payout:whole» round
mints exactly reward + fees whenever anyone has a place, and no rule (old or whole) ever mints more than reward + fees."""
import random
import unittest

from mesh import reward as R, units

NET = "N"
SEED = "ab" * 32


def acc(base, i):
    return "%064x" % (base + i)


class Schedule(unittest.TestCase):
    def tearDown(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)   # the default since 0.133 (task 2b49)

    def test_eras_and_tail_sum_to_the_total_to_the_unit(self):
        for dec, sp, total in ((units.DECIMALS_NEW, units.SUPPLY_2_80, 2 ** 16 * (2 ** 81 - 1)),
                               (units.DECIMALS_NEW, units.SUPPLY_2_82, 2 ** 16 * (2 ** 83 - 1)),
                               (units.DECIMALS_OLD, units.SUPPLY_LEGACY, 21 * 10 ** 24 * 100)):
            units.configure(dec, sp)
            halved = sum(R.reward(e * R.HALVING_ROUNDS) * R.HALVING_ROUNDS for e in range(R.ERAS))
            tail = R.LAST_ROUND + 1 - R.SCHEDULE_END
            self.assertEqual(halved + tail * R.TAIL, R.TOTAL)
            self.assertEqual(R.TOTAL, total)

    def test_every_round_of_an_era_pays_the_same_and_the_edges_are_exact(self):
        for dec, sp in ((units.DECIMALS_NEW, units.SUPPLY_2_80), (units.DECIMALS_NEW, units.SUPPLY_2_82), (units.DECIMALS_OLD, units.SUPPLY_LEGACY)):
            units.configure(dec, sp)
            for e in range(R.ERAS):
                first, last = e * R.HALVING_ROUNDS, (e + 1) * R.HALVING_ROUNDS - 1
                self.assertEqual(R.reward(first), R.reward(last))
                self.assertEqual(R.reward(first), R.ROUND_REWARD >> e)
            self.assertEqual(R.reward(R.LAST_ROUND), R.TAIL)
            self.assertEqual((R.reward(R.LAST_ROUND + 1), R.reward(-1)), (0, 0))
            self.assertEqual(R.emitted(R.LAST_ROUND + 1), R.TOTAL)


class Rounds(unittest.TestCase):
    def test_no_rule_mints_more_than_reward_plus_fees_and_whole_pays_all(self):
        rnd = random.Random(9)
        for _ in range(3000):
            r = rnd.choice([x for x in (0, 1, R.HALVING_ROUNDS - 1, R.HALVING_ROUNDS, 5_000_000, R.SCHEDULE_END, R.LAST_ROUND) if x is not None and x >= 0])   # no halving under the linear rule: HALVING_ROUNDS = 0
            lots = {acc(0xA0000, i): rnd.choice([0, 1, 2, 3, 1000, 10 ** 12 + i]) for i in range(rnd.choice([0, 1, 2, 5, 40]))}
            stakes = {acc(0xB0000, i): rnd.choice([0, 1, 7, 10 ** 20 + i]) for i in range(rnd.choice([0, 1, 3, 17]))}
            fees = rnd.choice([0, 0, 1, 12345, 10 ** 22 + 7])
            due = R.reward(r) + fees
            for whole in (False, True):
                rc = R.rule_receipts(NET, r, lots, SEED, stakes, [], fees, whole)
                for q in rc:
                    R.check_receipt(q, NET)
                minted = sum(q["amount"] for q in rc if R.is_mint(q))
                self.assertLessEqual(minted, due)
                if whole and due > 0 and (sum(stakes.values()) > 0 or lots):
                    self.assertEqual(minted, due, (r, len(lots), len(stakes), fees))

    def test_whole_round_without_any_place_or_stake_mints_nothing(self):
        self.assertEqual(R.rule_receipts(NET, 5, {}, SEED, {acc(0xB0000, 0): 0}, [], 500, True), [])


if __name__ == "__main__":
    unittest.main()
