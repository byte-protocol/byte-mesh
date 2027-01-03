"""The fine halving to 1 YB, then a tail «supply:halving:32EB/20000/1YB/1EB/1000s» (0.133, tasks 2b49 + 8990, owner 26.12.2026 20:11, FINAL; the flat, linear,
1-2-5, digit-staircase rules and two drafts of this one were never cut into a network).

Rounds of 1000 s, an era is 2 x 10^7 s = 20,000 rounds (231 days). PHASE 1: a round pays 32 EB in era 0, 16 EB in era 1, 8 EB in era 2 (4, 2 ... would follow), but the phase
runs only until EXACTLY 1 YB = 10^24 BYTE is minted: 20,000 x (32 + 16) EB = 0.96 YB, then 5,000 rounds of 8 EB, so the line is met at the end of round 44,999 (17.1 months).
A round that would pass the line is cut to the rest (checked with other constants below). PHASE 2: from round 45,000 on for ever 1 EB (31.5 ZB a year), never 0, NO upper
bound (max_supply is null). The round length belongs to the rule (1000 s; every older rule 600 s), the old tags stay valid and the process follows the network it serves.

python -X utf8 -m unittest discover -s tests -t . -p test_halving_8990.py
"""
import unittest

from mesh import balance, fairnet, lottery, nameprice, reward, units
from mesh.balance import Rejected
from mesh.crypto import SigningKey

U8 = 10 ** 8
ERA = 20_000                                                  # rounds of one era
EB = 10 ** 18
TAIL = EB                                                     # phase 2: 1 EB a round, BYTE
YB = 10 ** 24 * U8                                            # units
END = 45_000                                                  # the first round of the tail = the end of phase 1
YEAR = 365 * 86400 // 1000                                    # 31,536 rounds


class FineHalving(unittest.TestCase):
    def setUp(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)

    def tearDown(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)

    def test_the_constants_of_the_rule(self):
        s = reward.schedule(U8, units.SUPPLY_HALVING)
        self.assertEqual((s["round_s"], s["halving_rounds"], s["eras"], s["schedule_end"], s["cap_round"]), (1000, ERA, 3, END, END - 1))
        self.assertEqual((s["round_reward"], s["tail_reward"], s["cap_reward"]), (32 * EB * U8, TAIL * U8, 8 * EB * U8))
        self.assertEqual((s["total"], s["last_round"]), (None, None))                  # no upper bound
        self.assertEqual(s["schedule_total"], YB)                                      # what phase 1 mints: exactly 1 YB
        self.assertEqual((reward.TOTAL, reward.TOTAL_BYTE, reward.LAST_ROUND), (None, None, None))
        self.assertEqual(reward.HALVING_ROUNDS * reward.ROUND_S, 2 * 10 ** 7)           # an era is 2 x 10^7 s
        self.assertEqual(ERA * (32 + 16) * EB * U8 + 5_000 * 8 * EB * U8, YB)

    def test_the_sequence(self):
        for r, want in ((0, "32 EB"), (ERA - 1, "32 EB"), (ERA, "16 EB"), (2 * ERA - 1, "16 EB"), (2 * ERA, "8 EB"), (END - 1, "8 EB"),
                        (END, "1 EB"), (END + 1, "1 EB"), (10 ** 9, "1 EB")):
            self.assertEqual(units.fmt_amount(reward.reward(r)), want, r)
        for k in range(3):                                                              # every halving exact: the half of the one before
            self.assertEqual(reward.reward(k * ERA) * 2 ** k, 32 * EB * U8)
        self.assertEqual(reward.reward(-1), 0)

    def test_the_cap_is_exactly_one_yottabyte(self):
        self.assertEqual(reward.emitted(END - 1), YB - 8 * EB * U8)                     # before the last round of phase 1
        self.assertEqual(reward.emitted(END), YB)                                       # after it: EXACTLY 10^24 BYTE
        self.assertEqual(reward.emitted(END), sum(reward.reward(r) for r in range(END)))   # the closed formula is the running sum
        self.assertEqual(units.fmt_amount(reward.emitted(END)), "1 YB")
        self.assertAlmostEqual(END * 1000 / 86400 / 30.4375, 17.1, places=1)            # after 17.1 months
        self.assertTrue(all(reward.emitted(r) < YB for r in (0, 1, END - 1)))

    def test_the_round_that_would_pass_the_line_is_cut(self):
        # a line that does not fall on a round boundary: another first reward (33 EB): the capped round pays what is left, never more
        old = reward.FINE_FIRST_BYTE
        try:
            reward.FINE_FIRST_BYTE = 33 * EB
            st = reward.stairs(U8)
            self.assertEqual(st["total"], YB)
            k = len(st["rewards"]) - 1                                                  # the era the line falls in
            paid = sum(((33 * EB * U8) >> j) * ERA for j in range(k)) + (st["cap_round"] - k * ERA) * st["rewards"][-1]
            self.assertEqual(paid + st["cap_reward"], YB)                               # the capped round brings the sum to exactly 1 YB
            self.assertLess(0, st["cap_reward"])
            self.assertLess(st["cap_reward"], st["rewards"][-1])                        # ... and pays less than a full round
            self.assertEqual(st["end"], st["cap_round"] + 1)
        finally:
            reward.FINE_FIRST_BYTE = old

    def test_the_tail_runs_for_ever(self):
        for r in (END, END + 1, 10 ** 6, 10 ** 9, 10 ** 12):
            self.assertEqual(reward.reward(r), TAIL * U8, r)                            # never 0, constant
            self.assertEqual(reward.emitted(r + 1) - reward.emitted(r), TAIL * U8, r)
        self.assertEqual(reward.emitted(END + YEAR), YB + YEAR * TAIL * U8)             # a year of the tail: 31.5 ZB
        self.assertGreater(reward.emitted(10 ** 12), YB)                                # no upper bound
        self.assertEqual(reward.cap_at(10 ** 6), reward.emitted(10 ** 6 + 1))           # the ledger's bound follows the rounds

    def test_the_sum_is_exact(self):
        self.assertEqual((reward.emitted(0), reward.emitted(1)), (0, reward.reward(0)))
        acc = 0
        for r in range(END + 50):                                                       # every round, past the line into the tail
            self.assertEqual(reward.emitted(r), acc, r)
            acc += reward.reward(r)

    def test_the_pace(self):
        yb = lambda rounds: (reward.emitted(rounds) * 1000 + YB // 2) // YB              # thousandths of a YB, rounded
        self.assertEqual((yb(ERA), yb(YEAR), yb(2 * ERA), yb(2 * YEAR), yb(5 * YEAR), yb(10 * YEAR), yb(20 * YEAR), yb(30 * YEAR)),
                         (640, 825, 960, 1018, 1113, 1270, 1586, 1901))   # years of 365 days
        growth = lambda y: 100 * YEAR * TAIL * U8 / reward.emitted(y * YEAR)             # percent a year at the end of year y
        self.assertEqual([round(growth(y), 1) for y in (2, 10, 30)], [3.1, 2.5, 1.7])   # the share falls slowly, never to 0
        eras = reward.eras()
        self.assertEqual(len(eras), 4)                                                  # three eras to the line and one row for the tail
        self.assertEqual((eras[0]["date"], eras[1]["date"], eras[2]["date"]), ("2027-01-03", "2027-08-23", "2028-04-10"))
        self.assertEqual((eras[-2]["minted_by_end"], eras[-1]["minted_by_end"]), (YB, None))
        self.assertEqual((eras[-1]["first_round"], eras[-1]["reward"]), (END, TAIL * U8))

    def test_every_round_splits_into_whole_numbers(self):
        for r in [k * ERA for k in range(3)] + [END - 1, END, END + 1, 10 ** 7]:
            relay, stake = reward.pots(r)
            self.assertEqual(relay + stake, reward.reward(r))
            self.assertEqual(stake * 5, reward.reward(r), r)                           # 80/20 exact: every reward is a multiple of 5 units
            self.assertEqual(relay, stake * 4)

    def test_the_round_length_follows_the_rule(self):
        self.assertEqual((reward.ROUND_S, reward.DAY_ROUNDS), (1000, 86))
        self.assertEqual(reward.round_of(reward.START + 2999), 2)
        self.assertEqual(reward.round_start(3), reward.START + 3000)
        self.assertEqual(reward.round_of(reward.START + 1799, reward.START, 600), 2)   # an explicit round length still wins
        self.assertEqual(lottery.AGE_ROUNDS, 86)
        self.assertEqual(nameprice.DAY_ROUNDS, 86)
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)
        self.assertEqual((reward.ROUND_S, reward.DAY_ROUNDS, lottery.AGE_ROUNDS, nameprice.DAY_ROUNDS), (600, 144, 144, 144))
        self.assertEqual((reward.TOTAL, reward.TAIL_REWARD), (2 ** 16 * (2 ** 81 - 1), 1))
        self.assertEqual(reward.reward(2 ** 16), 2 ** 79)                               # the halving of the old rule is back
        units.configure(units.DECIMALS_OLD, units.SUPPLY_LEGACY)
        self.assertEqual((reward.ROUND_S, reward.TOTAL), (600, 21 * 10 ** 24 * 100))

    def test_the_block_carries_the_tag_and_the_era(self):
        g = fairnet.make("headline", payout="whole")
        self.assertIn(" | supply:halving:32EB/20000/1YB/1EB/1000s", g["name"])
        self.assertEqual((g["round_s"], g["max_supply"], g["round_reward"], g["halving_rounds"], g["tail_reward"]),
                         (1000, None, 32 * EB * U8, ERA, TAIL * U8))
        fairnet.check(g)
        self.assertEqual(fairnet.supply(g), units.SUPPLY_HALVING)
        self.assertEqual(fairnet.round_s(g), 1000)
        units.apply(g)
        self.assertEqual((units.SUPPLY, reward.ROUND_S), (units.SUPPLY_HALVING, 1000))

    def test_it_combines_with_pay_traffic_and_fees_work(self):
        # the relay pot by receipted traffic (task b4d1) and the fees by work (task e5bb) are tags of their own: they ride along with this issuance rule
        g = fairnet.make("headline", payout="whole", pay="traffic", fees="work")
        self.assertIn(" | supply:halving:32EB/20000/1YB/1EB/1000s", g["name"])
        self.assertIn("pay:traffic", g["name"])
        self.assertIn("fees:work", g["name"])
        fairnet.check(g)
        units.apply(g)
        self.assertEqual((units.SUPPLY, reward.reward(0), reward.reward(END)), (units.SUPPLY_HALVING, 32 * EB * U8, EB * U8))
        relay, stake = reward.pots(END + 5)
        self.assertEqual((relay, stake), (EB * U8 * 4 // 5, EB * U8 // 5))              # 80 % relays / 20 % stakers stay

    def test_a_forged_block_is_refused(self):
        for key, value in (("round_s", 600), ("max_supply", YB), ("round_reward", 16 * EB * U8), ("halving_rounds", 65_536),
                           ("tail_reward", 1), ("tail_reward", None)):
            g = dict(fairnet.make("headline", payout="whole"))
            g[key] = value
            with self.assertRaises(Rejected, msg=key):
                fairnet.check(g)
        g = dict(fairnet.make("headline", payout="whole"))
        del g["tail_reward"]
        with self.assertRaises(Rejected):
            fairnet.check(g)

    def test_a_developer_block_keeps_its_lab_rounds(self):
        g = fairnet.make("lab", dev=True, round_s=20)
        self.assertEqual(fairnet.round_s(g), 20)
        fairnet.check(g)

    def test_the_rule_with_two_decimals_is_refused(self):
        with self.assertRaises(Rejected):
            fairnet.make("headline", decimals=2, supply=units.SUPPLY_HALVING)

    def test_old_tags_stay_valid_with_600_s(self):
        for sp, total in ((units.SUPPLY_2_80, 2 ** 97 - 2 ** 16), (units.SUPPLY_2_82, 2 ** 16 * (2 ** 83 - 1))):
            g = fairnet.make("headline", payout="whole", supply=sp)
            fairnet.check(g)
            self.assertEqual((fairnet.round_s(g), g["round_s"], g["max_supply"], "tail_reward" in g), (600, 600, total, False))
        g = fairnet.make("headline", payout="whole", decimals=2, supply=units.SUPPLY_LEGACY)
        fairnet.check(g)
        self.assertEqual((fairnet.round_s(g), g["max_supply"]), (600, 21 * 10 ** 24 * 100))

    def test_rule_receipts_pay_exactly_the_reward_of_the_round(self):
        a, b = "aa" * 32, "bb" * 32
        for r in (0, 7, ERA, 2 * ERA + 1, END - 1, END, END + 1, 10 ** 6):
            out = reward.rule_receipts("n" * 64, r, {a: 1, b: 1}, "cd" * 32, whole=True)
            self.assertEqual(sum(q["amount"] for q in out), reward.reward(r), r)
            for q in out:
                reward.check_receipt(q, "n" * 64)

    def test_the_ledger_has_no_fixed_cap_under_this_rule(self):
        g = fairnet.make("headline", payout="whole", seed=None)
        units.apply(g)
        led = balance.Ledger(g, SigningKey(), bindings={})
        self.assertIsNone(led.max_supply())
        a = "aa" * 32
        rounds = (0, END - 1, END, 10 ** 6)                                             # before, at and far past the 1 YB line: the ledger takes the schedule
        for r in rounds:
            led.record_rule(reward.rule_receipts(led.network, r, {a: 1}, "cd" * 32, whole=True))
        self.assertEqual(led.total_supply(), sum(reward.reward(r) for r in rounds))


if __name__ == "__main__":
    unittest.main()
