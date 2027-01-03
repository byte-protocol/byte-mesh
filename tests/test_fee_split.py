"""Tests: the round reward apart in issuance and fees (task e5bb, owner 26.12.2026 17:50). A round pays out reward(r) + fees
as one pot; every rule receipt is the same share of both, so its fee part is derived from the chip alone (reward.fee_part):
no new field, no consensus change. rounds.Rounds keeps the fee part of what the rule paid to me by role, day and round."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import reward  # noqa: E402
from mesh import rounds as roundsmod  # noqa: E402


class FeePart(unittest.TestCase):
    def test_no_fees_is_all_issuance(self):
        for q in reward.rule_receipts("n", 5, {"a": 1, "b": 3}, "00", {"s": 10}):
            self.assertEqual(reward.fee_part(q), 0)

    def test_fee_part_is_the_share_of_the_pot(self):
        r = 7
        fees = reward.reward(r) // 4          # a quarter on top: 20 % of the pot are fees
        out = reward.rule_receipts("n", r, {"a": 1, "b": 3}, "00", {"s": 10}, fees=fees)
        pot = reward.reward(r) + fees
        for q in out:
            self.assertEqual(reward.fee_part(q), q["amount"] * fees // pot)
            self.assertLessEqual(reward.fee_part(q), q["amount"])
        part = sum(reward.fee_part(q) for q in out)
        paid = sum(q["amount"] for q in out)
        self.assertAlmostEqual(part / paid, fees / pot, places=6)
        # the fee parts never sum to more than the fees themselves: the issuance side is never below reward(r)
        self.assertLessEqual(part, fees)
        self.assertGreaterEqual(paid - part, reward.reward(r) - 4)

    def test_route_and_foreign_input_is_zero(self):
        q = {"amount": 100, "chip": {"role": "route", "round": 3, "fees": 50}}
        self.assertEqual(reward.fee_part(q), 0)
        self.assertEqual(reward.fee_part({"amount": 100, "chip": {"role": "relay", "round": 3, "fees": "5"}}), 0)
        self.assertEqual(reward.fee_part({"amount": 100, "chip": {"role": "relay", "round": 3, "fees": -5}}), 0)
        self.assertEqual(reward.fee_part({"amount": 100}), 0)
        self.assertEqual(reward.fee_part(None), 0)

    def test_whole_and_start(self):
        r = 3
        fees = reward.reward(r)               # fees as big as the reward: half of every receipt
        for whole in (False, True):
            for q in reward.rule_receipts("n", r, {"a": 1}, "00", {}, fees=fees, whole=whole):
                self.assertAlmostEqual(reward.fee_part(q) / q["amount"], 0.5, places=6)


class Totals(unittest.TestCase):
    def rounds(self):
        R = roundsmod.Rounds.__new__(roundsmod.Rounds)
        R.lock = threading.RLock()
        R.paid_roles, R.paid_total, R.paid_known, R.paid_days, R.paid_out = {}, 0, True, {}, {}
        R.paid_fee_roles, R.paid_fee_days, R.paid_out_fee, R.paid_out_roles = {}, {}, {}, {}
        R.start, R.round_s = int(time.time()) - 86400, 600
        R.k = type("K", (), {"account": type("A", (), {"id": "me"})(), "ledger": None})()
        return R

    def test_totals_days_rounds_and_take_back(self):
        R = self.rounds()
        r = 100
        fees = reward.reward(r)               # half of each receipt
        q = {"from": reward.RULE_ACCOUNT, "to": "me", "amount": 1000, "reference": f"reward:{r}",
             "chip": {"role": "relay", "round": r, "fees": fees}}
        iss = dict(q, chip={"role": "confirm", "round": r})
        R._paid_add([q, iss])
        p = R.paid_periods()
        self.assertEqual(p["reward"]["total"], "1000")
        self.assertEqual(p["reward"]["fees"]["total"], "500")
        self.assertEqual(p["stake"]["fees"]["total"], "0")
        self.assertEqual(R.paid_out_fee[r], {"relay": 500})
        R._paid_add([q], sign=-1)
        self.assertEqual(R.paid_periods()["reward"]["fees"]["total"], "0")
        self.assertNotIn(r, R.paid_out_fee)


if __name__ == "__main__":
    unittest.main()
