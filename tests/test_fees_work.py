"""Fees by work, apart from the issuance (owner 26.12.2026 18:23, variant A of docs/FEES-VARIANTS.md, task e5bb; docs/REWARD.md §36).

- Tag «fees:work» (fairnet.fees_work), needs payout:whole; only then the fees are paid apart. Every older network keeps its one pot.
- The issuance is paid as always (place lot / pay:traffic); the fees go 20 % to the stakers by stake and 80 % to the relays by
  their WORK weight only (wage tickets, or the receipted traffic with pay:traffic): no free place lot, nothing for a place that
  forwarded nothing.
- A round without any work gives the relay part of the fees to the stakers; nobody staked: all to the relays by work; neither: equal.
- Nothing is stranded and nothing minted beyond reward + fees; every receipt passes reward.check_receipt; fee_part is exact.
- The same arithmetic under every supply rule (2^80 halving, the flat 1 YB rule of task 2b49, which is 0 after round 99,999: fees only).

python -I -X utf8 -m unittest discover -s tests -t . -p test_fees_work.py
"""
import os
import secrets
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, lottery, reward  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

NET = "net-e5bb-fees"
R = 7
B = lottery.MIN_LOT


def places(n=4):
    accs = sorted(SigningKey().id for _ in range(n))
    return accs, {a: f"L:chip-{i}" for i, a in enumerate(accs)}.get


def rec(payer, to, amount, counter=1, r=R):
    return {"network": NET, "from": payer, "to": to, "amount": amount, "counter": counter,
            "reference": lottery.relay_reference(r, secrets.token_hex(8))}


def derive(relays, place_of, fees, stakes=None, payouts=(), receipts=(), traffic_rule=False, work=True, r=R):
    seed = secrets.token_bytes(32)
    tr = lottery.traffic_by_account(receipts, r, place_of) if traffic_rule else None
    with mock.patch.object(lottery, "payouts_of", lambda *a, **k: list(payouts)):   # the drawn wage tickets: (relay, amount, hops)
        return lottery.derive(NET, r, seed, relays, [], place_of, stakes or {}, True, fees, True, True, tr, traffic_rule, work)


def by_part(rr, part):
    out = {}
    for q in rr:
        if (q["chip"].get("part") == "fees") == (part == "fees") and q["chip"]["role"] != "route":
            out[q["to"]] = out.get(q["to"], 0) + q["amount"]
    return out


class Rule(unittest.TestCase):
    def setUp(self):
        self.accs, self.pl = places(4)
        self.fees = 1000 * 10 ** 6

    def test_fees_follow_the_work_not_the_place(self):
        a = self.accs
        payouts = [(a[0], 300, 1), (a[1], 100, 1)]        # wage tickets paid out to two relays of the four places
        stakes = {a[2]: 5, a[3]: 15}
        rr = derive(a, self.pl, self.fees, stakes, payouts)
        fee = by_part(rr, "fees")
        relay_fee, stake_fee = reward.fee_pots(self.fees)
        self.assertEqual(sum(fee.values()), self.fees, "the whole fees are paid out")
        # a[2] and a[3] forwarded nothing: their fees are exactly the staker share
        self.assertAlmostEqual((fee[a[2]] + fee[a[3]]) / self.fees, 0.2, places=6)
        self.assertAlmostEqual(fee[a[0]] / relay_fee, 0.75, places=6)
        self.assertAlmostEqual(fee[a[1]] / relay_fee, 0.25, places=6)
        self.assertEqual(relay_fee + stake_fee, self.fees)
        for q in rr:
            reward.check_receipt(q, NET)
            self.assertEqual(reward.fee_part(q), q["amount"] if q["chip"].get("part") == "fees" else 0)

    def test_issuance_keeps_the_place_lot(self):
        a = self.accs
        rr = derive(a, self.pl, self.fees, {}, [(a[0], 300, 1)])
        iss = by_part(rr, "issuance")
        self.assertEqual(sorted(iss), a, "every chip place still earns issuance")
        self.assertEqual(sum(iss.values()), reward.reward(R), "the issuance is exactly the round reward")
        self.assertEqual(set(by_part(rr, "fees")), {a[0]}, "nobody staked: the fees all go to the one that worked")

    def test_round_without_work_gives_the_relay_fees_to_the_stakers(self):
        a = self.accs
        rr = derive(a, self.pl, self.fees, {a[2]: 1, a[3]: 3})
        fee = by_part(rr, "fees")
        self.assertEqual(sum(fee.values()), self.fees)
        self.assertEqual(set(fee), {a[2], a[3]})
        self.assertAlmostEqual(fee[a[3]] / fee[a[2]], 3, places=3)

    def test_nobody_worked_nobody_staked_is_equal(self):
        rr = derive(self.accs, self.pl, self.fees)
        fee = by_part(rr, "fees")
        self.assertEqual(sorted(fee), self.accs)
        self.assertEqual(sum(fee.values()), self.fees)
        self.assertLessEqual(max(fee.values()) - min(fee.values()), 1)

    def test_no_fees_no_fee_receipts(self):
        rr = derive(self.accs, self.pl, 0, {self.accs[0]: 1}, [(self.accs[1], 50, 1)])
        self.assertFalse(by_part(rr, "fees"))
        self.assertEqual(sum(q["amount"] for q in rr if q["chip"]["role"] != "route"), reward.reward(R))

    def test_with_pay_traffic_the_work_is_the_receipted_traffic(self):
        a = self.accs
        payer = SigningKey().id
        rcs = [rec(payer, a[0], 10 * B, 1), rec(payer, a[1], 30 * B, 2)]
        rr = derive(a, self.pl, self.fees, {a[3]: 1}, receipts=rcs, traffic_rule=True)
        fee = by_part(rr, "fees")
        self.assertNotIn(a[2], fee)
        self.assertGreater(fee[a[1]], fee[a[0]])
        self.assertEqual(sum(fee.values()), self.fees)
        # a quiet round: the issuance splits equally (§32), the fees have no work: all to the stakers
        quiet = derive(a, self.pl, self.fees, {a[3]: 1}, traffic_rule=True)
        self.assertEqual(set(by_part(quiet, "fees")), {a[3]})
        self.assertEqual(sorted(by_part(quiet, "issuance")), a)

    def test_the_old_one_pot_rule_is_untouched(self):
        a = self.accs
        old = lottery.derive(NET, R, b"\x01" * 32, a, [], self.pl, {a[3]: 1}, True, self.fees, True, True)
        again = lottery.derive(NET, R, b"\x01" * 32, a, [], self.pl, {a[3]: 1}, True, self.fees, True, True, None, False, False)
        self.assertEqual(old, again)
        for q in old:
            self.assertNotIn("work", q["chip"])
        self.assertEqual(sum(q["amount"] for q in old), reward.reward(R) + self.fees)

    def test_deterministic_and_checked(self):
        a = self.accs
        seed = b"\x07" * 32
        args = (NET, R, seed, a, [], self.pl, {a[2]: 3}, True, self.fees, True, True, None, False, True)
        one = lottery.derive(*args)
        self.assertEqual(one, lottery.derive(*args))
        # a forged fee receipt: a pot that follows neither side is refused
        q = dict(next(x for x in one if x["chip"].get("part") == "fees"))
        q["chip"] = dict(q["chip"], pot=q["chip"]["pot"] + 1)
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(q, NET)
        # fees:work without payout:whole is not a rule
        with self.assertRaises(ValueError):
            reward.rule_receipts(NET, R, {a[0]: 1}, "00", {}, None, 10, False, {})
        # a «part» without «work» is refused
        q2 = dict(next(x for x in one if x["chip"].get("part") == "fees"))
        c = dict(q2["chip"])
        c.pop("work")
        q2["chip"] = c
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(q2, NET)

    def test_fees_only_after_the_issuance_ended(self):
        # 1 YB flat rule (task 2b49): from round 100,000 the issuance is 0 and only fees are paid; fees:work works the same
        a = self.accs
        rr = lottery.derive(NET, 5, b"\x02" * 32, a, [], self.pl, {a[3]: 1}, True, self.fees, True, True, None, False, True)
        self.assertTrue(by_part(rr, "fees"))
        if reward.reward(5) == 0:
            self.assertFalse(by_part(rr, "issuance"))


class InTheLedger(unittest.TestCase):
    """The mint bound of the ledger (balance._rule_covers) takes the issuance and the fee receipts of one round in any order."""

    def test_issuance_and_fees_in_any_order(self):
        from mesh import balance, units
        from tests.test_audit_gaps import fund
        units.apply(fairnet.make("fees apart", start=1_800_000_000, dev=True, round_s=20, payout="whole", fees="work", seed=None))   # the money rules of this block, whatever an earlier module configured (task 0df5)
        a, pl = places(4)
        fees = 1000 * 10 ** 6
        rr = derive(a, pl, fees, {a[3]: 2}, [(a[0], 300, 1)])
        self.assertTrue(by_part(rr, "fees") and by_part(rr, "issuance"))
        for order in (rr, list(reversed(rr))):
            g = fairnet.make("fees apart", start=1_800_000_000, dev=True, round_s=20, payout="whole", fees="work",
                             seed=None)
            led = balance.Ledger(g, SigningKey())
            fund(led, reward.RULE_ACCOUNT, fees)   # the fees the name payers paid into the rule account
            rcs = [dict(q, network=g["network"]) for q in order]
            for q in rcs:
                q["sig"] = reward._proof(q)
            new = led.record_rule(rcs)
            self.assertEqual(len(new), len(rr), "every receipt of both parts is covered")
            self.assertEqual(sum(q["amount"] for q in new if q["chip"]["role"] != "route"), reward.reward(R) + fees)


class Tag(unittest.TestCase):
    def test_tag_in_the_name_and_needs_whole(self):
        g = fairnet.make("Fees by work", start=1_800_000_000, payout="whole", fees="work")
        self.assertTrue(fairnet.fees_work(g))
        self.assertIn("fees:work", g["name"])
        fairnet.check(g)
        self.assertFalse(fairnet.fees_work(fairnet.make("Fees by work", start=1_800_000_000, payout="whole")))
        with self.assertRaises(Exception):
            fairnet.make("Fees by work", start=1_800_000_000, payout=None, fees="work")
        bad = dict(g, name=g["name"].replace(" | fees:work", ""))
        with self.assertRaises(Exception):
            fairnet.check(bad)


if __name__ == "__main__":
    unittest.main()
