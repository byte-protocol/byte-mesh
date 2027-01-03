"""Name fees of the older record form (paid while no stake committee exists) join the round reward in a network with
the tag «payout:whole» (task 6042, 21.12.2026). The audit 4de8 (docs/REWARD.md §15) found them burning on the rule
account: the record carries its receipt to FEE_TO but no fee certificate, so Names.pot_fees never counted them."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import names as N, notary, reward  # noqa: E402
from tests.test_names import T0, World, price_of, sr  # noqa: E402


def payout_round(t, start, round_s):
    """The first round that opens at or after the end of the epoch after t's epoch (the rule of pot_fees)."""
    return reward.round_of((notary.epoch_of(t) + 1) * notary.EPOCH_S + round_s - 1, start, round_s)


class OlderFormFeesJoinTheReward(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.n = self.w.names()

    def test_without_the_tag_nothing_changes(self):
        self.assertEqual(self.n.add(self.w.claim(0, "wanderer")), "new")
        start = T0 - 7 * 600
        self.assertEqual(sum(self.n.pot_fees(r, start) for r in range(0, 30)), 0)

    def test_the_fee_is_paid_out_by_the_first_round_after_the_next_epoch_boundary(self):
        r = self.w.claim(0, "wanderer")
        self.assertEqual(self.n.add(r), "new")
        start = T0 - 7 * 600                       # 10-minute rounds = epochs
        pr = payout_round(r["t"], start, 600)
        self.assertEqual(pr, 8, "t lies in round 7 = its epoch; the next epoch ends two rounds later... first round at or after it")
        self.assertEqual(self.n.pot_fees(pr, start, older=True), price_of("wanderer"))
        self.assertEqual([self.n.pot_fees(x, start, older=True) for x in range(0, 30) if x != pr], [0] * 29)
        # lab rounds of 20 s: the same boundary, a different round number
        start = T0 - 100
        pr = payout_round(r["t"], start, 20)
        self.assertEqual(self.n.pot_fees(pr, start, 20, older=True), price_of("wanderer"))
        self.assertEqual(self.n.pot_fees(pr - 1, start, 20, older=True), 0)
        self.assertEqual(self.n.pot_fees(pr + 1, start, 20, older=True), 0)

    def test_renewals_count_too_and_fees_to_the_team_or_free_names_do_not(self):
        a = self.w.keys[0]
        self.assertEqual(self.n.add(self.w.claim(0, "dauer")), "new")
        fee = self.w.ledgers[0].pay(N.FEE_TO, price_of("dauer"))
        self.assertEqual(self.n.add(sr(a, "renew", "dauer", fee=fee)), "new")
        team = self.w.ledgers[1].pay(N.TEAM_ACCOUNT, price_of("alt"))      # the Team fee of before 15.12.2026
        self.assertEqual(self.n.add(sr(self.w.keys[1], "claim", "alt", fee=team)), "new")
        free = N.free_names(self.w.keys[2].id)[0]
        self.assertEqual(self.n.add(sr(self.w.keys[2], "claim", free)), "new")   # free name: no fee at all
        start = T0 - 7 * 600
        pr = payout_round(T0, start, 600)
        self.assertEqual(self.n.pot_fees(pr, start, older=True), 2 * price_of("dauer"))
        self.assertEqual(sum(self.n.pot_fees(x, start, older=True) for x in range(0, 30)), 2 * price_of("dauer"))

    def test_every_node_holding_the_record_names_the_same_round(self):
        r = self.w.claim(0, "wanderer")
        other = self.w.names(1)
        self.assertEqual((self.n.add(r), other.add(r)), ("new", "new"))
        start = T0 - 3 * 600
        self.assertEqual([self.n.pot_fees(x, start, older=True) for x in range(0, 12)],
                         [other.pot_fees(x, start, older=True) for x in range(0, 12)])


if __name__ == "__main__":
    unittest.main()
