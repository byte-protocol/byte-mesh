"""A fork under a checkpoint heals (30.12.2026, task c95d; release checklist R12).

Found live: round 208 of the network 09261068 was certified TWICE, by the PC alone (one place, the island chain of
phone B) and by the entry point with phone A (two places). The entry point's checkpoint covers the round, so its
`on_link` never handed that certificate over again (`since = _pruned()`), and the PC, whose own checkpoint was older,
kept the weaker one for good. The two ledgers then differed by one round's money, the PC could not cover phone A's stake
statements any more (take_stake: lots <= certified money), parked only the newest, and from round 213 on every proposal
failed with «the proposer's inputs do not verify here (stakes)»: nothing was certified for 13 hours.

1. `Rounds.on_link` hands a new peer the HEAL_BACK certificates below the checkpoint too (once per peer and run), so the
   fork choice at the peer sees the stronger one.
2. `Ledger._park_stake` keeps the last STAKE_WAIT_PER_ACCOUNT statements of an account, not only the newest, so the
   healed node takes all of them in order and derives the stakes of every open round like the others.

python -I -X utf8 -m unittest discover -s tests -p test_fork_under_checkpoint.py
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, reward, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, fund, genesis  # noqa: E402
from tests.test_round_island import IslandComesBack, minted, place_nodes  # noqa: E402
from tests.test_round_places import Link, S  # noqa: E402


class Heal(unittest.TestCase):
    def test_a_checkpoint_does_not_keep_the_stronger_certificate_from_the_forked_peer(self):
        run = IslandComesBack()._run_round
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        A, B, C = Rs
        together = run(S, [A, B], Rs)
        alone = run(S, [C], Rs)
        self.assertEqual(len(together["votes"]), 2)
        self.assertIsNone(alone, "since task 0242 the island certifies nothing alone: round S waits open there")
        self.assertIn(S, C.open)
        self.assertNotEqual(minted(nodes[2]), minted(nodes[0]))
        # A's checkpoint covers round S and the rounds after it
        A._pruned = lambda: S + 3
        link = Link()
        link.peer = {"id": "cc" * 32}
        A.on_link(link)
        sent = [m["cert"] for m in link.out if m.get("type") == "round"]
        self.assertEqual([c["round"]["round"] for c in sent], [S], "the certificate under the checkpoint goes over once")
        self.assertTrue(C.take_round_cert(sent[0]), "the certificate under A's checkpoint reaches the island and is taken")
        self.assertEqual(minted(nodes[2]), minted(nodes[0]), "the island holds the majority's money now")
        again = Link()
        again.peer = {"id": "cc" * 32}
        A.on_link(again)
        self.assertEqual([m for m in again.out if m.get("type") == "round"], [], "not twice for one peer")

    def test_the_hand_over_is_bounded_and_skips_what_the_checkpoint_does_not_cover(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        A = Rs[0]
        cert = IslandComesBack()._run_round(S, [A, Rs[1]], Rs)
        for s in range(S + 1, S + 1 + roundsmod.HEAL_BACK + 10):
            A.certs[s] = dict(cert, round=dict(cert["round"], round=s))
        A._pruned = lambda: S + 1 + roundsmod.HEAL_BACK + 5
        link = Link()
        link.peer = {"id": "dd" * 32}
        A.on_link(link)
        got = [m["cert"]["round"]["round"] for m in link.out if m.get("type") == "round"]
        pruned = A._pruned()
        self.assertEqual(len(got), len(set(got)), "no round twice")
        newer = [r for r in got if r > pruned]
        healed = [r for r in got if r <= pruned]
        self.assertEqual(newer, list(range(pruned + 1, pruned + 5)), "the ordinary hand-over of the rounds above the checkpoint")
        self.assertEqual(healed[0], pruned - roundsmod.HEAL_BACK + 1, "HEAL_BACK rounds below it, no more")
        self.assertEqual(healed, sorted(healed))
        self.assertLessEqual(len(healed), roundsmod.HEAL_BACK)


class ParkedStakes(unittest.TestCase):
    def test_all_statements_of_the_hours_in_between_are_taken_in_order(self):
        g = genesis()
        n = FakeNode(g)
        k = SigningKey()
        unit = reward.UNITS_PER_BYTE
        t0 = int(time.time()) - 5 * notary.EPOCH_S * 12
        fund(n.ledger, k.id, 100 * unit)
        # renewals of one lot (same lots, newer t: Ledger.renew_stake), the last one with a second lot on top
        lots = [{"id": "lot-a", "amount": 110 * unit, "t": t0, "until": None}]
        sts = []
        for i in range(5):
            if i == 4:
                lots = lots + [{"id": "lot-b", "amount": 40 * unit, "t": t0 + i * notary.EPOCH_S * 2, "until": None}]
            sts.append(notary.sign_lots(k, g["network"], t0 + i * notary.EPOCH_S * 2, [dict(x) for x in lots]))
        for st in sts:
            self.assertFalse(n.ledger.take_stake(st))
        self.assertGreaterEqual(len([1 for a, t in n.ledger.stake_wait if a == k.id]), 4, "more than the newest is parked")
        fund(n.ledger, k.id, 100 * unit)   # (200 now) the healed list covers them all
        took = n.ledger.retry_stakes()
        self.assertEqual([x["t"] for x in took], [s["t"] for s in sts[-len(took):]], "oldest first, in order")
        self.assertEqual([x["t"] for x in n.ledger.stakes[k.id]], [x["t"] for x in took])
        self.assertGreaterEqual(len(took), 4)

    def test_one_account_parks_at_most_the_per_account_limit(self):
        from mesh import balance
        g = genesis()
        n = FakeNode(g)
        k = SigningKey()
        unit = reward.UNITS_PER_BYTE
        t0 = int(time.time()) - 100 * notary.EPOCH_S
        for i in range(balance.STAKE_WAIT_PER_ACCOUNT + 5):
            n.ledger.take_stake(notary.sign_stake(k, g["network"], 10 * unit, t0 + i * notary.EPOCH_S))
        mine = [t for a, t in n.ledger.stake_wait if a == k.id]
        self.assertEqual(len(mine), balance.STAKE_WAIT_PER_ACCOUNT)
        self.assertEqual(max(mine), t0 + (balance.STAKE_WAIT_PER_ACCOUNT + 4) * notary.EPOCH_S, "the newest stay")


if __name__ == "__main__":
    unittest.main()
