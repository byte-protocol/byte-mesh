"""Two islands (task 4ce2, 26.12.2026; rewritten for task 0242, 31.12.2026): the PC and phone A, cut off from each other
at the start of the network of 17:00 (the phone's tunnel was down), each certified round 0 alone and paid itself the whole
round (12.09 PB each). Task 4ce2 ranked the two lone certificates the same everywhere (more distinct places, then the
smaller digest). Since task 0242 (0.179, docs/REWARD.md §39) an island of one place certifies NOTHING: its committee knows
fewer than MIN_PLACES places, the round waits open, nothing is minted; the rounds after the two meet certify 2 of 2. What
stays from 4ce2: a full certificate is never replaced by a lone one (an old node's or a forged one), and a certificate
nobody of the committee signed changes nothing.
python -I -X utf8 -m unittest discover -s tests -t . -p test_islands_4ce2.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import beacon_pairs, certify, feed, genesis, lap_end, two_phase  # noqa: E402
from tests.test_round_island import S, minted, place_nodes  # noqa: E402
from tests.test_round_places import old_lone_cert  # noqa: E402


def two_islands():
    """Two chip places that saw only their own beacons for the rounds around S: each settles S alone, nobody certifies."""
    g = genesis()
    nodes, places, Rs = place_nodes(g, 2)
    for R, x in zip(Rs, nodes):
        feed(R, beacon_pairs(g["network"], [x.account], S + 1))
        R.settle(S)
    return g, nodes, places, Rs[0], Rs[1]


class TwoIslands(unittest.TestCase):
    def test_two_islands_certify_nothing_alone_and_the_rounds_after_the_meeting_certify(self):
        g, nodes, places, A, B = two_islands()
        for R in (A, B):
            com = R.round_committee(S, R.open[S])
            self.assertTrue(com.lone, "one place known (its own): lone")
            self.assertEqual((com.total, com.threshold), (1, 2))
            self.assertIsNone(two_phase(R, [], S), "an island certifies nothing (4ce2: it certified round 0 alone)")
            self.assertNotIn(S, R.certs)
            self.assertIn(S, R.open)
            self.assertEqual(minted(R.k), [], "nothing minted from an island")
        # they meet: the beacons of the rounds after that reach both, those rounds certify 2 of 2 (round S itself stays
        # open: each heard the other's commitment of S late, the limit named in mesh/rounds.py; nobody is paid for it)
        s2 = S + 3
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], s2 + 1)
        for R in (A, B):
            feed(R, pairs)
            R.now = lambda t=None: s2 + 2
            R.clock = lap_end(R, s2)
            R.settle(s2)
            self.assertFalse(R.round_committee(s2, R.open[s2]).lone)
        cert = two_phase(A, [B], s2)
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 2)
        for R in (A, B):
            R.take_round_cert(cert)
        self.assertEqual(minted(A.k), minted(B.k), "the same rule receipts on both")
        self.assertEqual(A.k.ledger.total_supply(), B.k.ledger.total_supply())
        self.assertTrue(minted(A.k))

    def test_a_full_certificate_is_never_replaced_by_an_island_and_heals_it(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        everybody = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        feed(Rs[0], everybody)
        feed(Rs[1], everybody)
        feed(Rs[2], beacon_pairs(g["network"], [nodes[2].account], S + 1))   # C alone
        certify(Rs[0], S, [nodes[0].account, nodes[1].account])   # 2 of 3 places: full
        Rs[2].settle(S)
        full = Rs[0].certs[S]
        lone = old_lone_cert(Rs[2], S, nodes[2].account)             # what an island of 0.178 would have made
        self.assertEqual((len(full["votes"]), len(lone["votes"])), (2, 1))
        self.assertFalse(Rs[2].take_round_cert(lone), "the island itself takes no lone certificate (0.178: it made one)")
        self.assertNotIn(S, Rs[2].certs)
        self.assertFalse(Rs[0].take_round_cert(lone), "a full certificate stays")
        self.assertIs(Rs[0].certs[S], full)
        self.assertTrue(Rs[2].take_round_cert(full), "the island takes the full certificate")
        self.assertNotIn(S, Rs[2].open)
        self.assertEqual(minted(Rs[0].k), minted(Rs[2].k))
        self.assertEqual(Rs[2].k.ledger.total_supply(), Rs[0].k.ledger.total_supply())

    def test_a_certificate_signed_by_nobody_of_the_committee_changes_nothing(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        A, B = Rs
        everybody = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        feed(A, everybody)
        feed(B, everybody)
        certify(A, S, [nodes[0].account, nodes[1].account])
        ca = A.certs[S]
        stranger = SigningKey()
        rid = roundsmod.round_rid(S, ca.get("slot"))
        fake = dict(ca, round=dict(ca["round"], seed="00" * 32),
                    votes=[notary.sign_vote(stranger, A.network, A.epoch(S), rid, A.digest(dict(ca["round"], seed="00" * 32)))])
        self.assertFalse(A.take_round_cert(fake))
        self.assertIs(A.certs[S], ca)
        self.assertEqual(len(minted(A.k)), 2)


if __name__ == "__main__":
    unittest.main()
