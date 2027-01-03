"""The split of 25.12.2026 (task fed9, 0.128): phone A, cut off from the PC for a few hours, held 96 % of the stake in
its own view (the PC's new stake statement was covered only by rewards phone A had not seen), minted rounds alone through
the stakers' fallback («0 relays on the closing list», its own app in the background signed nothing) and certified a
CHECKPOINT alone with that money inside; back in the network it did so again (epoch 2997066, 00:01, «certified by 1
confirmers») while the PC never passed it (phone A weighed 42 % there). Two ledgers for good: every round body since 449
refused as «stakes», nobody paid.

The fix (mesh/notary.CheckpointCommittee, Ledger.cp_committee, Rounds.remembered_places, PLACE_MEMORY):
1. a checkpoint needs more than 2/3 of the stake AND at least two thirds of the chip places the node REMEMBERS (every
   place seen revealing in the last day): one device alone never fixes a state, however much it holds;
2. a round without any chip place on its list waits for a body that carries a place (the PC's, when it is back) or stays
   open (the stakers' fallback of 0.128-0.178 for a node without any remembered place is gone since task 0242, 0.179);
3. a node without memory (brand-new, or a network before its first reveal) checks the stake alone, as before.

python -I -X utf8 -m unittest discover -s tests -p test_island_checkpoint_fed9.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, beacon_pairs, feed, fund, genesis  # noqa: E402

S = 20           # the round «now» is s + 2
PHONE = 96 * 10 ** 12
PC = 4 * 10 ** 12


def staked(node, key, amount, epoch):
    """`key` holds `amount` here and has a stake statement from the epoch before `epoch` (so it weighs in `epoch`)."""
    led = node.ledger
    fund(led, key.id, amount + 10 ** 9)
    st = notary.sign_stake(key, led.network, amount, (epoch - 1) * notary.EPOCH_S)
    assert led.take_stake(st), "stake statement not taken"
    return st


class Home:
    """PC and phone A, both chip places, both stakers (phone 96 %), both saw each other's reveals around round S."""

    def __init__(self, g, with_memory=True):
        self.pc, self.phone = SigningKey(), SigningKey()
        self.places = {self.pc.id: "T:pc-tpm", self.phone.id: "A:phone-attest"}
        self.nodes = {}
        for who, key in (("pc", self.pc), ("phone", self.phone)):
            n = FakeNode(g, key)
            R = roundsmod.Rounds(n)
            R.place_of = self.places.get
            R.now = lambda t=None: S + 2
            n.rounds = R
            if with_memory:
                n.ledger.places_hook = R.remembered_places
            self.nodes[who] = n
        self.e = self.nodes["pc"].ledger.now_epoch()
        for n in self.nodes.values():
            staked(n, self.phone, PHONE, self.e)
            staked(n, self.pc, PC, self.e)
        if with_memory:
            for r in (S, S + 1):
                pairs = beacon_pairs(g["network"], [self.pc, self.phone], r)
                for n in self.nodes.values():
                    feed(n.rounds, pairs)

    def ledger(self, who):
        return self.nodes[who].ledger

    def vote(self, who, key):
        return self.ledger(who).vote_checkpoint(key, self.e)


class CheckpointNeedsThePlaces(unittest.TestCase):
    def test_remembered_places(self):
        h = Home(genesis())
        for n in h.nodes.values():
            self.assertEqual(n.rounds.remembered_places(), h.places, "both places revealed within the last day")
            self.assertEqual(n.rounds.remembered_places(S), h.places)
            self.assertEqual(n.rounds.remembered_places(S - 200), {}, "nothing revealed that long ago")
        c = h.ledger("phone").cp_committee(h.e)
        self.assertIsInstance(c, notary.CheckpointCommittee)
        self.assertEqual(c.places_total, 2)
        self.assertEqual(c.places_threshold, 2)
        self.assertGreater(c.stake_weights[h.phone.id], c.threshold, "the phone alone is above the stake threshold")

    def test_the_phone_alone_certifies_no_checkpoint_any_more(self):
        """25.12.2026, 17:39 and 00:01: «Checkpoint of epoch … certified by 1 confirmers» on phone A. The same votes, the
        stake-only committee of 0.126 still makes a certificate (the old behaviour, kept here as the proof of what went
        wrong); the checkpoint committee refuses it: one of two remembered places."""
        h = Home(genesis())
        lp = h.ledger("phone")
        body = lp.voted_body(h.e)
        v_phone = h.vote("phone", h.phone)
        self.assertIsNotNone(v_phone, "the phone is a confirmer")
        old = notary.make_cert(body, "checkpoint", [v_phone], lp.committee(h.e))
        self.assertIsNotNone(old, "stake alone: 96 % > 2/3, the island of 25.12.2026")
        new = notary.make_cert(body, "checkpoint", [v_phone], lp.cp_committee(h.e))
        self.assertIsNone(new, "one of two remembered places: no checkpoint from an island")
        # the PC refuses the lone certificate too (it remembers both places) ...
        self.assertFalse(h.ledger("pc").adopt_checkpoint(old))
        self.assertIsNone(h.ledger("pc").checkpoint)
        # ... and so does the phone itself when it gets its own lone certificate back
        self.assertFalse(lp.adopt_checkpoint(old))

    def test_both_places_make_the_checkpoint(self):
        h = Home(genesis())
        lp, lpc = h.ledger("phone"), h.ledger("pc")
        self.assertEqual(notary.cp_commitment(lp.voted_body(h.e)), notary.cp_commitment(lpc.voted_body(h.e)),
                         "the same certified state = the same checkpoint body")
        body = lp.voted_body(h.e)
        votes = [h.vote("phone", h.phone), h.vote("pc", h.pc)]
        cert = notary.make_cert(body, "checkpoint", votes, lp.cp_committee(h.e))
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 2)
        self.assertTrue(lpc.adopt_checkpoint(cert))
        self.assertEqual(lpc.checkpoint["checkpoint"]["epoch"], h.e)
        self.assertTrue(lp.adopt_checkpoint(cert))

    def test_a_place_without_stake_votes_too(self):
        """A chip place with no stake is a confirmer of the checkpoint (it is the quorum of devices); the stake part is
        still the stakers' alone."""
        h = Home(genesis())
        lp = h.ledger("phone")
        third = SigningKey()
        h.places[third.id] = "T:third"
        for n in h.nodes.values():   # the third device revealed too, without any stake
            feed(n.rounds, beacon_pairs(lp.g["network"], [third], S + 1))
        c = lp.cp_committee(h.e)
        self.assertEqual(c.places_total, 3)
        self.assertEqual(c.places_threshold, 2)
        self.assertIn(third.id, c.weights)
        self.assertEqual(c.stake_weights.get(third.id, 0), 0)
        self.assertIsNotNone(lp.vote_checkpoint(third, h.e), "a remembered place without stake may vote")
        body = lp.voted_body(h.e)
        cert = notary.make_cert(body, "checkpoint", [h.vote("phone", h.phone), lp.vote_checkpoint(third, h.e)], c)
        self.assertIsNotNone(cert, "phone (stake) + third (place) = 2 of 3 places and 96 % of the stake")
        cert2 = notary.make_cert(body, "checkpoint", [h.vote("pc", h.pc), lp.vote_checkpoint(third, h.e)], c)
        self.assertIsNone(cert2, "PC + third: 2 of 3 places but 4 % of the stake")

    def test_without_memory_the_stake_decides_as_before(self):
        """A brand-new node (nothing revealed in front of it yet) checks a checkpoint against the stake alone: the
        weak-subjectivity assumption every node always made for its first checkpoint."""
        h = Home(genesis(), with_memory=False)
        lp, lpc = h.ledger("phone"), h.ledger("pc")
        self.assertNotIsInstance(lp.cp_committee(h.e), notary.CheckpointCommittee)
        body = lp.voted_body(h.e)
        cert = notary.make_cert(body, "checkpoint", [h.vote("phone", h.phone)], lp.cp_committee(h.e))
        self.assertIsNotNone(cert)
        self.assertTrue(lpc.adopt_checkpoint(cert))


class RoundWithoutPlacesWaits(unittest.TestCase):
    def test_no_place_on_the_list_but_places_remembered(self):
        """Phone A alone, app in the background: three rounds without any chip-signed reveal, «0 relays on the closing
        list». Up to 0.126 the stakers (phone A 96 %) certified such a round; now the remembered places are the
        committee, none of them has voted, nothing is minted."""
        h = Home(genesis())
        R = h.nodes["phone"].rounds
        far = S + 40   # a round long after the last reveal, still inside PLACE_MEMORY
        R.now = lambda t=None: far + 2
        self.assertEqual(R.seen(far + 1), [], "nobody revealed around this round")
        com = R.round_committee(far, {"relays": []})
        self.assertIsInstance(com, roundsmod.PlaceCommittee, "the remembered places, not the stakers")
        self.assertEqual(com.total, 2)
        self.assertEqual(com.threshold, 2)
        self.assertEqual(com.weight([h.phone.id]), 1)   # the phone could vote, alone it never reaches the threshold
        # the stakers' fallback for a network without any chip place in the last day is GONE since task 0242 (0.179): the
        # phone of 31.12.2026 restarted with no place in memory and minted every open round through it. The committee
        # is the (empty) place committee: nobody certifies the round here, nothing is minted
        empty = Home(genesis(), with_memory=False)
        R2 = empty.nodes["phone"].rounds
        R2.now = lambda t=None: far + 2
        com2 = R2.round_committee(far, {"relays": []})
        self.assertIsInstance(com2, roundsmod.PlaceCommittee)
        self.assertFalse(com2.active, "no place at all: the stakers never certify a round")
        self.assertTrue(com2.lone)
        # and a round that carries a place is certified by its places, as always
        com3 = R.round_committee(S, {"relays": [h.pc.id]})
        self.assertIsInstance(com3, roundsmod.PlaceCommittee)
        self.assertEqual(com3.total, 2)


class CommitteeArithmetic(unittest.TestCase):
    def test_checkpoint_committee_weight(self):
        stake = notary.Committee("net", 7, {"A": 96, "B": 4})
        c = notary.CheckpointCommittee(stake, {"A": "pa", "B": "pb", "C": "pc"})
        self.assertEqual((c.total, c.threshold), (100, 67))
        self.assertEqual((c.places_total, c.places_threshold), (3, 2))
        self.assertEqual(c.weight({"A"}), 0, "one of three places: nothing, whatever the stake")
        self.assertEqual(c.weight({"A", "C"}), 96)
        self.assertEqual(c.weight({"B", "C"}), 4)
        self.assertEqual(c.weight({"A", "B", "C"}), 100)
        self.assertEqual(c.weights["C"], 0)
        self.assertTrue(c.active)
        self.assertEqual(notary.CheckpointCommittee(stake, {}).weight({"A"}), 96, "no places remembered: stake alone")
        two = notary.CheckpointCommittee(stake, {"A": "pa", "A2": "pa", "B": "pb"})
        self.assertEqual(two.places_total, 2, "two accounts of one chip are one place")
        self.assertEqual(two.weight({"A", "A2"}), 0)
        self.assertEqual(two.weight({"A", "B"}), 100)


if __name__ == "__main__":
    unittest.main()
