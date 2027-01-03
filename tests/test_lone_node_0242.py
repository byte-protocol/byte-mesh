"""One device never certifies alone (task 0242, 31.12.2026, docs/REWARD.md §39, MIN_PLACES = 2).

What happened: a phone that had never linked to anybody (network 09261068, task ae51) restarted with no place in memory,
held rounds 297-365 open, fell to the stakers' committee of its own list (itself alone), minted every open round alone
(32 EB each to itself, digests unlike the network's) and ten minutes later certified a checkpoint «by 1 confirmers»:
with ONE remembered place the checkpoint quorum was ceil(2·1/3) = 1 of 1, so §30 («one device never fixes a state») did
not bite. The rule now: a node that knows fewer than MIN_PLACES distinct attested chip places (remembered from the last
day or on the body's closing list) has a `lone` committee that certifies nothing, never falls back to the stakers, gives no
checkpoint vote and waits for a link or a resync. The network start keeps working: two devices that reveal in one round
see two places each and certify 2 of 2 from round 0 on.

python -I -X utf8 -m unittest discover -s tests -p test_lone_node_0242.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, reward, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import ROUND_S, FakeNode, beacon_pairs, feed, fund, genesis, lap_end, two_phase  # noqa: E402

STAKE = 10 ** 15


def device(g, places, key=None):
    """A node with a chip place (lab place) and the checkpoint quorum hook of the real node (node.py: places_hook)."""
    n = FakeNode(g, key)
    R = roundsmod.Rounds(n)
    R.place_of = places.get
    n.rounds = R
    n.ledger.places_hook = R.remembered_places
    return n


def at(nodes, s, lap=0):
    """Every clock late in a lap of round s: the round is due, any place may propose (tests.test_audit_gaps.lap_end).
    `lap` > 0: that many laps later (a place proposes once per slot; after a lap alone the next lap brings a new slot)."""
    for n in nodes:
        n.rounds.now = lambda t=None, s=s: s + 2
        end = lap_end(n.rounds, s)
        n.rounds.clock = lambda end=end, lap=lap: end() + lap * ROUND_S * roundsmod.PROPOSER_SPREAD


def reveal(net, nodes, keys, r):
    """The chip places `keys` commit and reveal for round r; every node in `nodes` hears it (one pair per key)."""
    pairs = beacon_pairs(net, keys, r)
    for n in nodes:
        feed(n.rounds, pairs)


def staked(node, key, amount):
    """`key` holds `amount` in this node's list and has a live stake statement from the epoch before (it weighs now)."""
    led = node.ledger
    fund(led, key.id, amount + 10 ** 9)
    e = led.now_epoch()
    st = notary.sign_stake(key, led.network, amount, (e - 1) * notary.EPOCH_S)
    assert led.take_stake(st), "stake statement not taken"
    return e


def minted(node, s=None):
    return sorted((q["to"], q["amount"]) for q in node.ledger.entries()
                  if reward.is_rule(q) and (s is None or q["chip"]["round"] == s))


def certify_round(nodes, s, lap=0):
    """Round s settled on every node and certified by the first place to propose; everybody takes the certificate.
    Returns the certificate (or None)."""
    at(nodes, s, lap)
    for n in nodes:
        n.rounds.settle(s)
    P = nodes[0].rounds
    cert = two_phase(P, [n.rounds for n in nodes[1:]], s)
    if cert is not None:
        for n in nodes:
            n.rounds.take_round_cert(cert)
    return cert


class NetworkStartWithTwoDevices(unittest.TestCase):
    """The owner's condition: the network start must keep working. Two devices, nobody else, from round 0 on."""

    def test_two_places_certify_round_zero_and_the_rounds_after(self):
        g = genesis()
        a, b = SigningKey(), SigningKey()
        places = {a.id: "A:phone-a", b.id: "T:pc-tpm"}
        A, B = device(g, places, a), device(g, places, b)
        for r in range(0, 5):
            reveal(g["network"], (A, B), [a, b], r)
        for s in (0, 1, 2):
            for n in (A, B):
                com = n.rounds.round_committee(s, None)
                self.assertFalse(com.lone, f"round {s}: two places known")
                self.assertEqual((com.total, com.threshold), (2, 2), "2 of 2: both devices sign every round")
                self.assertFalse(n.rounds.lone(s))
            cert = certify_round([A, B], s)
            self.assertIsNotNone(cert, f"round {s} of the new network certified by its two places")
            self.assertEqual(len(cert["votes"]), 2)
            self.assertIn(s, A.rounds.certs)
            self.assertIn(s, B.rounds.certs)
            self.assertEqual(A.rounds.digest(A.rounds.certs[s]["round"]), B.rounds.digest(B.rounds.certs[s]["round"]))
            self.assertEqual(minted(A, s), minted(B, s), f"round {s}: the same rule receipts on both devices")
            self.assertTrue(minted(A, s), f"round {s}: the rule paid the places")
        # no checkpoint vote is refused here either: two places remembered, the quorum of devices is complete
        for n, k in ((A, a), (B, b)):
            staked(n, a, STAKE)
            staked(n, b, STAKE)
        e = A.ledger.now_epoch()
        c = A.ledger.cp_committee(e)
        self.assertEqual((c.places_total, c.lone), (2, False))
        self.assertIsNotNone(A.ledger.vote_checkpoint(a, e))

    def test_before_the_second_device_reveals_nothing_certifies(self):
        """The first device of a brand-new network sees only itself in round 0: it waits (lone), it does not mint round 0
        alone. Once the second device's reveal arrives, round 0 is certified by both."""
        g = genesis()
        a, b = SigningKey(), SigningKey()
        places = {a.id: "A:phone-a", b.id: "T:pc-tpm"}
        A, B = device(g, places, a), device(g, places, b)
        pa = {r: beacon_pairs(g["network"], [a], r) for r in range(0, 3)}
        for r in range(0, 3):
            feed(A.rounds, pa[r])                 # A alone so far
        at((A,), 0)
        A.rounds.settle(0)
        com = A.rounds.round_committee(0, A.rounds.open[0])
        self.assertTrue(com.lone)
        self.assertEqual((com.total, com.threshold), (1, 2))
        self.assertIsNone(two_phase(A.rounds, [], 0), "one device: no certificate")
        self.assertNotIn(0, A.rounds.certs)
        self.assertEqual(minted(A), [])
        # B's beacon of round 0 arrives (the history a new link hands over): two places, round 0 certifies
        for r in range(0, 3):
            pairs = beacon_pairs(g["network"], [b], r)
            feed(A.rounds, pairs)
            feed(B.rounds, pa[r])
            feed(B.rounds, pairs)
        self.assertFalse(A.rounds.lone(0))
        cert = certify_round([B, A], 0, lap=1)   # A proposed in its slot of lap 0 alone; the next lap brings new slots
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 2)
        self.assertEqual(minted(A, 0), minted(B, 0))
        self.assertTrue(minted(A, 0))


class OneDeviceAloneSettlesNothing(unittest.TestCase):
    """The phone of 31.12.2026: never linked, the only staker of its own list, every open round and a checkpoint to itself."""

    def _alone(self, with_own_reveals=True):
        g = genesis()
        k = SigningKey()
        places = {k.id: "A:phone-alone"}
        n = device(g, places, k)
        if with_own_reveals:
            for r in range(5, 12):
                reveal(g["network"], (n,), [k], r)
        at((n,), 10)   # the clock at round 10: the reveals lie inside PLACE_MEMORY (86 rounds of the lab network)
        e = staked(n, k, STAKE)
        return g, k, n, e

    def test_one_remembered_place_certifies_no_round_and_never_the_stakers(self):
        g, k, n, e = self._alone()
        R = n.rounds
        self.assertEqual(R.remembered_places(10), {k.id: "A:phone-alone"}, "it remembers itself alone")
        self.assertTrue(R.lone(10))
        for s in (8, 9, 10):
            at((n,), s)
            com = R.round_committee(s, None)
            self.assertIsInstance(com, roundsmod.PlaceCommittee, "never the stakers' committee of its own list")
            self.assertTrue(com.lone)
            self.assertEqual((com.total, com.threshold), (1, 2), "the threshold stays at two places: unreachable alone")
            self.assertTrue(com.active, "the round waits open (it is not «empty»)")
            R.settle(s)
            self.assertIn(s, R.open)
            self.assertIsNone(two_phase(R, [], s), f"round {s}: no certificate alone")
            self.assertNotIn(s, R.certs)
        self.assertEqual(minted(n), [], "nothing minted from the island")
        self.assertIn("lone", [ev[2].get("how") for ev in n.events], "the History says why the round waits")
        # the proof of what went wrong: the stake committee alone would have let this device certify
        self.assertIn(k.id, n.ledger.committee(e).weights)
        self.assertGreaterEqual(n.ledger.committee(e).weight([k.id]), n.ledger.committee(e).threshold)

    def test_one_remembered_place_sets_no_checkpoint(self):
        g, k, n, e = self._alone()
        c = n.ledger.cp_committee(e)
        self.assertIsInstance(c, notary.CheckpointCommittee)
        self.assertEqual((c.places_total, c.places_threshold), (1, 1), "ceil(2/3) of one place is one: the hole of §30")
        self.assertTrue(c.lone)
        self.assertTrue(n.ledger.lone_places())
        self.assertIsNone(n.ledger.vote_checkpoint(k, e), "no checkpoint vote from a lone device")
        # and even a vote made elsewhere passes no committee that knows one place only
        old = n.ledger.committee(e)
        body = n.ledger.checkpoint_body(e)
        v = notary.sign_vote(k, n.ledger.network, e, notary.cp_rid(e), notary.cp_commitment(body))
        self.assertIsNotNone(notary.make_cert(body, "checkpoint", [v], old), "stake alone: 100 %, the island of 31.12.2026")
        self.assertIsNone(notary.make_cert(body, "checkpoint", [v], c), "one place known: nothing passes")
        self.assertEqual(c.weight([k.id]), 0)

    def test_no_place_in_memory_after_a_restart(self):
        """The phone right after its restart: no beacon of anybody, not even its own, 100 % of the stake in its own view.
        Up to 0.178 round_committee fell to the stakers (itself); now the committee is empty, nothing is minted, the
        stakers never certify a round, and no checkpoint vote is given."""
        g, k, n, e = self._alone(with_own_reveals=False)
        R = n.rounds
        at((n,), 10)
        self.assertEqual(R.remembered_places(10), {})
        com = R.round_committee(10, None)
        self.assertIsInstance(com, roundsmod.PlaceCommittee)
        self.assertFalse(com.active, "no place at all: nobody certifies this round here")
        self.assertTrue(com.lone)
        self.assertIsNot(type(com), notary.Committee, "not the ledger's stake committee any more")
        R.settle(10)
        self.assertNotIn(10, R.certs)
        self.assertEqual(minted(n), [])
        self.assertIsNone(n.ledger.vote_checkpoint(k, e))
        self.assertTrue(n.ledger.lone_places())
        # what this node ACCEPTS from others is still judged by the stake alone (§30 item 4: a brand-new node)
        c = n.ledger.cp_committee(e)
        self.assertEqual(c.places_total, 0)
        self.assertEqual(c.weight([k.id]), n.ledger.committee(e).weight([k.id]))


class BackInTheNetwork(unittest.TestCase):
    """After the island: the link comes back, the beacon of the other place arrives, the rounds certify by both."""

    def test_two_devices_cut_off_certify_again_when_they_meet(self):
        g = genesis()
        a, b = SigningKey(), SigningKey()
        places = {a.id: "A:phone-a", b.id: "T:pc-tpm"}
        A, B = device(g, places, a), device(g, places, b)
        reveal(g["network"], (A, B), [a, b], 4)
        reveal(g["network"], (A, B), [a, b], 5)
        self.assertIsNotNone(certify_round([A, B], 4), "linked: round 4 certifies")
        # cut off during rounds 6-9: each hears its own beacon only
        own = {}
        for r in range(6, 10):
            own[(a.id, r)], own[(b.id, r)] = beacon_pairs(g["network"], [a], r), beacon_pairs(g["network"], [b], r)
            feed(A.rounds, own[(a.id, r)])
            feed(B.rounds, own[(b.id, r)])
        for s in (6, 7):
            for n in (A, B):
                at((n,), s)
                n.rounds.settle(s)
                com = n.rounds.round_committee(s, n.rounds.open[s])
                self.assertEqual((com.total, com.threshold), (2, 2), "the other place is remembered: 2 of 2, nobody alone")
                self.assertFalse(com.lone)
                self.assertIsNone(two_phase(n.rounds, [], s), f"round {s}: alone, no certificate on either side")
        self.assertEqual(minted(A, 6), [])
        self.assertEqual(minted(B, 6), [])
        # the link comes back: each gets the other's beacon of the rounds it missed (Rounds.on_link hands over the history)
        for r in range(6, 10):
            feed(A.rounds, own[(b.id, r)])
            feed(B.rounds, own[(a.id, r)])
        # the rounds of the cut-off stay open on both sides: each heard the other's commitment late, so each body leaves
        # the other out and the other refuses it («my own reveal is left out», the pairwise limit named in mesh/rounds.py);
        # nobody is paid for them, nobody minted them alone (0.178: each would have certified 1 of 1 and been paid)
        for s in (6, 7):
            for n in (A, B):
                at((n,), s, lap=1)
                self.assertIsNone(two_phase(n.rounds, [n2.rounds for n2 in (A, B) if n2 is not n], s))
                self.assertIn(s, n.rounds.open)
                self.assertEqual(minted(n, s), [])
        # the rounds after the link is back certify 2 of 2 again, the same on both sides
        at((A, B), 9)   # the clocks move on first: a beacon message more than FUTURE_ROUNDS ahead is dropped
        for r in range(10, 14):
            reveal(g["network"], (A, B), [a, b], r)
        for s in (10, 11):
            cert = certify_round([A, B], s)
            self.assertIsNotNone(cert, f"round {s} certified once both places talk again")
            self.assertEqual(len(cert["votes"]), 2)
            for n in (A, B):
                self.assertIn(s, n.rounds.certs)
            self.assertEqual(A.rounds.digest(A.rounds.certs[s]["round"]), B.rounds.digest(B.rounds.certs[s]["round"]))
            self.assertTrue(minted(A, s))
            self.assertEqual(minted(A, s), minted(B, s))

    def test_a_lone_device_takes_the_network_certificate_for_its_open_round(self):
        """Device C never linked: it knows only itself, round 7 waits open with its own body. When the link comes, the
        network's certificate of round 7 (two places) is taken, C's own view is dropped, the money is the network's."""
        g = genesis()
        a, b, c = SigningKey(), SigningKey(), SigningKey()
        places = {a.id: "A:phone-a", b.id: "T:pc-tpm", c.id: "A:phone-c"}
        A, B, C = device(g, places, a), device(g, places, b), device(g, places, c)
        for r in range(6, 9):
            reveal(g["network"], (A, B), [a, b], r)
            reveal(g["network"], (C,), [c], r)
        cert = certify_round([A, B], 7)
        self.assertIsNotNone(cert)
        at((C,), 7)
        C.rounds.settle(7)
        self.assertTrue(C.rounds.lone(7))
        self.assertIn(7, C.rounds.open)
        self.assertIsNone(two_phase(C.rounds, [], 7))
        self.assertEqual(minted(C), [])
        self.assertTrue(C.rounds.take_round_cert(cert), "the network's two-place certificate is taken")
        self.assertIn(7, C.rounds.certs)
        self.assertNotIn(7, C.rounds.open)
        self.assertEqual(minted(C, 7), minted(A, 7), "C's list now holds the network's round, not its own")
        self.assertNotIn(c.id, [to for to, _ in minted(C, 7)], "nothing to C: it was not on the network's list")


if __name__ == "__main__":
    unittest.main()
