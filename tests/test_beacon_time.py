"""Beacon in time (task 96c3; finding of tasks 61b2 and 7bad on 17.12.2026): the beacon history (messages with
"hist": true, mesh/rounds.py on_message/_take, lottery.Beacon.take_commit with current None) took a commitment for a
round at ANY time. Whoever saw the honest reveals of round r+1 could try nonces offline until seed_{r+1} suited him,
then feed the matching commitment as history and reveal it (seed grinding). A proposer could also carry such a
commitment in its vote request («honest limit» of rounds.py: commitments a confirmer never saw in time).

The rule now (the same as for wage tickets, audit K1): a commitment moves the seed only on a node that got it while the
round before its own ran. Late ones stay valid messages (their reveal travels on, they count for the committee), but
no seed, no closing list, no vote for a body that uses them. A node that comes late mints the certified bodies.
Every test here was RED on main dae58e2 (0.76) where it touches the old behaviour (see the task report).

python -I -X utf8 -m unittest discover -s tests -p test_beacon_time.py
"""
import os
import secrets
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import lottery, notary, reward, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, beacon_pairs, feed, genesis, lap_end, steps  # noqa: E402

S = 5


class Link:
    id = "link-1"

    def __init__(self):
        self.out = []

    def send(self, m):
        self.out.append(m)


def honest_seed(net, pairs):
    return lottery.seed(lottery.genesis_seed(net), S + 1, [v for _, v in pairs])


def grind(net, key, pairs, want):
    """The attacker during round S+1: the honest reveals are out; he tries nonces until seed_{S+1} suits him."""
    for _ in range(100000):
        nonce = secrets.token_bytes(32)
        v = lottery.reveal(key, net, S + 1, nonce)
        sd = lottery.seed(lottery.genesis_seed(net), S + 1, [x for _, x in pairs] + [v])
        if want(sd):
            return lottery.commit(key, net, S + 1, nonce), v, sd
    raise AssertionError("no nonce found")


def rounds_of(node, places, now):
    R = roundsmod.Rounds(node)
    R.place_of = places.get
    R.now = lambda t=None: now[0]
    R.clock = lap_end(R, S)   # every proposer time of the lap passed
    return R


class LateCommitment(unittest.TestCase):
    def setUp(self):
        self.g = genesis()
        self.net = self.g["network"]
        self.kb, self.kx = SigningKey(), SigningKey()

    def test_history_commitment_after_the_reveals_does_not_move_the_seed(self):
        c_node = FakeNode(self.g)
        places = {c_node.account.id: "L:chip-c", self.kb.id: "L:chip-b", self.kx.id: "L:chip-x"}
        now = [S]
        R = rounds_of(c_node, places, now)
        self.assertTrue(R.on)
        pairs = beacon_pairs(self.net, [c_node.account, self.kb], S + 1)
        feed(R, pairs)                     # commitments live in round S, reveals live in round S+1
        honest = honest_seed(self.net, pairs)
        self.assertEqual(R.seed(S + 1), honest)
        now[0] = S + 1
        c, v, chosen = grind(self.net, self.kx, pairs, lambda sd: sd[0] < 8 and sd != honest)
        R.on_message(Link(), {"type": "beacon", "hist": True, "list": [c]})   # the commitment, late, as history
        R.on_message(Link(), {"type": "beacon", "list": [v]})                 # the reveal, live in its round
        self.assertIn(self.kx.id, R.beacon.revealed(S + 1), "the late messages are valid and kept (they travel on)")
        self.assertNotEqual(R.seed(S + 1), chosen, "the attacker picked seed_{S+1} with a late commitment")
        self.assertEqual(R.seed(S + 1), honest)
        self.assertNotIn(self.kx.id, R.closing(S + 1))
        self.assertIn(self.kx.id, R.seen(S + 1), "a late place still counts for the committee")
        now[0] = S + 2
        body = R.body(S)
        self.assertEqual(body["seed"], honest.hex())
        self.assertNotIn(self.kx.id, body["revealers"])

    def test_confirmer_refuses_a_proposer_body_with_a_commitment_it_did_not_hear_in_time(self):
        # the attacker runs the proposer node P (its account holds a chip place); confirmer C heard the honest pairs
        c_node, p_node = FakeNode(self.g), FakeNode(self.g, key=self.kx)
        places = {c_node.account.id: "L:chip-c", self.kb.id: "L:chip-b", self.kx.id: "L:chip-x"}
        now = [S]
        C, P = rounds_of(c_node, places, now), rounds_of(p_node, places, now)
        pairs = beacon_pairs(self.net, [c_node.account, self.kb], S + 1)
        feed(C, pairs)
        feed(P, pairs)
        c, v, chosen = grind(self.net, self.kx, pairs, lambda sd: sd[0] < 8 and sd != honest_seed(self.net, pairs))
        P._take(c, S)                      # on its own node the attacker claims he had it in round S
        P._take(v, S + 1)
        now[0] = S + 2
        P.settle(S)
        prop = P.propose(S)
        self.assertIsNotNone(prop)
        body = prop["body"]
        self.assertEqual(body["seed"], chosen.hex())
        C.settle(S)
        C.open.pop(S, None)                # C has not voted; the ask comes with the evidence
        C.catch_up(S, body, P.evidence(S, body), [])
        self.assertEqual(C.incompatible(S, body), "a commitment not heard in time here")
        self.assertIsNone(C.prevote_for(S, body, prop["pv"], prop["slot"]),
                          "a confirmer voted for a seed over a commitment it never saw in time")
        self.assertEqual(C.body(S)["seed"], honest_seed(self.net, pairs).hex())

    def test_a_late_node_mints_the_certified_round_the_same(self):
        # three chip places heard everything in time and certify round S; a node that links in round S+2 gets the
        # beacon only as history (late here) and mints exactly the certified body
        nodes = [FakeNode(self.g) for _ in range(3)]
        late_node = FakeNode(self.g)
        places = {n.account.id: f"L:chip-{i}" for i, n in enumerate(nodes)}
        now = [S]
        Rs = [rounds_of(n, places, now) for n in nodes]
        pairs = beacon_pairs(self.net, [n.account for n in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        now[0] = S + 2
        for R in Rs:
            R.settle(S)
        P = Rs[0]
        prop, pres, votes, cert = steps(P, Rs[1:], S)
        self.assertEqual(len(votes), 3, "honest places that heard everything in time agree")
        self.assertIsNotNone(cert)
        self.assertTrue(P.take_round_cert(cert))
        L = rounds_of(late_node, places, now)
        link = Link()
        P.on_link(link)                    # what a new link gets: the history and the certificates
        for m in link.out:
            if m["type"] == "beacon":
                L.on_message(link, m)
        self.assertEqual(L.closing(S + 1), [], "nothing came in time here")
        self.assertEqual(set(L.seen(S + 1)), set(places), "but every place is known for the committee")
        for m in link.out:
            if m["type"] == "round":
                self.assertTrue(L.take_round_cert(m["cert"]))

        def minted(R):
            return sorted((q["to"], q["amount"], q["counter"]) for q in R.k.ledger.entries() if reward.is_rule(q))
        self.assertTrue(minted(P))
        self.assertEqual(minted(L), minted(P))

    def test_restart_keeps_what_was_in_time(self):
        node = FakeNode(self.g)
        places = {node.account.id: "L:chip-a", self.kb.id: "L:chip-b"}
        now = [S]
        R = rounds_of(node, places, now)
        pairs = beacon_pairs(self.net, [node.account, self.kb], S + 1)
        feed(R, pairs)
        now[0] = S + 1
        c, v, _ = grind(self.net, self.kx, pairs, lambda sd: True)
        R.on_message(Link(), {"type": "beacon", "hist": True, "list": [c, v]})
        R.save()
        R2 = rounds_of(node, places, now)
        R2._load()
        self.assertEqual(R2.seed(S + 1), honest_seed(self.net, pairs), "a restart made a late commitment count")
        self.assertEqual(R2.closing(S + 1), sorted([node.account.id, self.kb.id]))


class BeaconAlone(unittest.TestCase):
    def test_heard_round_decides_and_the_earliest_arrival_counts(self):
        net = "beacon-time"
        b = lottery.Beacon(net)
        k = SigningKey()
        nonce = os.urandom(32)
        c, v = lottery.commit(k, net, 3, nonce), lottery.reveal(k, net, 3, nonce)
        self.assertTrue(b.take_commit(c, None, heard=3))      # history in round 3: late for round 3
        self.assertTrue(b.take_reveal(v, 3))
        self.assertFalse(b.in_time(3, k.id))
        self.assertEqual(b.timely(3), {})
        late = b.seed(3)
        self.assertTrue(b.take_commit(c, 2))                   # the same commitment live in round 2 after all
        self.assertTrue(b.in_time(3, k.id))
        self.assertNotEqual(b.seed(3), late, "the seed is derived again with the reveal")
        self.assertTrue(b.take_commit(c, None, heard=9))
        self.assertTrue(b.in_time(3, k.id), "a later copy never makes an in-time commitment late")


if __name__ == "__main__":
    unittest.main()
