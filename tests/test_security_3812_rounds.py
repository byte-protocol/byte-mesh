"""Security audit of 26.12.2026, the two decided points of the rounds (task 3812; docs/SECURITY-AUDIT-6373.md B1 and B5,
docs/REWARD.md §32; the owner took the reviewer's recommendations). Every test here is RED on 421acc8 where it touches
the old behaviour.

- B1 rounds: the body check of `Rounds.incompatible` was one-way for good (every ticket and revealer IN the body known
  and timely here, nothing missed that the body LEAVES OUT), so a proposer that knows seed_{s+1} could drop the wage
  tickets drawn onto other places and up to a third of the revealers. Now the check is SYMMETRIC in the first lap after
  the round is due (`rounds.SYMMETRIC_LAPS`): «a ticket heard in time here is left out», «a reveal heard in time here
  is left out». From the next lap on the one-way check of gp7 holds, so two places of really different views still
  settle one lap later (tests/test_round_island.py stays green; its clocks stand in a late lap).
- B5 lottery/fairnet: a commitment bound network and round, not the account: a copy of somebody's commitment under
  another signature, revealed with the other's nonce, verified. In a network whose genesis name carries «commit:node»
  (`fairnet.COMMIT`, the default of every block made since 0.132) c = H(network, node, r, nonce); the running network
  2ab016bf (no tag) keeps the old form, every node computes the same.

python -I -X utf8 -m unittest discover -s tests -t . -p test_security_3812_rounds.py
"""
import os
import secrets
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, lottery, rounds as roundsmod, units  # noqa: E402
from mesh.balance import Rejected  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, ROUND_S, beacon_pairs, feed, fund, genesis, steps, ticket  # noqa: E402
from tests.test_round_island import by_draw, heard_ticket, holds, minted, place_nodes  # noqa: E402

S = 5
NET = "a" * 64


def lap_clock(R, s, lap):
    """A clock at the end of `lap` of round s: every place's slot of that lap has begun (the last draw lies at 0.75 of
    the lap), the lap has not ended. test_audit_gaps.lap_end stands in lap 999,999 (gp7 tests, one-way)."""
    return lambda: R.due_at(s) + ROUND_S * (lap + 0.999)


class FirstLapSymmetric(unittest.TestCase):
    """B1: in lap 0 a body must carry every ticket and reveal heard in time here; from lap 1 on the gp7 one-way check."""

    def _two(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        for R in Rs:
            R.clock = lap_clock(R, S, 0)
        feed_all = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, feed_all)
        first, second = by_draw(Rs, S)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
        heard_ticket(first, q, S)        # in time here
        heard_ticket(second, q, S + 1)   # late there: its body has no ticket
        for R in Rs:
            R.settle(S)
        self.assertEqual(len(first.open[S]["tickets"]), 1)
        self.assertEqual(second.open[S]["tickets"], [])
        return nodes, Rs, first, second, q

    def test_a_body_without_a_timely_ticket_is_refused_in_the_first_lap_and_taken_in_the_second(self):
        nodes, Rs, first, second, q = self._two()
        body = second.open[S]
        slot0 = second.slot_key(S, second.k.account.id, 0)
        slot1 = second.slot_key(S, second.k.account.id, roundsmod.SYMMETRIC_LAPS)
        self.assertEqual(first.incompatible(S, body, slot0), "a ticket heard in time here is left out", "lap 0: symmetric")
        self.assertEqual(first.incompatible(S, body, slot1), "", "lap 1: one-way, as gp7 built it")
        self.assertEqual(first.incompatible(S, body), "", "no slot (the 0.99 ask form, the tests of 4de8/dc24): one-way")
        # the other way round is as before: the body WITH the ticket never verifies where the ticket came late
        self.assertEqual(second.incompatible(S, first.open[S], first.slot_key(S, first.k.account.id, 0)), "a ticket not heard in time here")
        # lap 0: the second place proposes its body, the first refuses it (421acc8: it prevoted, 2 of 2 certified a
        # body without a ticket the first place held in time)
        prop, pres, votes, cert = steps(second, [first], S)
        self.assertIsNotNone(prop)
        self.assertEqual(len(pres), 1, "no prevote from the place that heard the ticket in time")
        self.assertIsNone(cert)
        self.assertIn("a ticket heard in time here is left out", first.k.events[-1][1])
        # lap 1 (one round later): the one-way rule of gp7, the same body certifies with both places
        for R in Rs:
            R.clock = lap_clock(R, S, roundsmod.SYMMETRIC_LAPS)
        prop, pres, votes, cert = steps(second, [first], S)
        self.assertIsNotNone(prop)
        self.assertEqual(roundsmod.slot_order(prop["slot"])[0], roundsmod.SYMMETRIC_LAPS)
        self.assertEqual((len(pres), len(votes)), (2, 2))
        self.assertIsNotNone(cert, "two of two places certify in the second lap (liveness kept)")
        for R in Rs:
            self.assertTrue(holds(R, cert))
            self.assertNotIn(S, R.open)
        self.assertEqual(minted(nodes[0]), minted(nodes[1]))

    def test_a_proposer_that_drops_a_ticket_everybody_heard_gets_no_polka_in_the_first_lap(self):
        """The attack of B1: the proposer knows seed_{s+1}, leaves out the ticket drawn onto another place."""
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        for R in Rs:
            R.clock = lap_clock(R, S, 0)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
        for R in Rs:
            heard_ticket(R, q, S)   # everybody heard it in time
            R.settle(S)
        P, Q, X = by_draw(Rs, S)
        dropped = dict(P.open[S], tickets=[])
        self.assertNotEqual(P.digest(dropped), P.digest(P.open[S]))
        prop, pres, votes, cert = steps(P, [Q, X], S, body=dropped)
        self.assertIsNotNone(prop)
        self.assertEqual(len(pres), 1, "421acc8: 3 of 3 prevoted the body without the ticket, the ticket's money stayed on the rule account")
        self.assertIsNone(cert)
        for R in (Q, X):
            self.assertIn("a ticket heard in time here is left out", R.k.events[-1][1])
        # the next slot of the same lap: the full body certifies with every place (the dropper is not locked, it prevotes it)
        prop, pres, votes, cert = steps(Q, [P, X], S)
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 3)
        self.assertEqual(len(cert["round"]["tickets"]), 1)
        for R in Rs:
            self.assertTrue(holds(R, cert))
        self.assertEqual(len({str(minted(x)) for x in nodes}), 1)

    def test_a_body_that_leaves_out_a_timely_reveal_of_a_third_place_is_refused_in_the_first_lap(self):
        """B1, the revealers: the proposer may not pick which timely reveals make the seed. The left-out place refused
        such a body before (4de8 G1, «my own reveal is left out»); the THIRD place now refuses it in lap 0 too."""
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        for R in Rs:
            R.clock = lap_clock(R, S, 0)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        P, X, Y = by_draw(Rs, S)
        full = P.open[S]
        self.assertEqual(len(full["revealers"]), 3)
        keep = [a for a in full["revealers"] if a != X.k.account.id]
        revs = P.seed_inputs(S + 1)
        bad = dict(full, revealers=keep, relays=keep, places={a: p for a, p in full["places"].items() if a in keep},
                   seed=lottery.seed(lottery.genesis_seed(P.network), S + 1, [revs[a] for a in keep]).hex())
        slot0 = P.slot_key(S, P.k.account.id, 0)
        slot1 = P.slot_key(S, P.k.account.id, roundsmod.SYMMETRIC_LAPS)
        self.assertEqual(X.incompatible(S, bad, slot0), "my own reveal is left out", "as before (4de8 G1)")
        self.assertEqual(Y.incompatible(S, bad, slot0), "a reveal heard in time here is left out", "new: the third place too")
        self.assertEqual(Y.incompatible(S, bad, slot1), "", "lap 1: one-way (a body without a reveal a place heard late must certify)")
        self.assertEqual(Y.incompatible(S, bad), "")
        prop, pres, votes, cert = steps(P, [X, Y], S, body=bad)
        self.assertIsNotNone(prop)
        self.assertEqual(len(pres), 1, "421acc8: P and Y were 2 of 3, the body without X's reveal certified")
        self.assertIsNone(cert)
        # the full body certifies in the same lap
        prop, pres, votes, cert = steps(X, [P, Y], S)
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 3)
        self.assertEqual(sorted(cert["round"]["revealers"]), sorted(full["revealers"]))


class BoundCommitment(unittest.TestCase):
    """B5 at the lottery level: c = H(network, node, r, nonce) with bind, the copy under another signature verifies nowhere."""

    def test_the_bound_form_differs_per_account_and_from_the_plain_form(self):
        A, B, n = SigningKey(), SigningKey(), secrets.token_bytes(32)
        plain = lottery.commitment(NET, 1, n)
        ca, cb = lottery.commitment(NET, 1, n, A.id), lottery.commitment(NET, 1, n, B.id)
        self.assertEqual(len({plain, ca, cb}), 3)
        self.assertEqual(lottery.commit(A, NET, 1, n)["c"], plain, "the old form is the default (the running network)")
        self.assertEqual(lottery.commit(A, NET, 1, n, bind=True)["c"], ca)
        self.assertTrue(lottery.check_commit(lottery.commit(A, NET, 1, n, bind=True), NET), "the message form is the same")

    def test_a_copied_commitment_under_another_signature_is_refused_in_a_bound_beacon(self):
        A, B, n = SigningKey(), SigningKey(), secrets.token_bytes(32)
        for bind, taken in ((True, False), (False, True)):
            b = lottery.Beacon(NET, bind=bind)
            cA = lottery.commit(A, NET, 1, n, bind=bind)
            copy = dict(cA, node=B.id)
            copy["sig"] = B.sign(lottery.commit_text(copy))   # B signs A's c as its own
            self.assertTrue(b.take_commit(cA))
            self.assertTrue(b.take_commit(copy), "a validly signed message: kept (it is B's, B may reveal nothing for it)")
            self.assertTrue(b.take_reveal(lottery.reveal(A, NET, 1, n)))
            self.assertEqual(b.take_reveal(lottery.reveal(B, NET, 1, n)), taken,
                             "plain form: B's reveal of A's nonce verified (421acc8 and every network without the tag); "
                             "bound: B's c is not H(network, B, 1, nonce), refused")
            self.assertEqual(sorted(b.timely(1)), sorted([A.id] + ([B.id] if taken else [])))
            self.assertEqual(sorted(b.revealed(1)), sorted(b.timely(1)))

    def test_the_two_forms_never_mix(self):
        A, n = SigningKey(), secrets.token_bytes(32)
        bound, plain = lottery.Beacon(NET, bind=True), lottery.Beacon(NET)
        self.assertTrue(bound.take_commit(lottery.commit(A, NET, 2, n)))          # a plain commitment in a bound network
        self.assertFalse(bound.take_reveal(lottery.reveal(A, NET, 2, n)), "its reveal verifies against no bound c")
        self.assertTrue(plain.take_commit(lottery.commit(A, NET, 2, n, bind=True)))
        self.assertFalse(plain.take_reveal(lottery.reveal(A, NET, 2, n)), "a node of the old rule never takes a bound reveal")
        self.assertEqual((bound.timely(2), plain.timely(2)), ({}, {}))


class CommitNodeNetwork(unittest.TestCase):
    """B5 as a rule of the network: the tag in the name and id, the node's beacon follows it, old networks are untouched."""

    def _rounds(self, g, r):
        x = FakeNode(g)
        R = roundsmod.Rounds(x)
        R.now = lambda t=None, r=r: r
        R.wall = lambda R=R, r=r: R.round_start(r + 1) + ROUND_S   # the reveal delay has passed, the grace window too
        return x, R

    def test_the_tag_is_in_the_name_and_the_id_and_cannot_be_bolted_on(self):
        g = fairnet.make("x")
        self.assertTrue(g["name"].endswith(" | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node"), g["name"])
        self.assertTrue(fairnet.commit_node(g))
        fairnet.check(g)
        plain = fairnet.make("x", commit=None)
        self.assertFalse(fairnet.commit_node(plain))
        self.assertNotIn("commit:node", plain["name"])
        self.assertNotEqual(g["network"], plain["network"], "the tag is part of the network id")
        fairnet.check(plain)
        with self.assertRaises(Rejected):   # a node of 0.130 (without the rule) builds the name without the tag: it refuses, never splits
            fairnet.check(dict(plain, name=plain["name"] + " | commit:node"))
        self.assertNotEqual(g["name"], fairnet.name_for("x", g["start"], None, "place", "chip", "live", 8, units.SUPPLY_2_80))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "g.json")
            self.assertEqual(fairnet._main(["new", "x", "--out", out]), 0)
            self.assertTrue(fairnet.commit_node(fairnet.load(out)), "the command line's default")
            self.assertEqual(fairnet._main(["new", "x", "--out", out, "--commit", "net"]), 0)
            self.assertFalse(fairnet.commit_node(fairnet.load(out)), "the old form on request")

    def test_the_node_publishes_bound_commitments_in_such_a_network_and_plain_ones_before(self):
        r = 7
        for commit, bind in (("node", True), (None, False)):
            g = fairnet.make("lab 3812", start=int(time.time()) - 100 * ROUND_S, round_s=ROUND_S, dev=True, seed=None, commit=commit)
            x, R = self._rounds(g, r)
            self.assertEqual(R.beacon.bind, bind)
            out = R._publish(r)
            self.assertEqual(len(out), 1)
            c = out[0]
            self.assertEqual(c["c"], lottery.commitment(g["network"], r + 1, bytes.fromhex(R.nonces[r + 1]), x.account.id if bind else None))
            R.now = lambda t=None: r + 1
            out = R._publish(r + 1)
            v = [m for m in out if "nonce" in m][0]
            self.assertIn(x.account.id, R.beacon.timely(r + 1), "my own reveal verifies against my own commitment")
            # another node of the same network takes both; a copy of my commitment under its own signature reveals nothing
            y, R2 = self._rounds(g, r)
            self.assertTrue(R2._take(c, r))
            self.assertTrue(R2._take(v, r + 1))
            self.assertIn(x.account.id, R2.beacon.timely(r + 1))
            copy = dict(c, node=y.account.id)
            copy["sig"] = y.account.sign(lottery.commit_text(copy))
            self.assertTrue(R2._take(copy, r))
            stolen = lottery.reveal(y.account, g["network"], r + 1, bytes.fromhex(R.nonces[r + 1]))
            self.assertEqual(R2._take(stolen, r + 1), not bind, "bound: refused; the plain network keeps its rule (421acc8)")
            self.assertEqual(y.account.id in R2.beacon.timely(r + 1), not bind)


if __name__ == "__main__":
    unittest.main()
