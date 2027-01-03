"""A chip place goes away (task b235, owner 24.12.2026 12:15: «Rounds should not get stuck», no round may block
the network, not with a place away, not in a stalemate, not with few places at the start).

- three places, one away: every round certifies (2 of 3 inside the window of three rounds, 2 of 2 after it), the one
  that comes back takes the certificates, nothing stays open;
- two places, one away: the rounds that still count the absent place (its last reveal lies in their window) stay
  open; up to 0.178 the one left certified alone from the third round on (1 of 1); since task 0242 (0.179, docs/REWARD.md
  §39, the owner's «Ja» of 31.12.2026) it never does: a node that knows fewer than two places certifies nothing, the
  rounds wait for the other place; the open rounds leave the list once a checkpoint covers them (drop_dead) and never
  block a newer round;
- the node counts rounds without a certificate (`stuck`), says so in the History once an hour past STUCK_WARN and says
  when it is over.

python -X utf8 -m unittest tests.test_place_outage
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import reward, rounds as roundsmod  # noqa: E402
from tests.test_audit_gaps import beacon_pairs, feed, genesis, lap_end, two_phase  # noqa: E402
from tests.test_round_island import by_draw, minted, place_nodes  # noqa: E402

S = 5


def run_round(s, group, R_all):
    """Round s on the Rounds of `group` (the others are away: no beacon, no vote): settle, certify in the two steps.
    Returns the certificate or None."""
    net = group[0].network
    pairs = beacon_pairs(net, [R.k.account for R in group], s + 1)
    for R in group:
        feed(R, pairs)
    for R in R_all:
        R.now = lambda t=None, s=s: s + 2
        R.clock = lap_end(R, s)
    for R in group:
        R.settle(s)
    for P in by_draw(group, s):
        cert = two_phase(P, [R for R in group if R is not P], s)
        if cert:
            for R in group:
                R.take_round_cert(cert)
            return cert
    return None


class ThreePlacesOneAway(unittest.TestCase):
    def test_every_round_certifies_and_the_absent_place_takes_them(self):
        g = genesis()
        nodes, _places, Rs = place_nodes(g, 3)
        A, B, C = Rs
        first = run_round(S, Rs, Rs)
        self.assertEqual(len(first["votes"]), 3)
        certs = [run_round(s, [A, B], Rs) for s in (S + 1, S + 2, S + 3, S + 4)]   # C is away from round S+1 on
        self.assertTrue(all(certs), "no round waits for the absent place")
        self.assertEqual([len(c["votes"]) for c in certs], [2, 2, 2, 2])
        for R in (A, B):
            self.assertEqual(R.open, {}, "nothing stays open")
            self.assertEqual(R.stuck(), 0)
        self.assertEqual(minted(nodes[0]), minted(nodes[1]))
        # C comes back: it takes every certificate (it voted for nothing), mints the same, nothing open
        for c in certs:
            self.assertTrue(C.take_round_cert(c), C.k.events[-1][1])
        self.assertEqual(C.open, {})
        self.assertEqual(minted(nodes[2]), minted(nodes[0]))
        self.assertEqual(len({x.ledger.total_supply() for x in nodes}), 1)


class TwoPlacesOneAway(unittest.TestCase):
    def test_the_one_left_never_certifies_alone(self):
        g = genesis()
        nodes, _places, Rs = place_nodes(g, 2)
        A, B = Rs
        self.assertEqual(len(run_round(S, Rs, Rs)["votes"]), 2)
        # B away from round S+1 on: its reveal of round S+1 (sent during S) keeps it in the committee of S+1 and S+2
        self.assertIsNone(run_round(S + 1, [A], Rs), "1 of 2: no certificate")
        self.assertIsNone(run_round(S + 2, [A], Rs))
        self.assertEqual(A.stuck(), 2, "two rounds without a certificate")
        # from the third round on B is out of the window, but A remembers it (task fed9) and knows one place
        # besides: the committee stays 2 of 2 (task 0242); up to 0.178 A certified alone from here on (1 of 1)
        for s in (S + 3, S + 4):
            self.assertIsNone(run_round(s, [A], Rs), "one place left: nothing is certified alone")
            com = A.round_committee(s, A.open[s])
            self.assertEqual((com.total, com.threshold, com.lone), (2, 2, False), "B is remembered: 2 of 2, A alone is not lone")
        self.assertEqual(sorted(A.open), [S + 1, S + 2, S + 3, S + 4], "every round waits for B")
        self.assertEqual(A.stuck(), 4, "four rounds without a certificate: the History says so (StuckWarning)")
        self.assertEqual(minted(nodes[0]), minted(nodes[1]), "nothing minted alone: both lists hold round S only")
        # newest first (task 9c9d): the open rounds never block the work on a newer one
        self.assertEqual([s for s, _ in A.to_ask(t=10 ** 9)][:1], [S + 4])
        # a checkpoint covers the open rounds: they leave the list, one History line, nothing minted for them
        A.k.ledger.base[reward.RULE_ACCOUNT] = [0, 0, (S + 5) << reward.COUNTER_SHIFT]
        self.assertEqual(A.drop_dead(), [S + 1, S + 2, S + 3, S + 4])
        self.assertEqual(A.open, {})
        ev = [e for e in A.k.events if e[2].get("how") == "dead"]
        self.assertEqual((ev[-1][2]["first"], ev[-1][2]["round"]), (S + 1, S + 4))
        # and together again: 2 of 2
        c5 = run_round(S + 5, Rs, Rs)
        self.assertEqual(len(c5["votes"]), 2)
        self.assertEqual(A.stuck(), 0, "a fresh certificate: nothing is stuck")


class StuckWarning(unittest.TestCase):
    def _one(self):
        g = genesis()
        _nodes, _places, Rs = place_nodes(g, 1, s=232)
        R = Rs[0]
        R.now = lambda t=None: 234
        for s in range(127, 233):
            R.open[s] = {"round": s}
        R.certs = {s: {"round": {"round": s}} for s in range(120, 127)}
        return R

    def test_stuck_counts_rounds_since_the_last_certificate(self):
        R = self._one()
        self.assertEqual(R.stuck(), 234 - 2 - 126)
        st = R.status()
        self.assertEqual((st["stuck"], st["stuck_warn"], st["last_certified"]), (106, roundsmod.STUCK_WARN, 126))
        R.certs[232] = {"round": {"round": 232}}
        self.assertEqual(R.stuck(), 0, "a fresh certificate: the old open rounds are dead, not stuck")
        R.open.clear()
        del R.certs[232]
        self.assertEqual(R.stuck(), 0, "nothing open: nothing to wait for")

    def test_one_history_line_an_hour_and_one_when_it_is_over(self):
        R = self._one()
        self.assertTrue(R.warn_stuck(t=1000.0))
        self.assertFalse(R.warn_stuck(t=1000.0 + roundsmod.STUCK_WARN_S - 1), "not twice within the hour")
        self.assertTrue(R.warn_stuck(t=1000.0 + roundsmod.STUCK_WARN_S))
        stuck = [e for e in R.k.events if e[2].get("how") == "stuck"]
        self.assertEqual(len(stuck), 2)
        self.assertIn("(106 rounds)", stuck[0][1])
        self.assertEqual(stuck[0][2]["rounds"], 106)
        R.certs[232] = {"round": {"round": 232}}
        self.assertFalse(R.warn_stuck(t=9000.0))
        self.assertEqual(R.k.events[-1][2].get("how"), "unstuck")
        self.assertFalse(R.warn_stuck(t=9001.0))
        self.assertEqual(R.k.events[-1][2].get("how"), "unstuck", "said once")
        # below the threshold nothing is said
        R2 = self._one()
        R2.certs[229] = {"round": {"round": 229}}
        self.assertEqual(R2.stuck(), 3)
        self.assertFalse(R2.warn_stuck(t=1.0))
        self.assertEqual([e for e in R2.k.events if e[2].get("how") == "stuck"], [])


if __name__ == "__main__":
    unittest.main()
