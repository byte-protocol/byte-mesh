"""Generalprobe 5 (network 48d99770, task 6246): the PC lost power on 17.12.2026 at 14:58 (Windows event 6008). Its
rounds.json and its certificate archive rounds_certs.jsonl held rounds 0-13, its ledger only the rule receipts of rounds
0-7 (the snapshot of 14:05; the journal lines after it never reached the disk). The certified rounds counted as minted:
the settlement skipped them, the same certificate from a neighbour was «held already», and rule receipts never travel.
The PC stayed at 8 rule receipts (39 999 999 999 999 999 999 800 units), the Laptop, Phone C and Phone B at 18
(66 000 000 000 000 000 000 200), for good. Re-minting the PC's own archive gives exactly the Laptop's 18 receipts.

Fix: Rounds.heal_minted (first tick) mints the receipts of every held certificate that are missing in the ledger;
the archive is read last line wins (a stronger certificate appended by the fork choice replaces the weaker one).
Every test here was RED on 9d41b58 (0.77): no heal at all, and the archive gave the forgery back after a restart.
Run on copies of the real data: PC and ByteSearch 10 -> 20 receipts, 66 000 000 000 000 000 000 200 units (= Laptop),
the Laptop copy heals nothing.

python -I -X utf8 -m unittest discover -s tests -t . -p test_round_heal.py -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, rounds as roundsmod  # noqa: E402
from tests.test_round_places import S, collect, holds, minted, net_of  # noqa: E402


def crash(node, g):
    """Power loss: the ledger falls back to a snapshot without the round's rule receipts, rounds.json and the
    certificate archive are on disk (they were written after the journal line that got lost)."""
    node.ledger = balance.Ledger(g, node.account, bindings={})


class LostLedgerTail(unittest.TestCase):
    def _minted_round(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        for R in Rs:
            R.settle(S)
        cert = collect(Rs, 0)
        self.assertIsNotNone(cert)
        for R in Rs:
            self.assertTrue(holds(R, cert))   # a voter holds it from its own vote already (task dc24)
        return g, nodes, Rs, places, cert

    def _restart(self, node, places, now):
        R = roundsmod.Rounds(node)
        R.place_of = places.get
        R.now = lambda t=None: now
        return R

    def test_a_crash_that_took_the_rule_receipts_heals_from_the_archive(self):
        g, nodes, Rs, places, cert = self._minted_round()
        want = minted(nodes[0])
        self.assertTrue(want)
        pc = nodes[0]
        crash(pc, g)
        self.assertEqual(minted(pc), [])
        R = self._restart(pc, places, S + 2)
        self.assertIn(S, R.certs, "the archive survived")
        self.assertEqual(R.settle(S), [], "the round counts as settled here")
        self.assertFalse(R.take_round_cert(cert), "and the neighbour's copy is the one held already")
        self.assertEqual(minted(pc), [], "before task 6246 this was the end: 8 rule receipts on the PC, 18 elsewhere")
        self.assertEqual(R.heal_minted(), len(want))
        self.assertEqual(minted(pc), want, "the same receipts as every other node")
        self.assertEqual(pc.ledger.total_supply(), nodes[1].ledger.total_supply())
        self.assertEqual(R.heal_minted(), 0, "twice changes nothing")
        self.assertEqual(pc.events[-1][2].get("how"), "healed")

    def test_the_first_tick_heals(self):
        g, nodes, Rs, places, cert = self._minted_round()
        pc = nodes[0]
        crash(pc, g)
        R = self._restart(pc, places, S + 2)
        R.relaying = lambda: False
        R._buy_ticket = lambda r: None
        R.settle_due = lambda now=None: []
        R.tick()
        self.assertTrue(R.healed)
        self.assertEqual(minted(pc), minted(nodes[1]))

    def test_a_complete_ledger_mints_nothing_again(self):
        g, nodes, Rs, places, cert = self._minted_round()
        R = self._restart(nodes[2], places, S + 2)
        before = minted(nodes[2])
        self.assertEqual(R.heal_minted(), 0)
        self.assertEqual(minted(nodes[2]), before)

    def test_a_round_holding_another_body_is_left_to_the_fork_choice(self):
        g, nodes, Rs, places, cert = self._minted_round()
        node = nodes[3]
        crash(node, g)
        other = dict(cert["round"], seed="00" * 32)   # receipts of another body of round S in the ledger
        node.ledger.record_rule(Rs[3]._derive(other))
        before = minted(node)
        R = self._restart(node, places, S + 2)
        self.assertEqual(R.heal_minted(), 0, "never the money of two bodies of one round")
        self.assertEqual(minted(node), before)

    def test_the_archive_returns_the_stronger_certificate_after_a_fork_choice(self):
        # a late node was fed a one-chip forgery first, then the real certificate (ForkChoice in test_round_places); two
        # days later rounds.json no longer holds the round, only the archive does. Since task 0242 the forgery is never
        # taken (one place is below the threshold of two), so the archive holds the real line only
        g, nodes, Rs, places = net_of(lambda p: [p[:1], p, p, p, []], placed=[0, 1, 2, 3])
        A = Rs[0]
        A.settle(S)
        from tests.test_round_places import old_lone_cert
        forged = old_lone_cert(A, S)
        for R in Rs[1:4]:
            R.settle(S)
        truth = collect(Rs[:4], 1)
        self.assertTrue(Rs[1].take_round_cert(truth))
        late = Rs[4]
        self.assertFalse(late.take_round_cert(forged), "one chip never passes (0.178: taken, replaced later)")
        self.assertTrue(late.take_round_cert(truth))
        later = S + roundsmod.KEEP_ROUNDS + 50
        late.now = lambda t=None: later
        late.save()
        R = self._restart(nodes[4], places, later)
        self.assertEqual(R.cert_digest(R.certs[S]), R.cert_digest(truth), "the real certificate (before: the last line of two)")
        self.assertEqual(R.heal_minted(), 0)
        crash(nodes[4], g)
        R = self._restart(nodes[4], places, later)
        R.heal_minted()
        self.assertEqual(minted(nodes[4]), minted(nodes[1]), "a crash heals to the real certificate, not the forgery")


if __name__ == "__main__":
    unittest.main()
