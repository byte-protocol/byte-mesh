"""30.12.2026 (task 532c, 0.151): «No round paid for 3 hours». From round 278 on no round of the real network certified:
every chip place proposed the body it had derived when the round opened and checked every other body against its LIVE
ledger, and the places' stake views had moved apart meanwhile (the PC admitted the staker's statements at 18:20, the
phones kept them parked for want of cover) - so each place proposed a body nobody else could verify and refused all
the others («the proposer's inputs do not verify here (stakes)», six nodes, three hours). Three fixes:
1. a proposer derives the ledger part of its body (tickets, places, stakes, fees) anew at proposal time (Rounds._fresh_open):
   it never proposes a body it would not prevote for itself;
2. the ledger rechecks its saved stake statements AFTER the saved certificates are back and retries the parked ones at the
   end of a start, so a restart never changes the stake view (balance.Ledger.__init__);
3. the node retries parked statements every minute (node._stake_retry_tick), not only when a round settles - and the event
   names both staker lists («stakes: body 1 staker(s): da857c50 2.54e+29, here 0 staker(s)»; 0.152: the amounts too, and the
   «my view changed» event only as a place of the round).
python -I -X utf8 -m unittest discover -s tests -p test_round_stake_view.py
"""
import os
import sys
import unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import notary  # noqa: E402
from mesh.balance import Ledger, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE as B  # noqa: E402
from tests.test_audit_gaps import fund, two_phase  # noqa: E402
from tests.test_notary import certify, setup  # noqa: E402
from tests.test_round_places import S, net_of  # noqa: E402
from tests.test_security_3812_ledger import observer  # noqa: E402


def statement(R, key, amount):
    """A stake statement of `key` made one epoch before round S opened: it weighs in S's epoch (fresh, latest_before)."""
    t = R.round_start(S) - notary.EPOCH_S
    return notary.sign_stake(key, R.network, amount, t)


class FreshBodyAtProposal(unittest.TestCase):
    def test_a_statement_admitted_after_the_round_opened_is_in_the_proposed_body(self):
        g, nodes, Rs, places = net_of(lambda pairs: [pairs, pairs], [0, 1])
        R0, R1 = Rs
        for R in Rs:
            R.settle(S)
        self.assertEqual(R0.open[S]["stakes"], {}, "no staker when the round opened")
        staker = SigningKey()
        st = statement(R0, staker, 7 * B)
        fund(nodes[0].ledger, staker.id, 10 * B)
        self.assertTrue(nodes[0].ledger.take_stake(st))
        self.assertEqual(R0.open[S]["stakes"], {}, "the open body is the old snapshot still")
        prop = R0.propose(S)
        self.assertIsNotNone(prop)
        self.assertEqual(prop["body"]["stakes"], {staker.id: 7 * B}, "the proposer derives the ledger part anew")
        self.assertEqual(R0.open[S], prop["body"], "and keeps it as the open body")
        self.assertEqual(prop["body"]["relays"], R1.open[S]["relays"], "the beacon part is untouched")
        self.assertEqual(prop["body"]["seed"], R1.open[S]["seed"])
        self.assertTrue(any("my view of its inputs changed" in e[1] and f"1 staker(s): {staker.id[:8]} 7e+08" in e[1]
                            for e in nodes[0].events), nodes[0].events[-1])
        self.assertEqual(R0.incompatible(S, prop["body"]), "", "the proposer can verify its own body")
        # the other place has no cover for the staker yet: it refuses, and the event says which side holds the staker
        self.assertIsNone(R1.prevote_for(S, prop["body"], prop["pv"], prop["slot"]))
        self.assertTrue(any(f"stakes: body 1 staker(s): {staker.id[:8]} 7e+08, here 0 staker(s)" in e[1] for e in nodes[1].events),
                        nodes[1].events[-1])
        # once it holds the statement too, the round certifies with the staker inside
        fund(nodes[1].ledger, staker.id, 10 * B)
        self.assertTrue(nodes[1].ledger.take_stake(st))
        cert = two_phase(R0, [R1], S)
        self.assertIsNotNone(cert, "two places of one view certify")
        self.assertIn(S, R1.certs, "the voter's binding vote completed the certificate here too")
        self.assertEqual(R1.certs[S]["round"]["stakes"], {staker.id: 7 * B}, "certified with the staker inside")

    def test_a_statement_parked_after_the_round_opened_leaves_the_body(self):
        g, nodes, Rs, places = net_of(lambda pairs: [pairs, pairs], [0, 1])
        R0, R1 = Rs
        staker = SigningKey()
        st = statement(R0, staker, 7 * B)
        for x in nodes:
            fund(x.ledger, staker.id, 10 * B)
            self.assertTrue(x.ledger.take_stake(st))
        for R in Rs:
            R.settle(S)
        self.assertEqual(R0.open[S]["stakes"], {staker.id: 7 * B})
        # the staker's money leaves R0's view (a fork choice took the round that paid it back): the statement is parked
        led = nodes[0].ledger
        with led.lock:
            led.final_in[staker.id] = 0
            led.incoming[staker.id] = 0
        self.assertTrue(led._recheck_stake(staker.id))
        self.assertEqual(led.reward_stakes(R0.epoch(S)), {})
        prop = R0.propose(S)
        self.assertEqual(prop["body"]["stakes"], {}, "the body follows the ledger, not the snapshot")
        self.assertIsNone(R1.prevote_for(S, prop["body"], prop["pv"], prop["slot"]), "R1 still holds the staker: refuses")
        self.assertTrue(any(f"stakes: body 0 staker(s), here 1 staker(s): {staker.id[:8]} 7e+08" in e[1] for e in nodes[1].events),
                        nodes[1].events[-1])

    def test_a_locked_place_still_proposes_its_lock(self):
        """Tendermint's rule stays: a place that voted proposes the body of its lock, whatever its ledger says now."""
        g, nodes, Rs, places = net_of(lambda pairs: [pairs, pairs, pairs], [0, 1, 2])
        R0, R1, R2 = Rs
        for R in Rs:
            R.settle(S)
        prop = R0.propose(S)
        pres = [prop["pv"]] + [R.prevote_for(S, prop["body"], prop["pv"], prop["slot"], prop["unlock"]) for R in (R1, R2)]
        polka = R0.polka(S, prop["slot"], prop["body"], pres)
        self.assertIsNotNone(polka)
        self.assertIsNotNone(R0.commit(S, prop["slot"], prop["body"], polka), "R0 voted: locked on this body")
        staker = SigningKey()
        fund(nodes[0].ledger, staker.id, 10 * B)
        self.assertTrue(nodes[0].ledger.take_stake(statement(R0, staker, 7 * B)))
        again = R0.propose(S)
        self.assertIsNotNone(again)
        self.assertEqual(again["body"], prop["body"], "locked: the lock's body, not the fresh view")


class RestartKeepsTheStakeView(unittest.TestCase):
    def test_a_statement_covered_by_certified_money_survives_a_restart(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        e = O.now_epoch()
        self.assertTrue(O.adopt_checkpoint({"checkpoint": O.checkpoint_body(e)}, trusted=True), "a checkpoint before the payment")
        A = SigningKey()
        v = sign_receipt(payer, g["network"], A.id, 500 * B, 0)
        self.assertEqual(O.absorb_list([v])["new"], 1)
        sA = notary.sign_stake(A, g["network"], 500 * B, int(clk[0]))
        self.assertFalse(O.take_stake(sA), "gossip money covers no stake")
        cert = certify(v, keys[:3], L, O.committee())
        self.assertTrue(O.take_cert(cert))
        self.assertEqual([x["account"] for x in O.retry_stakes()], [A.id], "certified: admitted")
        self.assertIn(A.id, O.committee(e + 1).weights)
        saved = O.state()
        with mock.patch("time.time", lambda: clk[0]):   # the constructor binds its clock at the start (tests move time)
            O2 = Ledger(g, SigningKey(), state=saved)
        self.assertIn(A.id, O2.committee(e + 1).weights, "the same stake view after the restart")
        self.assertEqual(O2.stake_wait, {}, "nothing parked by the start")
        self.assertEqual(O2.reward_stakes(e + 1), O.reward_stakes(e + 1))


if __name__ == "__main__":
    unittest.main()
