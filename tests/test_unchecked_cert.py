"""Offline payment heard before the first stake (task 27a7, Phone C 16.12.2026: 10,000,000 BYTE from the Phone B stayed
«Offline payment · not confirmed» for 10 hours on the main network).

The receipt reached the recipient's list by gossip while no confirmer held a stake. Once a committee exists, such a receipt
only becomes secure with a certificate (Ledger.confirm_online), but the node asked the confirmers only for receipts in the
waiting slot. Now Ledger.unchecked_to_me lists it, a certificate of the committee makes it secure, and the node asks for it.

python -I -X utf8 -m unittest discover -s tests -p test_unchecked_cert.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary  # noqa: E402
from mesh.balance import Ledger, create_genesis, receipt_id  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

E = notary.EPOCH_S
T0 = 10_000 * E


class UncheckedTest(unittest.TestCase):
    def setUp(self):
        self.clk = [T0 + 5]
        self.payer, self.me, self.conf = SigningKey(), SigningKey(), SigningKey()
        g = create_genesis("unchecked-test | units:8", [[self.payer.id, 1000 * UNITS_PER_BYTE], [self.conf.id, 100 * UNITS_PER_BYTE]])
        self.L = {}
        for k in (self.payer, self.me, self.conf):
            led = Ledger(g, k)
            led.clock = lambda: self.clk[0]
            self.L[k.id] = led

    def test_heard_before_the_stake_gets_certified_later(self):
        P, M, C = self.L[self.payer.id], self.L[self.me.id], self.L[self.conf.id]
        q = P.pay(self.me.id, 10 * UNITS_PER_BYTE)
        # gossip brings the payment to me and the confirmer: no stake anywhere yet, no check
        self.assertEqual(M.absorb_list(P.entries())["new"], 1)
        C.absorb_list(P.entries())
        self.assertEqual([x["why"] for x in M.pending_in()], ["unchecked"])
        # the confirmer stakes, one epoch later the committee is active
        s = C.stake(50 * UNITS_PER_BYTE)
        for led in (P, M):
            led.take_stake(s)
        self.clk[0] = T0 + E + 5
        self.assertTrue(M.committee_active())
        # online without a certificate: still offline (that is right), and the node now finds it to ask for
        self.assertEqual(M.check_waiting(True), [])
        self.assertEqual([receipt_id(x) for x in M.unchecked_to_me()], [receipt_id(q)])
        # the confirmer votes for the same version, the certificate makes it secure
        cert = notary.make_cert(q, "receipt", [C.vote_for(q, self.conf)], M.committee())
        self.assertIsNotNone(cert)
        self.assertTrue(M.take_cert(cert))
        self.assertEqual(M.pending_in(), [])
        self.assertEqual(M.unchecked_to_me(), [])
        self.assertEqual(M.available(), 10 * UNITS_PER_BYTE)

    def test_node_asks_for_unchecked_ones(self):
        """node._ask_certs_for_waiting walks the unchecked receipts too (fake collect_cert, no sockets)."""
        from mesh import node as nodemod
        P, M, C = self.L[self.payer.id], self.L[self.me.id], self.L[self.conf.id]
        q = P.pay(self.me.id, 10 * UNITS_PER_BYTE)
        M.absorb_list(P.entries())
        M.take_stake(C.stake(50 * UNITS_PER_BYTE))
        self.clk[0] = T0 + E + 5
        asked = []

        class Fake:
            ledger, online = M, True
            def collect_cert(self, x, timeout=0):
                asked.append(receipt_id(x))
                return None
            def _waiting_accepted(self, acc):
                pass
        nodemod.Node._ask_certs_for_waiting(Fake())
        self.assertEqual(asked, [receipt_id(q)])


class RestartTest(UncheckedTest):
    test_heard_before_the_stake_gets_certified_later = None
    test_node_asks_for_unchecked_ones = None
    """A restart with a saved checkpoint keeps what was secure (Phone C 16.12.2026 after the update to 0.65: 50 round rewards,
    713 EB, stood as «offline payments», the balance fell to 22 MB)."""

    def _checkpoint(self, led, epoch):
        accounts = {a: [led.incoming.get(a, 0), led.outgoing.get(a, 0), 0] for a in set(led.incoming) | set(led.outgoing)}
        return {"checkpoint": {"epoch": epoch, "network": led.network, "accounts": accounts, "stakes": [], "slashes": []}}

    def test_rule_rewards_stay_secure_after_a_restart_with_a_checkpoint(self):
        from mesh import reward
        me = SigningKey()
        g = create_genesis("restart-test", [[reward.RULE_ACCOUNT, 10 ** 30]])
        L = Ledger(g, me)
        L.adopt_checkpoint(self._checkpoint(L, 5), trusted=True)
        rr = reward.rule_receipts(L.network, 7, {me.id: 1}, "ab" * 32)
        L.record_rule(rr)
        have = L.available()
        self.assertGreater(have, 0)
        st = L.state()
        st["checked"] = []   # the Phone C's saved list after the cut: the rewards are no longer named as checked
        L2 = Ledger(g, me, st)
        self.assertEqual(L2.pending_in(), [], "a round reward never waits as an offline payment")
        self.assertEqual(L2.available(), have)

    def test_checked_payment_stays_secure_after_a_restart_with_a_checkpoint(self):
        P, M = self.L[self.payer.id], self.L[self.me.id]
        M.adopt_checkpoint(self._checkpoint(M, 5), trusted=True)
        q = P.pay(self.me.id, 10 * UNITS_PER_BYTE)
        M.absorb_list(P.entries())
        M.check_waiting(True)   # no committee: online witnesses make it secure (confirm_online)
        self.assertEqual(M.available(), 10 * UNITS_PER_BYTE)
        M2 = Ledger(M.g, self.me, M.state())
        M2.clock = M.clock
        self.assertEqual(M2.pending_in(), [], "checked before the restart, checked after it")
        self.assertEqual(M2.available(), 10 * UNITS_PER_BYTE)
        self.assertIn(receipt_id(q), M2.checked)


if __name__ == "__main__":
    unittest.main()
