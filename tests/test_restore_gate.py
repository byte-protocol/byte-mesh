"""The sync gate after a restore from the words (release checklist R25/R26, run 26 of the release watch).

Run 16 measured it (tests/test_recovery_stake.py test 4): a fresh device that pays before the neighbour's stake records
arrived sees its staked money as available, signs a receipt nobody covers, and never gets its own stake back. Now
mesh/words.restore leaves `restore_sync.json` in the data folder, the restarted node closes the ledger's sync gate
(node._restore_gate_apply) and signs nothing from the account, no payment, no stake, no unlock, until a neighbour's
list head arrives while the own list holds at least as many receipts and none of the own stake statements waits for
its money (node._restore_gate_check). Tested on the fixture of test_recovery_stake.py: two lots, one unlocking, a
payment with the free rest, the device lost.

python -X utf8 -m unittest discover -s tests -t . -p test_restore_gate.py
"""
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod, witness, words  # noqa: E402
from mesh.balance import Rejected  # noqa: E402
from mesh.crypto import Sealer, SigningKey  # noqa: E402
from tests import test_recovery_stake as rs  # noqa: E402 (a module, so its own tests are not collected twice)

B = rs.B


class FakeNode(types.SimpleNamespace):
    """What _restore_gate_apply/_restore_gate_check and words.restore touch on a node."""

    def event(self, kind, text, **kw):
        self.events.append((kind, text))


class RestoreGate(unittest.TestCase):
    setUp = rs.RecoveryOfAStakedAccount.setUp
    tearDown = rs.RecoveryOfAStakedAccount.tearDown
    node = rs.RecoveryOfAStakedAccount.node
    fresh_device = rs.RecoveryOfAStakedAccount.fresh_device
    sync_like_a_link = rs.RecoveryOfAStakedAccount.sync_like_a_link

    def restored_node(self):
        """words.restore on a running device with another account, then the restart: the node loads the restored account,
        a clean ledger (genesis only) and applies the marker."""
        data = os.path.join(self.tmp, "device")
        os.makedirs(data)
        old = FakeNode(account=SigningKey(), signing_key=SigningKey(), sealer=Sealer(), keys_at_rest="plain",
                       cfg=self.cfg, data_dir=data, events=[], save_ledger=lambda: None)
        with mock.patch.object(words, "_restart", lambda n: None):
            out = words.restore(old, {"words": self.text, "confirm": True})
        self.assertTrue(out.get("restored"))
        with open(os.path.join(data, nodemod.RESTORE_SYNC), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["account"], self.A.id, "the marker names the restored account")
        fresh = self.fresh_device()
        n = FakeNode(account=self.A, data_dir=data, ledger=fresh, events=[])
        nodemod.Node._restore_gate_apply(n)
        return n, fresh

    def head_of_neighbour(self):
        return witness.make_head(self.P, self.LP.network, self.LP)

    def test_1_nothing_is_signed_before_the_first_sync(self):
        n, fresh = self.restored_node()
        self.assertTrue(fresh.sync_gate, "closed after the restart")
        self.assertEqual(fresh.available(), 30 * B, "the genesis alone looks available, as in run 16")
        for what, call in (("pay", lambda: fresh.pay(self.C.id, 10 * B)), ("stake", lambda: fresh.stake(10 * B)),
                           ("unstake", lambda: fresh.unstake()), ("collect", lambda: fresh.collect_stake())):
            with self.assertRaises(Rejected, msg=what) as cm:
                call()
            self.assertEqual(cm.exception.reason, "sync", what)
        self.assertEqual(fresh.counter, 0, "no number burned")

    def test_2_a_beat_head_before_the_pages_keeps_it_closed_the_sync_opens_it_and_the_first_payment_is_covered(self):
        n, fresh = self.restored_node()
        l = types.SimpleNamespace(peer={"name": "BYTE-P"})
        head = self.head_of_neighbour()
        self.assertFalse(nodemod.Node._restore_gate_check(n, l, head), "a head of the beat before the pages: my list is shorter")
        self.assertTrue(fresh.sync_gate)
        took = self.sync_like_a_link(fresh)
        self.assertEqual(len(took), 3, "lock, lock, unlock taken once the pages covered them")
        self.assertTrue(nodemod.Node._restore_gate_check(n, l, self.head_of_neighbour()))
        self.assertIsNone(fresh.sync_gate)
        self.assertFalse(os.path.exists(os.path.join(n.data_dir, nodemod.RESTORE_SYNC)), "the marker is gone")
        self.assertIn("in sync with BYTE-P", n.events[-1][1])
        # the money picture of the network, and the payment run 16 lost is now covered
        self.assertEqual((fresh.locked(), fresh.available()), (self.LP.locked(self.A.id), self.LP.available(self.A.id)))
        self.assertEqual((fresh.locked(), fresh.available()), (80 * B, 10 * B))
        q = fresh.pay(self.C.id, 10 * B)
        self.assertEqual(q["counter"], self.LA.counter, "the next free number")
        self.assertEqual(self.LP.absorb_list([q]), {"new": 1, "conflicts": 0})
        e = fresh.now_epoch() + 1
        self.assertEqual(fresh.committee(e).weights, self.LP.committee(e).weights, "the device stays in its own committee")

    def test_3_own_statement_still_parked_keeps_it_closed(self):
        """The records came, the pages not yet; a neighbour with a short list (its head counts fewer receipts) must not
        open the gate while the own statements wait for their money."""
        n, fresh = self.restored_node()
        for s in sorted(self.LP.stake_records(), key=lambda x: x["t"]):
            self.assertFalse(fresh.take_stake(s))
        short = witness.make_head(self.C, self.LP.network, self.node(self.C))   # a fresh neighbour: genesis only
        self.assertLessEqual(short["n"], len(fresh.redeemed))
        self.assertFalse(nodemod.Node._restore_gate_check(n, types.SimpleNamespace(peer={}), short))
        self.assertTrue(fresh.sync_gate)
        with self.assertRaises(Rejected) as cm:
            fresh.pay(self.C.id, 10 * B)   # the genesis would cover it here, the network does not (80 locked)
        self.assertEqual(cm.exception.reason, "sync")

    def test_4_a_marker_of_another_account_is_dropped(self):
        data = os.path.join(self.tmp, "other")
        os.makedirs(data)
        with open(os.path.join(data, nodemod.RESTORE_SYNC), "w", encoding="utf-8") as f:
            json.dump({"account": SigningKey().id, "t": 0}, f)
        fresh = self.fresh_device()
        n = FakeNode(account=self.A, data_dir=data, ledger=fresh, events=[])
        nodemod.Node._restore_gate_apply(n)
        self.assertIsNone(fresh.sync_gate)
        self.assertFalse(os.path.exists(os.path.join(data, nodemod.RESTORE_SYNC)))
        fresh.pay(self.C.id, 1 * B)   # genesis money, nothing restored here: open

    def test_5_the_same_account_again_restores_nothing_and_leaves_no_marker(self):
        data = os.path.join(self.tmp, "same")
        os.makedirs(data)
        n = FakeNode(account=self.A, signing_key=SigningKey(), sealer=Sealer(), keys_at_rest="plain", cfg=self.cfg,
                     data_dir=data, events=[], save_ledger=lambda: None)
        with mock.patch.object(words, "_restart", lambda n: None):
            out = words.restore(n, {"words": self.text, "confirm": True})
        self.assertFalse(out["restored"])
        self.assertFalse(os.path.exists(os.path.join(data, nodemod.RESTORE_SYNC)))


if __name__ == "__main__":
    unittest.main()
