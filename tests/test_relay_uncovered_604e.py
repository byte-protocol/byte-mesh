"""A relay stops crediting a neighbour that pays with money its view does not know (task 604e, 26.12.2026).

Until 0.128 a relaying receipt held as an offline payment answered the invoice whatever its state, so a payer on a forked
view (phone «Phone A», 22.12.2026, task 5874) was relayed on credit for ever. Now:

 1. WaitingState   Ledger.waiting_state: secure / uncovered / waiting / None
 2. Uncovered      an «uncovered» receipt answers the invoice but pays nothing down: the neighbour is not served, told once
 3. Resolved       the receipt becomes secure: served again at once
 4. Dropped        the ledger drops it: the amount is debt again and follows the ordinary rule (INVOICE_WAIT_S)
 5. Waiting        an ordinary offline payment (covered, no certificate yet) still pays down as before

python -X utf8 -m unittest tests.test_relay_uncovered_604e -v
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import node as nodemod  # noqa: E402
from mesh.balance import Rejected, create_genesis, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from test_audit_dc24_relay import node  # noqa: E402
from test_net_security import FakeLink  # noqa: E402

AMOUNT = 5000


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-604e-")
        self.r = node(self.folder, "R")
        self.payer = SigningKey()
        self.r.set_genesis(create_genesis("BYTE-604e", [[self.r.account.id, 10 ** 6], [self.payer.id, 10]]))
        self.l = FakeLink(self.payer.id, "Phone A")
        self.r.links[self.l.id] = self.l

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def pay(self, state, counter=1):
        """R invoiced A; A answers with a receipt the ledger holds offline in the given waiting state."""
        ref = f"relay:-1:{counter:032x}"
        now = time.time()
        with self.r.lock:
            self.r.open_invoices[ref] = {"debtor": self.l.id, "amount": AMOUNT, "t": now}
            self.r.receivable[self.l.id] = self.r.receivable.get(self.l.id, 0) + AMOUNT
            self.r.unpaid_since.setdefault(self.l.id, now)
        q = sign_receipt(self.payer, self.r.ledger.g["network"], self.r.account.id, AMOUNT, counter, reference=ref)
        self.state = {receipt_id(q): state}
        with mock.patch.object(self.r.ledger, "accept", side_effect=Rejected("offline", "waiting for the certificate")), \
                mock.patch.object(self.r.ledger, "waiting_state", side_effect=lambda rid: self.state.get(rid)),                 mock.patch.object(self.r, "save_ledger"):
            self.r._payment_received(self.l, {"type": "payment", "receipt": q, "ref": ref})
        return receipt_id(q)

    def unpaid(self):
        with mock.patch.object(self.r.ledger, "waiting_state", side_effect=lambda rid: self.state.get(rid)):
            return self.r._unpaid(self.l)


class WaitingState(unittest.TestCase):
    def test_the_four_states(self):
        folder = tempfile.mkdtemp(prefix="byte-604e-ws-")
        try:
            r, payer = node(folder, "R"), SigningKey()
            r.set_genesis(create_genesis("BYTE-604e-ws", [[r.account.id, 10 ** 6], [payer.id, 10]]))
            led = r.ledger
            q = sign_receipt(payer, led.g["network"], r.account.id, AMOUNT, 1)
            rid = receipt_id(q)
            self.assertIsNone(led.waiting_state(rid), "never here")
            led.waiting.append(q)
            self.assertEqual(led.waiting_state(rid), "waiting", "no checkpoint: an ordinary offline payment")
            with mock.patch.object(led, "checkpoint", {"epoch": 1}):
                self.assertEqual(led.waiting_state(rid), "uncovered", "the payer holds 10, pays 5000")
            led.waiting.remove(q)
            led.final_ids.add(rid)
            self.assertEqual(led.waiting_state(rid), "secure")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class Uncovered(Base):
    def test_an_uncovered_receipt_stops_the_relaying_and_is_told_once(self):
        rid = self.pay("uncovered")
        self.assertEqual(self.r.receivable[self.l.id], 0, "answered: no double invoice (task 4de8)")
        self.assertEqual(self.r.uncovered_in[self.l.id], {rid: AMOUNT})
        self.assertTrue(self.unpaid(), "not served at once, no INVOICE_WAIT_S of credit")
        self.assertTrue(self.unpaid())
        told = [e for e in self.r.events if e.get("why") == "uncovered" and "Relaying for" in e["text"]]
        self.assertEqual(len(told), 1, told)
        with mock.patch.object(nodemod, "UNPAID_FORGET_S", 0):
            self.assertTrue(self.unpaid(), "the write-off of old debt does not lift it")


class Resolved(Base):
    def test_a_receipt_that_becomes_secure_pays_as_usual(self):
        rid = self.pay("uncovered")
        self.assertTrue(self.unpaid())
        self.state[rid] = "secure"
        self.assertFalse(self.unpaid(), "served again")
        self.assertNotIn(self.l.id, self.r.uncovered_in)
        self.assertNotIn(self.l.id, self.r.unpaid_since)


class Dropped(Base):
    def test_a_dropped_receipt_is_debt_again(self):
        rid = self.pay("uncovered")
        self.state[rid] = None
        with mock.patch.object(nodemod, "INVOICE_WAIT_S", 60):
            self.assertFalse(self.unpaid(), "ordinary rule: served inside the wait")
        self.assertEqual(self.r.receivable[self.l.id], AMOUNT, "the lost amount is owed again")
        self.assertIn(self.l.id, self.r.unpaid_since)
        with mock.patch.object(nodemod, "INVOICE_WAIT_S", -1), mock.patch.object(nodemod, "UNPAID_FORGET_S", 10 ** 6):
            self.assertTrue(self.unpaid(), "then «unpaid invoice» like any debtor that does not pay")


class Waiting(Base):
    def test_an_ordinary_offline_payment_still_pays_down(self):
        self.pay("waiting")
        self.assertEqual(self.r.receivable[self.l.id], 0)
        self.assertNotIn(self.l.id, self.r.unpaid_since)
        self.assertNotIn(self.l.id, self.r.uncovered_in)
        with mock.patch.object(nodemod, "INVOICE_WAIT_S", -1):
            self.assertFalse(self.unpaid(), "offline use without confirmers is not refused")


if __name__ == "__main__":
    unittest.main()
