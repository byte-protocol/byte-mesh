"""Relaying debt: a receipt settles it only with the reference of an open invoice, and only once.

Finding 11.12. (overall review): a neighbour could show an old, publicly known receipt again (or any receipt addressed to
the creditor) and so never pay its relaying debt. Now the creditor keeps its open invoice references (random, co-signed in
the receipt) and settles only against them; each reference counts once.

python -m unittest tests.test_invoice_replay -v
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.pricing import RATE_BASE as U  # noqa: E402   counts are hundredths of a BYTE = ledger units since 14.12.
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


class FakeLink:
    """The link as the node sees it: id of the neighbour, its name, and what we send to it."""

    def __init__(self, peer_node):
        self.id, self.peer, self.sent = peer_node.signing_key.id, {"name": peer_node.name}, []

    def send(self, header, raw=b""):
        self.sent.append(header)


class InvoiceReplay(unittest.TestCase):
    def setUp(self):
        self.folder = o = tempfile.mkdtemp()
        self.c = Node(make_config(o, "Creditor", 19541))      # relayed for the debtor
        self.d = Node(make_config(o, "Debtor", 19542))
        g = create_genesis("BYTE-invoice-replay | units:8", [[self.c.account.id, 1000 * U], [self.d.account.id, 1000 * U]])   # 1000 BYTE each, in the unit of the new rule (task 44bc)
        for n in (self.c, self.d):
            n.set_genesis(g)
            n.online = True
        self.to_d, self.to_c = FakeLink(self.d), FakeLink(self.c)   # creditor's link to the debtor and back
        self.c.receivable[self.d.signing_key.id] = 100 * U
        self.d.payable[self.c.signing_key.id] = 100 * U

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def owed(self):
        return self.c.receivable.get(self.d.signing_key.id, 0)

    def invoice_and_pay(self):
        """Creditor invoices, debtor pays it honestly -> the payment message the debtor sent."""
        self.c._send_invoice(self.to_d)
        inv = self.to_d.sent[-1]
        self.assertEqual(inv["type"], "invoice")
        self.d._invoice(self.to_c, inv)
        pay = self.to_c.sent[-1]
        self.assertEqual(pay["type"], "payment")
        return pay

    def test_honest_payment_settles_the_debt(self):
        pay = self.invoice_and_pay()
        self.assertEqual(pay["receipt"]["reference"], pay["ref"])
        self.c._payment_received(self.to_d, pay)
        self.assertEqual(self.owed(), 0)
        self.assertEqual(self.c.open_invoices, {})

    def test_replayed_receipt_settles_nothing(self):
        pay = self.invoice_and_pay()
        self.c._payment_received(self.to_d, pay)
        self.assertEqual(self.owed(), 0)
        # new relaying debt, then the debtor shows the same (public) receipt again instead of paying
        self.c.receivable[self.d.signing_key.id] = 70 * U
        self.c._send_invoice(self.to_d)
        self.c._payment_received(self.to_d, pay)
        self.assertEqual(self.owed(), 70 * U)
        self.assertEqual(len(self.c.open_invoices), 1)       # the new invoice stays open

    def test_same_receipt_twice_counts_once(self):
        self.c.receivable[self.d.signing_key.id] = 200 * U     # debtor's own count is 100: pays 100 of the 200
        pay = self.invoice_and_pay()
        self.c._payment_received(self.to_d, pay)
        self.c._payment_received(self.to_d, pay)
        self.assertEqual(self.owed(), 100 * U)

    def test_foreign_receipt_to_creditor_without_reference_settles_nothing(self):
        self.c._send_invoice(self.to_d)
        q = self.d.ledger.pay(self.c.account.id, U, "a gift, not an invoice")   # a real, valid receipt to the creditor
        self.c._payment_received(self.to_d, {"type": "payment", "receipt": q, "ref": self.to_d.sent[-1]["ref"]})
        self.assertEqual(self.owed(), 100 * U)

    def test_offline_receipt_answers_the_invoice_once(self):
        """Task 4de8 (real Laptop relaying for the Phone B, neither has a chip, too few witnesses): the receipt waits as an
        offline payment, but the invoice is answered; before, the debt stayed and the next invoice billed it again."""
        self.c.online = False
        pay = self.invoice_and_pay()
        self.c._payment_received(self.to_d, pay)
        self.assertEqual(self.owed(), 0)
        self.assertEqual(self.c.open_invoices, {})
        self.assertEqual([x["amount"] for x in self.c.ledger.pending_in()], [pay["receipt"]["amount"]])
        self.c._payment_received(self.to_d, pay)                 # shown again: settles nothing more
        self.c.receivable[self.d.signing_key.id] = 30 * U
        self.c._send_invoice(self.to_d)
        self.assertEqual(self.to_d.sent[-1]["amount"], 30 * U)   # only the new debt, not the waiting one again

    def test_malformed_payment_does_not_crash(self):
        for h in ({"type": "payment"}, {"type": "payment", "receipt": "x"}, {"type": "payment", "receipt": {"reference": 5}}):
            self.c._payment_received(self.to_d, h)
        self.assertEqual(self.owed(), 100 * U)

    def test_open_invoices_are_bounded_per_neighbour(self):
        for _ in range(nodemod.INVOICES_OPEN_MAX + 5):
            self.c._send_invoice(self.to_d)
        self.assertEqual(len(self.c.open_invoices), nodemod.INVOICES_OPEN_MAX)
        newest = self.to_d.sent[-1]["ref"]
        self.assertIn(newest, self.c.open_invoices)


if __name__ == "__main__":
    unittest.main()
