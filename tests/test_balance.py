"""Balance ledger (mesh/balance.py): malformed receipts from the network are refused cleanly (audit 2026-12-11).

python -m unittest tests.test_balance -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.balance import Ledger, Rejected, create_genesis, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402


def raw_receipt(k, network, to, amount, counter, reference=""):
    """Validly signed, but with the field types exactly as given (what a hostile node can send)."""
    q = {"network": network, "from": k.id, "to": to, "amount": amount, "counter": counter, "reference": reference,
         "chip": None}
    q["sig"] = k.sign(receipt_text(q))
    return q


class MalformedReceipts(unittest.TestCase):
    def setUp(self):
        self.a, self.b = SigningKey(), SigningKey()
        self.g = create_genesis("balance test", [[self.a.id, 10000]])
        self.net = self.g["network"]
        self.ledger = Ledger(self.g, self.b)

    def test_missing_or_wrong_typed_fields_do_not_crash_gossip(self):
        """Before: a gossip entry without 'to' or with a number as 'from' raised KeyError/TypeError out of
        absorb_list, so one bad entry aborted the whole list."""
        good = sign_receipt(self.a, self.net, self.b.id, 1000, 0)
        bad = [{"network": self.net, "amount": 500}, {"network": self.net, "amount": 500, "from": 123},
               dict(good, sig=None), dict(good, to=None), dict(good, reference=7), "not a dict",
               {k: v for k, v in good.items() if k != "chip"}]
        r = self.ledger.absorb_list(bad + [good])
        self.assertEqual(r["new"], 1)
        self.assertEqual(self.ledger.balance(self.b.id), 1000)
        for q in bad[:-1]:
            if isinstance(q, dict):
                with self.assertRaises(Rejected):
                    self.ledger.accept(q, True)

    def test_number_must_be_a_whole_number(self):
        """Before: counter "1" and 1 gave the same receipt id, a validly signed second receipt was counted as a
        double spend (false alarm); bool/float amounts and numbers were accepted."""
        q1 = sign_receipt(self.a, self.net, self.b.id, 1000, 1)
        q_str = raw_receipt(self.a, self.net, self.b.id, 2000, "1")
        q_bool = raw_receipt(self.a, self.net, self.b.id, True, 2)
        q_float = raw_receipt(self.a, self.net, self.b.id, 500, 3.0)
        r = self.ledger.absorb_list([q1, q_str, q_bool, q_float])
        self.assertEqual((r["new"], r["conflicts"]), (1, 0))
        for q in (q_str, q_bool, q_float):
            with self.assertRaises(Rejected) as e:
                self.ledger._check_format(q)
            self.assertEqual(e.exception.reason, "format")

    def test_pay_refuses_invalid_recipient_and_amount(self):
        """A receipt to a garbage account would be kept by the payer but refused by every other node (split ledger)."""
        own = Ledger(self.g, self.a)
        for to, amount in (("not-an-account", 500), (self.b.id.upper(), 500), (self.b.id, 250.0), (self.b.id, True), (self.b.id, 99)):
            with self.assertRaises(Rejected):
                own.pay(to, amount)
        self.assertEqual(own.balance(), 10000)
        q = own.pay(self.b.id, 700, "ref")
        self.assertEqual(self.ledger.absorb_list([q])["new"], 1)


if __name__ == "__main__":
    unittest.main()
