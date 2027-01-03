"""A friend request shows its real state also when the receiver refuses its fee, and a lost yes is never lost for good
(19.12.2026, real devices PC / Phone C / Phone B, task 6246; owner 15.12.2026 01:24 «the request shows its real state»).

Three real nodes on 127.0.0.1 with a balance (own genesis): Anna -- Relay -- the owner, so Anna's request goes as an onion
over the relay (the way the PC reached the Phone B).

- A: the Phone B dropped the PC's request without a word (its fee receipt came from the previous network), the PC showed
  «Delivered: waiting for the answer». Now the receiver answers contact_decline reason «fee_refused» with the reason, the
  sender shows «failed» with it; a request whose fee is of another network is not even sent; asking again reuses a fee of
  this network (never paid twice) and pays once where the old fee was never paid here.
- B: the Phone B's yes found no way (Relays 3, four devices) and was dropped without a word; «Try again» on the PC said
  «already delivered», only a second PAID request helped. Now the yes stays in the outbox with the real reason and goes out
  by itself as soon as a way is there, and «Try again» / asking again on a delivered request sends the same request (same
  nonce and fee): its yes rides back in the reply, nothing is paid twice.

python -I -X utf8 -m unittest discover -s tests -t . -p test_contact_answer.py -v
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import contacts as contactsmod  # noqa: E402
from mesh.balance import Rejected  # noqa: E402
from tests import test_contact_fee as cf  # noqa: E402  (module, so its tests are not collected here again)
from tests.test_payment_fee import wait  # noqa: E402

FEE = contactsmod.DEFAULT_FEE


class ContactAnswer(unittest.TestCase):
    setUp, tearDown, net = cf.ContactFee.setUp, cf.ContactFee.tearDown, cf.ContactFee.net

    def routed(self):
        a, m, r = self.net([("Anna", "Relay"), ("Relay", "Alice")])
        self.assertNotIn(m.signing_key.id, a.links)        # Anna reaches the owner only over the relay
        return a, m, r

    @staticmethod
    def send(node, dev):
        return (node.contact_book.items.get(dev) or {}).get("send") or {}

    def test_refused_fee_is_shown_not_delivered(self):
        a, m, r = self.routed()
        mid, aid = m.signing_key.id, a.signing_key.id
        real = m.ledger.accept

        def other_net(q, *x, **k):
            if str(q.get("reference", "")).startswith(contactsmod.FEE_REF):
                raise Rejected("network", "Receipt from a different network")
            return real(q, *x, **k)
        m.ledger.accept = other_net
        b0a = a.ledger.balance()
        res = a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: self.send(a, mid).get("state") in ("failed", "delivered"), 20))
        time.sleep(1)
        s = self.send(a, mid)
        self.assertEqual(s.get("state"), "failed", s)              # was «Delivered: waiting for the answer»
        self.assertIn("different network", s.get("note", ""))
        self.assertIn("nothing is paid twice", s["note"])          # a fee of this network: the same one goes again
        self.assertNotEqual((res.get("request") or {}).get("state"), "delivered")
        self.assertIsNone(m.contact_book.state(aid))
        self.assertNotIn(mid, a.contact_book.waiting())            # no endless tries
        # the owner's ledger takes it now: asking again sends the SAME request with the same receipt, no second fee
        m.ledger.accept = real
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in", 20))
        self.assertEqual(a.ledger.balance(), b0a - FEE)

    def test_fee_of_another_network_is_not_sent_and_paid_once_here(self):
        a, m, r = self.routed()
        mid, aid = m.signing_key.id, a.signing_key.id
        b0a = a.ledger.balance()
        # a request still waiting from before a network switch: its receipt is of the old network
        a.contact_book.asked(mid, "Alice")
        old = {"network": "BYTE-old-network", "from": a.account.id, "to": "0" * 64, "amount": FEE, "counter": 1,
               "reference": contactsmod.fee_reference("0ld0ld"), "chip": None, "sig": "00"}
        a.contact_book.out_start(mid, {"nonce": "0ld0ld", "fee": old})
        a._out_try(mid, force=True)
        s = self.send(a, mid)
        self.assertEqual(s.get("state"), "failed", s)
        self.assertIn("another network", s.get("note", ""))
        with self.assertRaises(ValueError):                        # «Try again» cannot resend a worthless fee
            a.contacts_retry(mid)
        a.contacts_request(dev=mid, pay=FEE)                       # asking again pays once, in this network
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in", 20))
        self.assertEqual(a.ledger.balance(), b0a - FEE)

    def test_lost_yes_is_kept_and_sent_again(self):
        a, m, r = self.routed()
        mid, aid = m.signing_key.id, a.signing_key.id
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in", 20))
        self.assertTrue(wait(lambda: self.send(a, mid).get("state") == "delivered", 20))
        real = m._contact_send

        def no_way(dev, type_, relays=None, **kw):
            raise m.ContactWayError("Only 1 of 3 relays reachable right now.")
        m._contact_send = no_way
        m.contacts_action("accept", aid)
        ans = [c for c in m.contacts_status()["contacts"] if c["id"] == aid][0].get("answer") or {}
        self.assertEqual((ans.get("type"), ans.get("state")), ("contact_accept", "underway"), ans)   # was gone without a word
        self.assertIn("relays", ans.get("note", ""))
        self.assertEqual(a.contact_book.state(mid), "pending_out")
        m._contact_send = real                                     # a way again: the outbox sends it by itself
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(mid), 30))
        self.assertTrue(wait(lambda: "answer" not in (m.contact_book.items.get(aid) or {}), 10))

    def test_delivered_request_sent_again_without_second_fee(self):
        a, m, r = self.routed()
        mid, aid = m.signing_key.id, a.signing_key.id
        b0a, b0m = a.ledger.balance(), m.ledger.balance()
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: self.send(a, mid).get("state") == "delivered", 20))
        m._contact_send = lambda *x, **k: (_ for _ in ()).throw(OSError("no way"))   # its yes never leaves the Phone B
        m.contacts_action("accept", aid)
        m.contact_book.ans_done(aid)                               # (the outbox is tested above: here the sender heals it)
        self.assertEqual(a.contact_book.state(mid), "pending_out")
        r1 = a.contacts_retry(mid)                                 # was «This request is already delivered»
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(mid), 20), r1.get("request"))
        self.assertEqual(a.ledger.balance(), b0a - FEE)            # one fee, not two
        self.assertTrue(wait(lambda: m.ledger.balance() == b0m + FEE, 10))
        # the same over «add contact» again (what the PC did): a delivered, unanswered request goes again, no second fee
        a.contact_book.drop(mid)
        m.contact_book.drop(aid)
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in", 20))
        self.assertTrue(wait(lambda: self.send(a, mid).get("state") == "delivered", 20))
        m.contacts_action("accept", aid)                           # the yes is lost again (no way from the owner)
        m.contact_book.ans_done(aid)
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(mid), 20))
        self.assertEqual(a.ledger.balance(), b0a - 2 * FEE)        # two requests in all, each paid once


if __name__ == "__main__":
    unittest.main()
