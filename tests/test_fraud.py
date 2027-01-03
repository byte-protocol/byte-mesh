"""Fraud proofs (mesh/fraud.py, mesh/balance.py; owner 14.12.2026 10:43): a double spend becomes provable, the proof
spreads through the network and blocks the key.

- Unit: a valid pair makes a proof; the same content twice, another network, a broken signature or a header that does
  not match its receipts is no proof.
- Ledger: the second version of a number (gossip or payment) makes the proof, blocks the payer, refuses its later
  receipts, the blocked key cannot pay from its own ledger any more, proofs survive state()/reload, a proof about a key
  this list never saw funded is not kept, a proof store that is full keeps working.
- Network: three real nodes on 127.0.0.1 in a line A - B - C; a key paid A and C with the same number; B sees both
  versions in gossip, makes the proof and spreads it: the key is blocked on all three.

python -I -X utf8 -m unittest discover -s tests -p test_fraud.py
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fraud  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.1):
    t = time.time() + secs
    while time.time() < t:
        if cond():
            return True
        time.sleep(step)
    return False


class ProofUnit(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("fraud unit", [[self.a.id, 10000]])
        self.net = self.g["network"]

    def test_two_versions_of_one_number_are_a_proof(self):
        q1 = sign_receipt(self.a, self.net, self.b.id, 10, 0)
        q2 = sign_receipt(self.a, self.net, self.c.id, 10, 0)
        p = fraud.make(q1, q2)
        self.assertEqual(fraud.check(p, self.net), (self.a.id, 0))
        self.assertEqual(fraud.proof_id(p), f"{self.a.id}:0")

    def test_same_content_is_one_receipt_not_a_double_spend(self):
        q1 = sign_receipt(self.a, self.net, self.b.id, 10, 0)
        with self.assertRaises(fraud.BadProof):
            fraud.make(q1, dict(q1))

    def test_other_network_broken_signature_or_other_number_is_no_proof(self):
        q1 = sign_receipt(self.a, self.net, self.b.id, 10, 0)
        q2 = sign_receipt(self.a, self.net, self.c.id, 10, 0)
        with self.assertRaises(fraud.BadProof):
            fraud.check(fraud.make(q1, q2), "another network")
        with self.assertRaises(fraud.BadProof):
            fraud.make(q1, dict(q2, sig="00" * 64))
        with self.assertRaises(fraud.BadProof):
            fraud.make(q1, dict(q2, amount=1100))   # content changed after signing: signature does not match
        with self.assertRaises(fraud.BadProof):
            fraud.make(q1, sign_receipt(self.a, self.net, self.c.id, 10, 1))   # another number
        with self.assertRaises(fraud.BadProof):
            fraud.make(q1, sign_receipt(self.b, self.net, self.c.id, 10, 0))   # another account

    def test_header_must_match_its_receipts(self):
        q1 = sign_receipt(self.a, self.net, self.b.id, 10, 0)
        q2 = sign_receipt(self.a, self.net, self.c.id, 10, 0)
        p = fraud.make(q1, q2)
        with self.assertRaises(fraud.BadProof):
            fraud.check(dict(p, counter=7), self.net)
        with self.assertRaises(fraud.BadProof):
            fraud.check(dict(p, **{"from": self.b.id}), self.net)
        with self.assertRaises(fraud.BadProof):
            fraud.check("not a dict", self.net)


class ProofLedger(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("fraud ledger", [[self.a.id, 10000]])
        self.net = self.g["network"]
        self.lb = Ledger(self.g, self.b)   # recipient B's view
        self.q1 = sign_receipt(self.a, self.net, self.b.id, 6000, 0)
        self.q2 = sign_receipt(self.a, self.net, self.c.id, 6000, 0)   # the same number spent again elsewhere

    def test_second_version_in_gossip_makes_the_proof_and_blocks_the_key(self):
        self.lb.accept(self.q1, True)
        self.assertEqual(self.lb.balance(self.b.id), 6000)
        r = self.lb.absorb_list([self.q2])
        self.assertEqual(r["conflicts"], 1)
        self.assertTrue(self.lb.is_blocked(self.a.id))
        self.assertEqual(self.lb.fraud_state()["proofs"], 1)
        self.assertEqual(self.lb.balance(self.b.id), 6000, "what was recorded before the proof stays recorded")
        self.assertEqual(len(self.lb.disputed_held()), 1)
        fresh = self.lb.take_fresh_proofs()
        self.assertEqual(len(fresh), 1)
        self.assertEqual(fraud.check(fresh[0], self.net), (self.a.id, 0))
        self.assertEqual(self.lb.take_fresh_proofs(), [], "handed out once")
        # the next number of the blocked key is refused with the reason «fraud», also in gossip
        q3 = sign_receipt(self.a, self.net, self.b.id, 1000, 1)
        with self.assertRaises(Rejected) as cm:
            self.lb.accept(q3, True)
        self.assertEqual(cm.exception.reason, "fraud")
        self.assertEqual(self.lb.absorb_list([q3])["new"], 0)

    def test_second_version_as_a_payment_is_refused_and_proven(self):
        lc = Ledger(self.g, self.c)
        lc.absorb_list([self.q1])              # C heard A's payment to B first
        with self.assertRaises(Rejected) as cm:
            lc.accept(self.q2, True)
        self.assertEqual(cm.exception.reason, "duplicate")
        self.assertTrue(lc.is_blocked(self.a.id))
        self.assertEqual(lc.balance(self.c.id), 0)

    def test_blocked_key_cannot_pay_from_its_own_ledger(self):
        la = Ledger(self.g, self.a)
        la.pay(self.b.id, 6000)                  # my own receipt, number 0
        self.assertEqual(la.take_proofs([fraud.make(self.q1, self.q2)]), 1)   # the network shows me my own clone
        self.assertTrue(la.fraud_state()["me_blocked"])
        with self.assertRaises(Rejected) as cm:
            la.pay(self.b.id, 100)
        self.assertEqual(cm.exception.reason, "fraud")

    def test_proofs_survive_state_and_reload(self):
        self.lb.accept(self.q1, True)
        self.lb.absorb_list([self.q2])
        st = json.loads(json.dumps(self.lb.state()))
        again = Ledger(self.g, self.b, st)
        self.assertTrue(again.is_blocked(self.a.id))
        self.assertEqual(again.fraud_state()["proofs"], 1)
        self.assertEqual(again.take_fresh_proofs(), [], "what was saved was spread before")
        with self.assertRaises(Rejected):
            again.accept(sign_receipt(self.a, self.net, self.b.id, 1000, 1), True)

    def test_gossip_proof_counts_only_when_it_checks_out_and_the_key_is_funded(self):
        p = fraud.make(self.q1, self.q2)
        fresh = Ledger(self.g, self.c)
        self.assertEqual(fresh.take_proofs([p]), 1, "A is funded by genesis: proof kept")
        self.assertEqual(fresh.take_proofs([p]), 0, "once")
        broken = dict(p, b=dict(self.q2, sig="11" * 64))
        self.assertEqual(Ledger(self.g, self.c).take_proofs([broken, "junk", None]), 0)
        nobody = SigningKey()   # never received anything: its pairs are no evidence worth keeping
        pn = fraud.make(sign_receipt(nobody, self.net, self.b.id, 500, 0), sign_receipt(nobody, self.net, self.c.id, 500, 0))
        self.assertEqual(Ledger(self.g, self.c).take_proofs([pn]), 0)

    def test_full_store_keeps_working(self):
        """A full store drops the proof's body, but the key is blocked all the same and the proof is handed on once
        (task dc24: before, the 1025th double spender went free). The ledger itself keeps working."""
        la = Ledger(self.g, self.c)
        old = fraud.PROOFS_MAX
        fraud.PROOFS_MAX = 1
        la.proofs["taken"] = {}   # the one slot is taken
        try:
            self.assertEqual(la.take_proofs([fraud.make(self.q1, self.q2)]), 1, "new here, spread once")
            self.assertEqual(la.fraud_state()["dropped"], 1)
            self.assertEqual(la.fraud_state()["proofs"], 1, "the store did not grow")
            self.assertTrue(la.is_blocked(self.a.id), "a full store never switches blocking off")
            self.assertEqual(la.absorb_list([self.q1])["new"], 0, "nothing of the blocked key")
            self.assertEqual(la.take_proofs([fraud.make(self.q1, self.q2)]), 0, "once")
        finally:
            fraud.PROOFS_MAX = old


class ProofSpreads(unittest.TestCase):
    """A - B - C in a line; the attacker key X (funded by genesis) pays A and C with the same number."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-fraud-")
        cls.nodes = {}
        for name in ("A", "B", "C"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "47" * 32, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "keys_at_rest": "plain",
                 "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
                 }
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        a, b, c = (cls.nodes[k] for k in "ABC")
        for x, y in ((a, b), (b, c)):
            port = free_port()
            y.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            x.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        cls.x = SigningKey()
        g = create_genesis("BYTE-fraud-test", [[cls.x.id, 100000]])
        cls.net = g["network"]
        for n in (a, b, c):
            n.set_genesis(g)
            n.online = True   # forced: this test is about the proof, test_witness.py is about the online notion
            n.start()
        assert wait(lambda: b.signing_key.id in a.links and b.signing_key.id in c.links and len(b.links) == 2, 30), "no links"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_proof_made_at_the_node_in_the_middle_blocks_the_key_everywhere(self):
        a, b, c = (self.nodes[k] for k in "ABC")
        qa = sign_receipt(self.x, self.net, a.account.id, 50000, 0)
        qc = sign_receipt(self.x, self.net, c.account.id, 50000, 0)   # the same number, spent again at C
        self.assertTrue(a._accept_payment({"receipt": qa})["accepted"])
        self.assertTrue(c._accept_payment({"receipt": qc})["accepted"])
        # A and C spread their version; B hears both, the second one makes the proof, B spreads it to A and C
        self.assertTrue(wait(lambda: all(n.ledger.is_blocked(self.x.id) for n in (a, b, c)), 20),
                        {k: n.ledger.fraud_state() for k, n in self.nodes.items()})
        self.assertTrue(any(e["type"] == "fraud" for e in a.events + c.events), "A or C logged the arriving proof")
        q2 = sign_receipt(self.x, self.net, b.account.id, 1000, 1)
        r = b._accept_payment({"receipt": q2})
        self.assertFalse(r["accepted"])
        self.assertEqual(r["reason"], "fraud")
        self.assertEqual(receipt_id(qa), receipt_id(qc))
        st = a.status()
        self.assertEqual(st["fraud"]["blocked"], 1)
        self.assertEqual(st["fraud"]["proofs"], 1)
        self.assertEqual(st["keys"]["at_rest"], "plain")


if __name__ == "__main__":
    unittest.main()
