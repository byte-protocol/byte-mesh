"""Witnesses: what «online» means for the ledger (mesh/witness.py, node.py; owner 14.12.2026 10:43). Before, online was
a TCP connect to 1.1.1.1:443, a ping: a node alone on a hotspot with internet credited receipts nobody else had seen.

- Unit: signed list heads (valid, wrong node, replayed older head, freshness), online only from K distinct nodes,
  countersignatures (vouches) sign and check.
- Network, real nodes on 127.0.0.1 (nothing forced): A with two neighbours and K = 3 stays offline for the ledger, a
  receipt without a chip waits; the third neighbour's head puts A online and the waiting receipt is accepted; the
  neighbours countersign the receipt («same»); the internet ping is display only (`internet_up`).

python -I -X utf8 -m unittest discover -s tests -p test_witness.py
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import witness  # noqa: E402
from mesh.balance import Ledger, Rejected, commitment, create_genesis, receipt_id, sign_receipt  # noqa: E402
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


class HeadsUnit(unittest.TestCase):
    def setUp(self):
        self.owner = SigningKey()
        self.g = create_genesis("witness unit", [[self.owner.id, 10000]])
        self.net = self.g["network"]
        self.ledger = Ledger(self.g, self.owner)
        self.nodes = [SigningKey() for _ in range(4)]

    def head(self, k, t=None):
        return witness.make_head(k, self.net, self.ledger, t)

    def test_head_is_signed_by_the_node_of_the_link(self):
        k = self.nodes[0]
        h = self.head(k)
        self.assertEqual(len(h["digest"]), witness.FP_LEN)
        self.assertTrue(witness.check_head(h, self.net, k.id))
        self.assertFalse(witness.check_head(h, self.net, self.nodes[1].id), "a head of another node does not count")
        self.assertFalse(witness.check_head(dict(h, n=99), self.net, k.id), "changed content breaks the signature")
        self.assertFalse(witness.check_head(h, "other net", k.id))
        self.assertFalse(witness.check_head("junk", self.net, k.id))

    def test_online_only_from_k_distinct_fresh_nodes(self):
        w = witness.Witnesses(self.net, k=3)
        now = 1000.0
        for k in self.nodes[:2]:
            self.assertTrue(w.take(self.head(k, t=1000), k.id, now=now))
        self.assertEqual(w.count(now), 2)
        self.assertFalse(w.online(now))
        self.assertTrue(w.take(self.head(self.nodes[0], t=1001), self.nodes[0].id, now=now), "same node again: still 2")
        self.assertEqual(w.count(now), 2)
        self.assertTrue(w.take(self.head(self.nodes[2], t=1000), self.nodes[2].id, now=now))
        self.assertTrue(w.online(now))
        self.assertEqual(w.state(now), {"n": 3, "nodes": 3, "k": 3, "online": True, "fresh_s": witness.FRESH_S})
        # stale heads do not count any more
        self.assertFalse(w.online(now + witness.FRESH_S + 1))
        self.assertEqual(w.count(now + witness.FRESH_S + 1), 0)

    def test_replayed_older_head_and_wrong_signer_are_refused(self):
        w = witness.Witnesses(self.net, k=2)
        k = self.nodes[0]
        self.assertTrue(w.take(self.head(k, t=2000), k.id))
        self.assertFalse(w.take(self.head(k, t=1999), k.id), "an older head replayed")
        self.assertFalse(w.take(self.head(k, t=2001), self.nodes[1].id), "signed by another node than the link's")
        self.assertEqual(w.count(), 1)

    def test_k_never_below_two(self):
        self.assertEqual(witness.Witnesses(self.net, k=1).k, 2)
        self.assertEqual(witness.Witnesses(self.net, k=None).k, witness.K_DEFAULT)
        self.assertEqual(witness.Witnesses(self.net, k=5).k, 5)


class VouchUnit(unittest.TestCase):
    def test_countersignature_signs_and_checks(self):
        owner, payer, neighbour = SigningKey(), SigningKey(), SigningKey()
        g = create_genesis("vouch unit", [[payer.id, 10000]])
        net = g["network"]
        mine = Ledger(g, owner)
        theirs = Ledger(g, SigningKey())
        q = sign_receipt(payer, net, owner.id, 4000, 0)
        mine.accept(q, True)
        theirs.absorb_list([q])
        items = mine.vouch_items()
        self.assertEqual(items, [[receipt_id(q), commitment(q)]])
        answers = witness.sign_answers(neighbour, net, theirs.answer_vouch(items))
        self.assertEqual(answers[0]["s"], "same")
        self.assertTrue(witness.check_answer(answers[0], net, neighbour.id))
        self.assertFalse(witness.check_answer(answers[0], net, owner.id), "signed by another node")
        self.assertFalse(witness.check_answer(dict(answers[0], s="unknown"), net, neighbour.id))
        self.assertEqual(mine.add_vouch(receipt_id(q), neighbour.id, answers[0]), 1)
        self.assertEqual(mine.add_vouch(receipt_id(q), neighbour.id, answers[0]), 1, "one neighbour counts once")
        self.assertEqual(mine.add_vouch(receipt_id(q), owner.id, answers[0]), 0, "a vouch not signed by that node")
        # a neighbour that holds another version answers «conflict» with its version: a proof for the asker
        other = sign_receipt(payer, net, neighbour.id, 4000, 0)
        third = Ledger(g, SigningKey())
        third.absorb_list([other])
        a2 = witness.sign_answers(neighbour, net, third.answer_vouch(items))[0]
        self.assertEqual(a2["s"], "conflict")
        self.assertTrue(witness.check_answer(a2, net, neighbour.id))
        self.assertIsNotNone(mine.conflict_with(a2["other"]))
        self.assertTrue(mine.is_blocked(payer.id))
        # vouches survive state()/reload
        again = Ledger(g, owner, json.loads(json.dumps(mine.state())))
        self.assertEqual(again.vouch_count(receipt_id(q)), 1)


class WitnessesOnRealNodes(unittest.TestCase):
    """A in the middle of a star: B, C, D connect to A. K = 3. Nothing is forced online."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-witness-")
        cls.nodes = {}
        for name in ("A", "B", "C", "D"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "48" * 32, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
                 "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
                 }
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        a = cls.nodes["A"]
        cls.ports = {}
        for name in ("B", "C", "D"):
            port = free_port()
            cls.ports[name] = port
            a.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        for name in ("B", "C"):   # D joins later
            cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": cls.ports[name], "kind": "wifi"})
        cls.payer = SigningKey()
        g = create_genesis("BYTE-witness-test", [[cls.payer.id, 100000]])
        cls.net = g["network"]
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.start()
        assert wait(lambda: len(a.links) == 2, 30), "B and C did not link to A"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_two_witnesses_wait_three_accept_then_countersign(self):
        a, d = self.nodes["A"], self.nodes["D"]
        self.assertIsNone(a._online_forced, "nothing forced in this test")
        self.assertTrue(wait(lambda: a.witnesses.count() == 2, 10), a.witnesses.state())
        self.assertFalse(a.online, "two fresh heads, K = 3: the ledger is offline")
        self.assertFalse(a.status()["online"])
        self.assertEqual(a.status()["witnesses"]["n"], 2)
        q = sign_receipt(self.payer, self.net, a.account.id, 30000, 0)   # no chip
        r = a._accept_payment({"receipt": q})
        self.assertFalse(r["accepted"])
        self.assertEqual(r["reason"], "offline")
        self.assertEqual(a.ledger.balance(), 0)
        self.assertEqual(len(a.ledger.waiting), 1)
        # the third neighbour arrives: its head makes three witnesses, the waiting receipt is checked and accepted
        v = {"host": "127.0.0.1", "port": self.ports["D"], "kind": "wifi"}
        d.cfg["connect"].append(v)
        threading.Thread(target=d._connect, args=(v,), daemon=True).start()
        self.assertTrue(wait(lambda: a.witnesses.count() == 3, 20), a.witnesses.state())
        self.assertTrue(a.online)
        self.assertTrue(wait(lambda: a.ledger.balance() == 30000, 10), (a.ledger.balance(), a.ledger.waiting))
        self.assertTrue(any(e["type"] == "online" and "list heads from 3 network attachments" in e["text"] for e in a.events), a.events[-5:])
        # the neighbours get the receipt by gossip and countersign it on request
        rid = receipt_id(q)
        self.assertTrue(wait(lambda: all(rid in n.ledger.redeemed for n in self.nodes.values()), 10))
        a._ask_vouch()
        self.assertTrue(wait(lambda: a.ledger.vouch_count(rid) == 3, 10), a.ledger.vouch_count(rid))
        # the internet ping is display only, it never put the ledger online
        self.assertIn(a.status()["internet_up"], (True, False))
        a._online_forced = None
        self.assertEqual(a.online, a.witnesses.online())


if __name__ == "__main__":
    unittest.main()
