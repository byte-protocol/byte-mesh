"""Two classes of a payment (owner 14.12.2026 18:14): «A transaction is only a (secure) transaction when it is secure.
Otherwise it is an OFFLINE PAYMENT, handled apart and clearly visible as such.»

- Unit (Ledger): a receipt to me that reaches the list by gossip while I am offline is in the list (balance) but NOT
  available; it is listed under pending_in («unchecked»); pay() refuses to spend it and says why; the online check
  (check_waiting(True) / confirm_online) makes it secure. A receipt that arrives directly while offline waits
  (pending_in «waiting»), online it is secure at once; a receipt accepted online is secure.
- Real nodes on 127.0.0.1 (nothing forced at the recipient): P pays A while A has only two witnesses (K = 3): P's
  payment is an offline payment (state in the result, in P's payments_out and event), A's status shows balance 0 and the
  payment under pending_in, the «pending» event names it; P asks (pay_check) and hears «offline». The third neighbour
  arrives, A is online, the payment is secure (A's balance, event with state secure), and A tells P over the direct
  link (pay_ok): P's record flips to secure by itself.

python -I -X utf8 -m unittest discover -s tests -p test_payment_state.py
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

from mesh import balance  # noqa: E402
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


class LedgerClasses(unittest.TestCase):
    def setUp(self):
        self.payer, self.me = SigningKey(), SigningKey()
        self.g = create_genesis("payment classes", [[self.payer.id, 100000], [self.me.id, 5000]])
        self.net = self.g["network"]
        self.ledger = Ledger(self.g, self.me)

    def test_gossip_receipt_offline_is_listed_but_not_available_until_the_online_check(self):
        q = sign_receipt(self.payer, self.net, self.me.id, 30000, 0)
        self.assertEqual(self.ledger.absorb_list([q]), {"new": 1, "conflicts": 0})
        self.assertEqual(self.ledger.balance(), 35000, "the list balance counts it (coverage for others)")
        self.assertEqual(self.ledger.available(), 5000, "available = secure money only: genesis, not the unchecked receipt")
        pend = self.ledger.pending_in()
        self.assertEqual([(p["amount"], p["why"], p["state"]) for p in pend], [(30000, "unchecked", balance.OFFLINE)])
        self.assertEqual(self.ledger.pending_total(), 30000)
        self.assertEqual(self.ledger.receipt_state(q), balance.OFFLINE)
        # it cannot be spent, and the reason says so
        with self.assertRaises(Rejected) as cm:
            self.ledger.pay(self.payer.id, 10000)
        self.assertEqual(cm.exception.reason, "coverage")
        self.assertIn("offline payments, not confirmed yet", str(cm.exception))
        self.assertEqual(self.ledger.pay(self.payer.id, 5000)["amount"], 5000, "the secure part can be spent")
        # presented again while offline: still an offline payment
        with self.assertRaises(Rejected) as cm:
            self.ledger.accept(q, online=False)
        self.assertEqual(cm.exception.reason, "offline")
        # the online check makes it secure
        done = self.ledger.check_waiting(True)
        self.assertEqual([receipt_id(x) for x in done], [receipt_id(q)])
        self.assertEqual(self.ledger.available(), 30000)
        self.assertEqual(self.ledger.pending_in(), [])
        self.assertEqual(self.ledger.receipt_state(q), balance.SECURE)
        self.assertIn(receipt_id(q), self.ledger.state()["checked"], "secure survives a restart")
        again = Ledger(self.g, self.me, self.ledger.state())
        self.assertEqual(again.available(), 30000)
        self.assertEqual(again.pending_in(), [])

    def test_direct_receipt_offline_waits_online_is_secure(self):
        q = sign_receipt(self.payer, self.net, self.me.id, 20000, 0)
        with self.assertRaises(Rejected) as cm:
            self.ledger.accept(q, online=False)
        self.assertEqual(cm.exception.reason, "offline")
        self.assertIn("offline payment", str(cm.exception))
        self.assertEqual(self.ledger.balance(), 5000)
        self.assertEqual(self.ledger.available(), 5000)
        pend = self.ledger.pending_in()
        self.assertEqual([(p["amount"], p["why"]) for p in pend], [(20000, "waiting")])
        self.assertIsNotNone(pend[0]["since"])
        self.assertEqual(self.ledger.receipt_state(q), balance.OFFLINE)
        self.assertEqual(len(self.ledger.check_waiting(False)), 0, "offline nothing changes")
        done = self.ledger.check_waiting(True)
        self.assertEqual(len(done), 1)
        self.assertEqual(self.ledger.available(), 25000)
        self.assertEqual(self.ledger.pending_in(), [])
        self.assertEqual(self.ledger.receipt_state(q), balance.SECURE)
        # a second receipt accepted online is secure at once
        q2 = sign_receipt(self.payer, self.net, self.me.id, 10000, 1)
        self.ledger.accept(q2, online=True)
        self.assertEqual(self.ledger.receipt_state(q2), balance.SECURE)
        self.assertEqual(self.ledger.available(), 35000)
        self.assertEqual(self.ledger.balance(), self.ledger.available())


class PaymentClassesOnRealNodes(unittest.TestCase):
    """A (recipient, K = 3) in the middle: P (payer) and C connect to A; D joins later. Nothing forced at A."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-paystate-")
        cls.nodes = {}
        for name in ("A", "P", "C", "D"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "49" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
                 "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        a = cls.nodes["A"]
        cls.ports = {}
        for name in ("P", "C", "D"):
            port = free_port()
            cls.ports[name] = port
            a.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        for name in ("P", "C"):   # D joins later
            cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": cls.ports[name], "kind": "wifi"})
        g = create_genesis("BYTE-paystate-test", [[cls.nodes["P"].account.id, 100000]])
        cls.net = g["network"]
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.start()
        assert wait(lambda: len(a.links) == 2, 30), "P and C did not link to A"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_offline_payment_is_apart_and_turns_secure_with_the_online_check(self):
        a, p, d = self.nodes["A"], self.nodes["P"], self.nodes["D"]
        self.assertIsNone(a._online_forced)
        self.assertTrue(wait(lambda: a.witnesses.count() == 2, 10), a.witnesses.state())
        self.assertFalse(a.online)
        self.assertTrue(wait(lambda: a.signing_key.id in p.topo and a.topo.get(p.signing_key.id, {}).get("account"), 20))
        # P pays A: A is offline for the ledger -> an OFFLINE PAYMENT
        r = p.pay(a.signing_key.id, 30000)
        self.assertEqual(r["stat"]["state"], balance.OFFLINE, r)
        rid = r["stat"]["rid"]
        self.assertFalse(r["head"]["accepted"])
        self.assertEqual(r["head"]["state"], balance.OFFLINE)
        self.assertEqual(p.pay_out[rid]["state"], balance.OFFLINE)
        self.assertEqual(p.status()["payments_out"][0]["state"], balance.OFFLINE)
        self.assertEqual(p.status()["payments_out"][0]["id"], rid)
        ev = [e for e in p.events if e["type"] == "sent" and e.get("rid") == rid]
        self.assertEqual(ev[-1]["state"], balance.OFFLINE)
        self.assertIn("offline payment, not confirmed yet", ev[-1]["text"])
        self.assertEqual(p.ledger.available(), 70000, "the payer's money is gone either way")
        # the recipient: not available, listed apart, named in an event
        st = a.status()
        self.assertEqual(st["balance"], 0)
        self.assertEqual(st["pending_in"]["total"], 30000)
        self.assertEqual([(x["amount"], x["why"], x["state"]) for x in st["pending_in"]["items"]], [(30000, "waiting", balance.OFFLINE)])
        self.assertEqual(st["pending_in"]["items"][0]["id"], rid)
        pe = [e for e in a.events if e["type"] == "pending"]
        self.assertEqual(len(pe), 1, pe)
        self.assertEqual(pe[0]["state"], balance.OFFLINE)
        self.assertEqual(pe[0]["rid"], rid)
        self.assertIn("does not count as available balance", pe[0]["text"])
        # P asks: still offline at A
        ck = p.pay_check(rid)
        self.assertEqual(ck["recipient"], balance.OFFLINE, ck)
        self.assertEqual(p.pay_out[rid]["state"], balance.OFFLINE)
        # the third neighbour: A online, the payment secure, A tells P over the direct link
        v = {"host": "127.0.0.1", "port": self.ports["D"], "kind": "wifi"}
        d.cfg["connect"].append(v)
        threading.Thread(target=d._connect, args=(v,), daemon=True).start()
        self.assertTrue(wait(lambda: a.witnesses.count() == 3, 20), a.witnesses.state())
        self.assertTrue(wait(lambda: a.ledger.available() == 30000, 10), (a.ledger.available(), a.ledger.waiting))
        st = a.status()
        self.assertEqual(st["balance"], 30000)
        self.assertEqual(st["pending_in"], {"total": 0, "items": []})
        se = [e for e in a.events if e["type"] == "received" and e.get("rid") == rid]
        self.assertEqual(se[-1]["state"], balance.SECURE, se)
        self.assertIn("secure now", se[-1]["text"])
        self.assertTrue(wait(lambda: p.pay_out[rid]["state"] == balance.SECURE, 10), p.pay_out[rid])
        self.assertEqual(p.status()["payments_out"][0]["state"], balance.SECURE)
        pe = [e for e in p.events if e["type"] == "sent" and e.get("rid") == rid]
        self.assertEqual(pe[-1]["state"], balance.SECURE)
        self.assertIn("is secure now", pe[-1]["text"])
        # the record survives a restart of the payer's node
        with open(os.path.join(p.data_dir, "payments.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)[rid]["state"], balance.SECURE)
        # a payment to an online recipient is secure at once
        r2 = p.pay(a.signing_key.id, 1000)
        self.assertEqual(r2["stat"]["state"], balance.SECURE, r2)
        self.assertEqual(a.ledger.receipt_state({"from": p.account.id, "counter": 1}), balance.SECURE)
        self.assertEqual(a.status()["balance"], 31000)
        self.assertEqual(p.pay_check(r2["stat"]["rid"])["note"], "nothing to check")


if __name__ == "__main__":
    unittest.main()
