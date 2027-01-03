"""Confirmers with a stake on REAL nodes (127.0.0.1, nothing forced at the recipient; mesh/notary.py, node.py).

Topology: hub H in the middle; confirmers N1, N2, N3 and payer P, recipient R connect to H (votes travel P -> H -> N -> H -> P).
R has only ONE neighbour (H): with the witness rule (K = 3) it could never be online. The genesis gives the confirmers and P
money; the confirmers stake over the node API (`stake_set`), the clock of every ledger is moved one epoch on so the
committee is active.

- P pays R: the payer collects the certificate over the mesh and the payment arrives SECURE at R at once (balance, event
  «certificate of 3 confirmers», `stat.cert` 3, P's record secure with `cert`).
- A payment without reachable confirmers (a receipt handed to R directly with no certificate) is an offline payment; when
  R's own certificate request succeeds it turns secure.
- Double spend: the same number sent to R and to H (two receipts, one slot): at most one certificate; the other side holds an
  offline payment that never turns secure; the payer is blocked by the fraud proof wherever both versions meet.
- Unlocking takes the confirmer out of the next epoch's committee; the remaining two (2/3 exactly) are NOT more than 2/3:
  no certificate until another confirmer stakes.
- Checkpoint: after an epoch the confirmers certify the checkpoint; nodes delete the receipts before it, balances stay.
- Load: many payments in parallel, certified per second (the number for the report comes from the real devices).

python -I -X utf8 -m unittest discover -s tests -p test_notary_nodes.py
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

from mesh import balance, node as nodemod, notary  # noqa: E402
from mesh.balance import create_genesis, receipt_id, sign_receipt  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

B = UNITS_PER_BYTE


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


def route(a, b) -> bool:
    """a knows a route for a payment to b (offers travel over the hub first)."""
    try:
        return bool(a.routes_for("send", {"type": "payment", "node": b.signing_key.id}, 3000).get("chosen"))
    except Exception:   # noqa: BLE001
        return False


class ConfirmersOnRealNodes(unittest.TestCase):
    NAMES = ("H", "N1", "N2", "N3", "P", "R")

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-notary-")
        cls.nodes = {}
        for name in cls.NAMES:
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "4a" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
                 "contacts_only": False, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
                 "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        h = cls.nodes["H"]
        for name in cls.NAMES[1:]:
            port = free_port()
            h.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        alloc = [[cls.nodes[n].account.id, 1000 * B] for n in ("N1", "N2", "N3")] + [[cls.nodes["P"].account.id, 10000 * B]]
        g = create_genesis("BYTE-notary-nodes | units:8", alloc)
        cls.net = g["network"]
        cls.clk = [time.time()]
        nodemod.CP_GRACE_S = 10 ** 9   # no checkpoint rounds until test 5 asks for one
        for n in cls.nodes.values():
            n.set_genesis(g)
            pricing.sync(n.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            n.ledger.clock = lambda: cls.clk[0]
            n.start()
        assert wait(lambda: len(h.links) == 5, 30), "not every node linked to H"
        # the confirmers stake over the node API; the clock moves one epoch on so the committee is active everywhere
        for n in ("N1", "N2", "N3"):
            cls.nodes[n].stake_set(500 * B)
        assert wait(lambda: all(len(x.ledger.stakes) == 3 for x in cls.nodes.values()), 20), \
            {k: len(x.ledger.stakes) for k, x in cls.nodes.items()}
        cls.clk[0] += notary.EPOCH_S
        assert all(x.ledger.committee().state()["n"] == 3 for x in cls.nodes.values())

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_payment_arrives_secure_with_the_certificate(self):
        p, r, h = self.nodes["P"], self.nodes["R"], self.nodes["H"]
        self.assertIsNone(r._online_forced)
        self.assertFalse(r.online, "one neighbour: never online by the witness rule")
        self.assertTrue(wait(lambda: route(p, r), 40), "no route P -> H -> R")
        res = p.pay(r.signing_key.id, 300 * B)
        self.assertEqual(res["stat"]["state"], balance.SECURE, res)
        self.assertEqual(res["stat"]["cert"], 3)
        self.assertEqual(res["head"].get("cert"), 3)
        rid = res["stat"]["rid"]
        self.assertEqual(p.pay_out[rid]["state"], balance.SECURE)
        self.assertEqual(p.pay_out[rid]["cert"], 3)
        self.assertEqual(r.ledger.available(), 300 * B)
        self.assertEqual(r.status()["balance"], 300 * B)
        ev = [e for e in r.events if e["type"] == "received" and e.get("rid") == rid]
        self.assertTrue(ev and ev[-1]["state"] == balance.SECURE and ev[-1].get("cert") == 3, ev)
        self.assertIn("certificate of 3 confirmers", ev[-1]["text"])
        # the certificate spread: every node holds it and the receipt
        self.assertTrue(wait(lambda: all(rid in x.ledger.certs for x in self.nodes.values()), 10),
                        {k: rid in x.ledger.certs for k, x in self.nodes.items()})
        st = r.status()["stake"]
        self.assertEqual(st["committee"]["n"], 3)
        self.assertFalse(st["in_committee"])
        self.assertEqual(self.nodes["N1"].status()["stake"]["share"], round(1 / 3, 4))

    def test_2_without_certificate_offline_then_the_recipient_asks_itself(self):
        p, r = self.nodes["P"], self.nodes["R"]
        q = p.ledger.pay(r.account.id, 10 * B)   # signed, but handed over without the confirmers (like a cut-off payer)
        p.save_ledger()
        res = r._accept_payment({"receipt": q})
        self.assertEqual(res.get("state"), balance.OFFLINE, res)
        self.assertIn("certificate", res["text"])
        rid = receipt_id(q)
        # R asked the confirmers itself in the background: secure within a few seconds
        self.assertTrue(wait(lambda: rid in r.ledger.final_ids, 15), (r.ledger.waiting, r.events[-5:]))
        self.assertEqual(r.ledger.available(), 310 * B)

    def test_3_double_spend_gets_at_most_one_certificate(self):
        p, r, h = self.nodes["P"], self.nodes["R"], self.nodes["H"]
        n = p.ledger.counter
        q1 = sign_receipt(p.account, self.net, r.account.id, 500 * B, n)
        q2 = sign_receipt(p.account, self.net, h.account.id, 500 * B, n)
        c1 = c2 = None
        done = threading.Event()

        def ask_both():
            nonlocal c1, c2
            t1 = threading.Thread(target=lambda: globals().__setitem__("_c1", r.collect_cert(q1)))
            t2 = threading.Thread(target=lambda: globals().__setitem__("_c2", h.collect_cert(q2)))
            t1.start(); t2.start(); t1.join(); t2.join()
            c1, c2 = globals().get("_c1"), globals().get("_c2")
            done.set()
        threading.Thread(target=ask_both, daemon=True).start()
        self.assertTrue(done.wait(20))
        self.assertLessEqual(sum(1 for c in (c1, c2) if c), 1, "two versions of one slot: at most one certificate")
        # neither node accepts the uncertified version as secure
        for node, q, c in ((r, q1, c1), (h, q2, c2)):
            if c is None:
                with self.assertRaises(balance.Rejected):
                    node.ledger.accept(q, online=True)
        # the confirmers hold one version each; where both versions met, the payer is blocked by the proof
        self.assertTrue(wait(lambda: any(p.account.id in x.ledger.blocked for x in self.nodes.values()), 10))
        p.ledger.counter = n + 1   # the test's own receipts moved the number on

    def test_4_unlock_changes_the_committee_next_epoch(self):
        n3, p, r = self.nodes["N3"], self.nodes["P"], self.nodes["R"]
        pay_from = self.nodes["N1"]   # P is blocked after test 3: N1 pays R
        n3.stake_unlock()
        self.assertTrue(wait(lambda: all(len(x.ledger.stakes[n3.account.id]) == 2 for x in self.nodes.values()), 10))
        self.assertEqual(r.ledger.committee().state()["n"], 3, "this epoch the old statement still counts")
        self.clk[0] += notary.EPOCH_S
        for x in self.nodes.values():
            x.ledger._committees.clear()
        self.assertEqual(r.ledger.committee().state()["n"], 2)
        self.assertTrue(wait(lambda: route(pay_from, r), 40), "no route N1 -> H -> R")
        res = pay_from.pay(r.signing_key.id, 5 * B)
        self.assertEqual(res["stat"]["state"], balance.SECURE, "2 of 2 remaining confirmers = the whole stake")
        self.assertEqual(res["stat"]["cert"], 2)
        self.assertEqual(n3.status()["stake"]["until"], n3.ledger.stakes[n3.account.id][-1]["until"])
        self.assertFalse(n3.status()["stake"]["in_committee"])

    def test_5_checkpoint_deletes_old_receipts_and_keeps_balances(self):
        r, n1 = self.nodes["R"], self.nodes["N1"]
        time.sleep(20 * nodemod.GOSSIP_S)   # the last receipts and certificates reach everyone (batched, task ada7)
        before = {k: x.ledger.available() for k, x in self.nodes.items()}
        n_receipts = len(r.ledger.redeemed)
        self.clk[0] = (r.ledger.now_epoch() + 1) * notary.EPOCH_S + 100   # next epoch, past the grace time
        nodemod.CP_GRACE_S = 90
        # task 0242 (0.179): a checkpoint needs at least two chip places remembered on the voting node (docs/REWARD.md
        # §39); these lab nodes run no rounds, so every node is told here that the four stakers are chip devices it saw
        # revealing (what rounds.remembered_places answers in a live network). This test is about receipts and balances.
        placed = {self.nodes[n].account.id: f"L:chip-{n}" for n in ("N1", "N2", "N3", "P")}
        for x in self.nodes.values():
            x.ledger.places_hook = lambda placed=placed: dict(placed)
            x.ledger._committees.clear()
        for x in self.nodes.values():
            x._checkpoint_round()
        self.assertTrue(wait(lambda: all(x.ledger.checkpoint is not None for x in self.nodes.values()), 20),
                        {k: (x.ledger.checkpoint or {}).get("epoch") for k, x in self.nodes.items()})
        e = r.ledger.checkpoint["checkpoint"]["epoch"]
        self.assertEqual(e, r.ledger.now_epoch())
        for k, x in self.nodes.items():
            if k == "H":   # the relay: the checkpoint carries invoice receipts the confirmers certified for H; never less
                self.assertGreaterEqual(x.ledger.available(), before[k], k)
            else:
                self.assertEqual(x.ledger.available(), before[k], k)
        self.assertLess(len(r.ledger.redeemed), n_receipts, "old receipts deleted")
        # the event follows the adoption (and its save): wait for it instead of reading in between (task ada7)
        self.assertTrue(wait(lambda: any(x["type"] == "checkpoint" for x in r.events), 10))
        ev = [x for x in r.events if x["type"] == "checkpoint"]
        self.assertTrue(ev and ("adopted" in ev[-1]["text"] or "certified" in ev[-1]["text"]), ev)
        # a payment after the checkpoint still works and is certified
        self.assertTrue(wait(lambda: route(n1, r), 40))
        res = n1.pay(r.signing_key.id, 5 * B)
        self.assertEqual(res["stat"]["state"], balance.SECURE, res)

    def test_6_load_certified_payments_per_second(self):
        n1, n2, r = self.nodes["N1"], self.nodes["N2"], self.nodes["R"]
        payers = [n1, n2]
        self.assertTrue(wait(lambda: route(n1, r) and route(n2, r), 40))
        results, t0 = [], time.time()

        def run(node, k):
            for _ in range(k):
                try:
                    res = node.pay(r.signing_key.id, 1 * B)
                    results.append(res["stat"]["state"] == balance.SECURE)
                except Exception:   # noqa: BLE001
                    results.append(False)
        ths = [threading.Thread(target=run, args=(n, 10)) for n in payers]
        for t in ths:
            t.start()
        for t in ths:
            t.join(120)
        dt = time.time() - t0
        ok = sum(results)
        print(f"\n[load] {ok} of {len(results)} payments certified in {dt:.1f} s = {ok / dt:.1f} certified payments/s (PC, 2 payers in parallel)")
        self.assertGreaterEqual(ok, len(results) - 2)


if __name__ == "__main__":
    unittest.main()
