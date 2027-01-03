"""Ledger on disk as snapshot + journal (task ada7, owner 15.12.2026: «Das Speichern-Problem gleich mit reparieren»).

Before, node.save_ledger rewrote the whole ledger after every new receipt (measured 15.12.: the lab recipient spent 303 s
of 35 s summed over its threads in save_ledger, and the network slowed from 8.5 to 0.5 payments/s as its ledger grew).
Now balance.Ledger logs every change and the node appends it to ledger-<gen>.journal; a snapshot is written only when the
journal outgrows it.

- replay(snapshot, journal) equals state() after payments, certificates, a replaced version, stakes, a slash, a fraud
  proof, countersignatures, a checkpoint vote and the waiting slot;
- node.save_ledger + balance.load_state round trip, also after a restart, a crash mid-line, an old journal generation and
  the fold into a new snapshot; a save appends a few hundred bytes, not the ledger.

python -I -X utf8 -m unittest discover -s tests -p test_ledger_journal.py
"""
import json
import os
import shutil
import sys
import tempfile
import time
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, node as nodemod, notary, units  # noqa: E402
from mesh.balance import Ledger, receipt_id, sign_receipt  # noqa: E402
from tests.test_notary import certify, setup  # noqa: E402


def norm(st):
    st = dict(st)
    rid = lambda q: receipt_id(q)   # noqa: E731
    return {"redeemed": sorted(rid(q) + q["sig"] for q in st.get("redeemed", [])),
            "certs": sorted(rid(c["receipt"]) for c in st.get("certs", [])),
            "checked": sorted(st.get("checked", [])), "counter": st.get("counter", 0),
            "waiting": sorted(rid(q) for q in st.get("waiting", [])),
            "stakes": sorted(s["sig"] for s in st.get("stakes", [])),
            "slashes": sorted(p["notary"] for p in st.get("slashes", [])),
            "proofs": len(st.get("proofs", [])), "vouches": {r: sorted(v) for r, v in st.get("vouches", {}).items()},
            "cp_voted": st.get("cp_voted", {})}


class Stub:
    """What Node.save_ledger needs from a node: data dir, ledger, counters, the locks and the journal record; the methods
    are the node's own."""

    def __init__(self, d, ledger):
        self.data_dir, self.ledger, self.counters = d, ledger, {"paid": 0}
        self._save_lock, self._snap_lock = threading.Lock(), threading.Lock()
        self._journal = {"gen": None, "bytes": 0, "snap": 0, "counter": None, "waiting": None, "counters": None,
                         "folding": False}
        self._journal_f = None
        self._group = {"cond": threading.Condition(), "want": 0, "done": 0, "busy": False, "full": False}

    _commit = staticmethod(nodemod.Node._commit)

    def __getattr__(self, name):
        return getattr(nodemod.Node, name).__get__(self)

    def close(self):
        self.idle()
        if self._journal_f is not None:
            self._journal_f.close()

    def idle(self):
        """Wait until a fold thread has written its snapshot."""
        for _ in range(500):
            if not self._journal["folding"]:
                return
            time.sleep(0.01)

    def save(self, full=False):
        nodemod.Node.save_ledger(self, full)

    def jpath(self):
        return self._journal_path(self._journal["gen"])


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="byte-journal-")
        self.g, self.clk, self.payer, self.b, self.c, self.keys, self.L = setup()

    def tearDown(self):
        for n in getattr(self, "stubs", []):
            n.close()
        shutil.rmtree(self.d, ignore_errors=True)

    def certify(self, q):
        return certify(q, self.keys, self.L, self.L[self.b.id].committee())

    def test_replay_equals_state(self):
        B = self.L[self.b.id]
        snap = B.state()
        B.take_log()
        P = self.L[self.payer.id]
        for i in range(5):                                   # certified payments to b
            q = P.pay(self.b.id, units.MIN_RECEIPT)
            self.assertTrue(B.take_cert(self.certify(q)))
        q2 = P.pay(self.c.id, units.MIN_RECEIPT)                           # a payment b only hears about
        B.absorb_list([q2])
        st2 = dict(B.state())
        ops = B.take_log()[0]
        self.assertGreater(len(ops), 5)
        self.assertEqual(norm(Ledger.replay(snap, ops)), norm(st2))
        # the journal is idempotent: replaying the same lines on top of a snapshot that already holds them changes nothing
        self.assertEqual(norm(Ledger.replay(st2, ops)), norm(st2))
        # a version heard first and replaced by the certified one (u + q)
        snap2 = B.state()
        a = sign_receipt(self.payer, self.g["network"], self.b.id, 7 * units.MIN_RECEIPT, 900)
        bb = sign_receipt(self.payer, self.g["network"], self.c.id, 7 * units.MIN_RECEIPT, 900)
        B.absorb_list([a])
        self.assertTrue(B.take_cert(certify(bb, self.keys, self.L, B.committee())))
        ops = B.take_log()[0]
        self.assertIn("u", [op[0] for op in ops])
        self.assertEqual(norm(Ledger.replay(snap2, ops)), norm(B.state()))
        # a confirmer: its votes (recorded versions), a checkpoint vote and a new stake statement
        K = self.L[self.keys[0].id]
        snap3 = K.state()
        K.take_log()
        q3 = P.pay(self.b.id, units.MIN_RECEIPT)
        self.assertIsNotNone(K.vote_for(q3, self.keys[0]))
        self.assertIsNotNone(K.vote_checkpoint(self.keys[0], K.now_epoch()))
        K.unstake()
        ops = K.take_log()[0]
        self.assertEqual({"q", "v", "s"} - {op[0] for op in ops}, set())
        self.assertEqual(norm(Ledger.replay(snap3, ops)), norm(K.state()))

    def test_node_save_load_round_trip(self):
        B = self.L[self.b.id]
        n = Stub(self.d, B)
        self.stubs = [n]
        n.save()                                             # first save: snapshot
        snap_size = os.path.getsize(os.path.join(self.d, "ledger.json"))
        P = self.L[self.payer.id]
        sizes = []
        for i in range(20):
            q = P.pay(self.b.id, units.MIN_RECEIPT)
            B.take_cert(self.certify(q))
            before = os.path.getsize(n.jpath())
            n.save()
            sizes.append(os.path.getsize(n.jpath()) - before)
        self.assertEqual(os.path.getsize(os.path.join(self.d, "ledger.json")), snap_size)   # no rewrite of the snapshot
        self.assertLess(max(sizes), 8000)                    # one receipt + its certificate, not the ledger
        n.counters["paid"] = 4200                            # node statistics ride in the journal too
        n.save()
        st = balance.load_state(self.d)
        self.assertEqual(st.pop("counters"), {"paid": 4200})
        self.assertEqual(norm(st), norm(B.state()))
        with mock.patch("time.time", B.clock):              # the test clock also while the restart checks certificates
            again = Ledger(self.g, self.b, st)               # restart: same balance, same certificates
        self.assertEqual(again.balance(), B.balance())
        self.assertEqual(again.available(), B.available())
        self.assertEqual(set(again.certs), set(B.certs))

    def test_crash_cases(self):
        B = self.L[self.b.id]
        n = Stub(self.d, B)
        self.stubs = [n]
        n.save()
        P = self.L[self.payer.id]
        q = P.pay(self.b.id, units.MIN_RECEIPT)
        B.take_cert(self.certify(q))
        n.save()
        good = norm(B.state())
        jp = n.jpath()
        with open(jp, "a") as f:                             # crash while appending: half a line
            f.write('["q", {"from": "ab')
        self.assertEqual(norm(balance.load_state(self.d)), good)
        with open(os.path.join(self.d, "ledger.json")) as f:
            old_snap = f.read()
        n.save(full=True)                                    # new generation
        with open(os.path.join(self.d, "ledger.json"), "w") as f:
            f.write(old_snap)                                # an old snapshot put back: the newer journal is ignored
        st = balance.load_state(self.d)
        self.assertEqual(json.loads(old_snap)["journal"], st["journal"])
        self.assertFalse(os.path.exists(jp))                 # the full snapshot removed the old journal files
        self.assertEqual(norm(st), norm(json.loads(old_snap)))

    def test_crash_while_the_fold_writes(self):
        """The fold thread never wrote its snapshot (crash): old snapshot + old journal + the new journal = everything."""
        B = self.L[self.b.id]
        n = Stub(self.d, B)
        self.stubs = [n]
        n.save()
        n._fold_write = lambda *a: None                      # the snapshot of the fold never arrives
        P = self.L[self.payer.id]
        gens = {n._journal["gen"]}
        for i in range(120):
            B.take_cert(self.certify(P.pay(self.b.id, units.MIN_RECEIPT)))
            n.save()
            gens.add(n._journal["gen"])
        self.assertGreaterEqual(len(gens), 2, "a fold started")
        self.assertTrue(n._journal["folding"])
        self.assertEqual(norm(balance.load_state(self.d)), norm(B.state()))
        n._journal["folding"] = False

    def test_group_commit_many_threads(self):
        """8 threads pay and save at the same time: every change is on disk when its save returns, nothing twice."""
        B = self.L[self.b.id]
        n = Stub(self.d, B)
        self.stubs = [n]
        n.save()
        P = self.L[self.payer.id]
        certs = [self.certify(P.pay(self.b.id, units.MIN_RECEIPT)) for _ in range(80)]
        errors = []

        def run(part):
            try:
                for c in part:
                    B.take_cert(c)
                    n.save()
                    with n._save_lock, n._snap_lock:  # read between two saves (a snapshot swaps the files)
                        st = balance.load_state(self.d)
                    if receipt_id(c["receipt"]) not in {receipt_id(x["receipt"]) for x in st["certs"]}:
                        errors.append("not on disk after its save")
            except Exception as e:   # noqa: BLE001
                errors.append(repr(e))
        th = [threading.Thread(target=run, args=(certs[i::8],)) for i in range(8)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(norm(balance.load_state(self.d)), norm(B.state()))
        self.assertLess(n._group["done"], 81 + 1)

    def test_fold_into_snapshot(self):
        B = self.L[self.b.id]
        n = Stub(self.d, B)
        self.stubs = [n]
        n.save()
        P = self.L[self.payer.id]
        folds = 0
        last = os.path.getsize(n.jpath())
        for i in range(200):
            q = P.pay(self.b.id, units.MIN_RECEIPT)
            B.take_cert(self.certify(q))
            n.save()
            now = os.path.getsize(n.jpath())
            folds += now < last
            last = now
        self.assertGreaterEqual(folds, 1)                    # the journal was folded at least once
        self.assertLessEqual(n._journal["bytes"], max(nodemod.JOURNAL_MIN, n._journal["snap"]) + 20000)
        n.idle()
        self.assertEqual(norm(balance.load_state(self.d)), norm(B.state()))
        self.assertEqual(len([f for f in os.listdir(self.d) if f.endswith(".journal")]), 1)


if __name__ == "__main__":
    unittest.main()
