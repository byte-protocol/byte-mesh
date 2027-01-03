"""A fresh node without a checkpoint and the payments of a TPM purse (task 5874, 22.12.2026).

Phone A after its fresh install (0.95, main network) held three «Offline payments · not confirmed» for 15 hours: two
from the PC's TPM purse (1096: 100,000,000 BYTE; 1106: a relay invoice) and one from a software key. Its list had six
round rewards it had derived for ANOTHER account, so node._checkpoint_msg did not count it as «brand-new» and never
took the PC's checkpoint on trust; without the checkpoint's base it knew nothing of where the PC's money came from
(round rewards travel by derivation, never by gossip), could absorb none of the PC's receipts (not covered), so
`Ledger.complete` stayed false («TPM purse: part of its history is missing»); the PC's stake statement was not covered
there either, so the PC was not in its committee and every certificate and checkpoint the PC signed failed `check_cert`.
And the node never asked the confirmers for a certificate of a TPM purse's payment at all.

Fixed in 0.98: the first checkpoint is taken on trust from an own device (always) or a contact (while nothing secure
of mine is in the list, `Ledger.unanchored`), a node without a checkpoint asks for one, the confirmers are asked for
TPM payments too, `complete` starts at the checkpoint's next number, and `_spent` counts the checkpoint's outgoing
of a purse (before, a purse looked richer by all it spent before the checkpoint on every node that had pruned).

python -I -X utf8 -m unittest discover -s tests -t . -p test_fresh_node_checkpoint.py
"""
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod, notary, tpmchip, tpmproof as tp  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, receipt_id, receipt_text  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_tpm_purse import FakeTpm  # noqa: E402

E = notary.EPOCH_S
T0 = 10_000 * E
UNIT = 100   # 1 BYTE


def tpm_receipt(key, tpm, net, to, amount, counter, reference=""):
    """A receipt of the purse made by hand, exactly as Ledger._pay_tpm builds it, but with the stand-in's proof for ANY
    number (what a modified app with the chip's cooperation could send): the recipient's rules must hold on their own."""
    q = {"network": net, "from": key.id, "to": to, "amount": int(amount), "counter": int(counter),
         "reference": reference, "chip": {"kind": tpmchip.KIND}}
    q["chip"] = {"kind": tpmchip.KIND, "proof": tp.proof_hex(tpm.attest(receipt_text(q), counter))}
    q["sig"] = key.sign(receipt_text(q))
    return q


def checkpoint_of(led, epoch, settled: dict):
    """A checkpoint body over `led`'s list, shaped like Ledger.checkpoint_body: per account incoming, outgoing and next
    number from the SETTLED receipts only (every receipt of a payer below `settled[payer]`); the receipts from there on
    stay in the lists and are counted on top. A purse whose numbers start above 0 keeps next 0 in today's walker (PC
    22.12.2026: base [4.7e22, 0, 0], all its receipts kept); a future walker may settle its numbers: both shapes."""
    acc = {}
    for q in led.redeemed.values():
        if q["counter"] < settled.get(q["from"], 0):
            acc.setdefault(q["from"], [0, 0, 0])[1] += q["amount"]
            acc.setdefault(q["to"], [0, 0, 0])[0] += q["amount"]
    for a, n in settled.items():
        acc.setdefault(a, [0, 0, 0])[2] = n
    return {"checkpoint": {"epoch": epoch, "network": led.network, "accounts": acc, "stakes": [], "slashes": []}}


class Base(unittest.TestCase):
    """Payer = the PC's TPM purse (bound from number 41, money from `funder`), me = the fresh phone, ref = a node with
    the whole history, conf = a confirmer with a stake."""

    def setUp(self):
        self.clk = [T0 + 5]
        self.pc, self.me, self.funder, self.other, self.conf = (SigningKey() for _ in range(5))
        self.g = create_genesis("fresh-node-5874", [[self.funder.id, 100_000 * UNIT], [self.conf.id, 1_000 * UNIT]])
        self.net = self.g["network"]
        self.tpm = FakeTpm(start=40)
        trusted = {tp.name_of(self.tpm.ak_public).hex(): {"tpm": "FakeTpm (test)"}}
        b = tpmchip.make_binding(self.pc, self.net, self.tpm.ak_public, self.tpm.cpub, 41, 0, [])
        self.bindings = {self.pc.id: tpmchip.ready(b, trusted)}
        self.payer = self._ledger(self.pc, chip=self.tpm)
        self.F = self._ledger(self.funder)
        self.ref, self.C = self._ledger(self.other), self._ledger(self.conf)
        # the purse gets its money from the funder, checked online at the payer, and known to the reference node
        qf = self.F.pay(self.pc.id, 10_000 * UNIT)
        self.payer.accept(qf, online=True)
        self.ref.absorb_list(self.F.entries())
        self.C.absorb_list(self.F.entries())
        # three payments before the checkpoint (numbers 41, 42, 43), everybody but the fresh phone hears them
        for amount in (1, 2, 3):
            self.payer.pay(self.other.id, amount * UNIT)
        for led in (self.ref, self.C):
            self.assertEqual(led.absorb_list(self.payer.entries())["new"], 3)

    def _ledger(self, key, chip=None):
        led = Ledger(self.g, key, bindings=self.bindings, chip=chip)
        led.clock = lambda: self.clk[0]
        return led

    def _fresh(self):
        """The phone: no checkpoint, nothing of its own; one foreign receipt in the list (like the derived rewards)."""
        M = self._ledger(self.me)
        M.absorb_list(self.F.entries())   # funder -> pc, covered by the genesis: a foreign receipt M holds
        self.assertEqual(len(M.redeemed), len(self.g["allocation"]) + 1)
        return M

    def _settled(self):
        """The checkpoint that settled the purse's numbers 41..43: the PC deletes them, their money stays in the base."""
        cp = checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1, self.pc.id: 44})
        self.assertEqual(cp["checkpoint"]["accounts"][self.pc.id], [10_000 * UNIT, 6 * UNIT, 44])
        self.assertTrue(self.payer.adopt_checkpoint(cp, trusted=True))
        self.assertEqual([q for q in self.payer.redeemed.values() if q["from"] == self.pc.id], [], "41..43 deleted at the PC")
        self.assertEqual(self.payer.available(), (10_000 - 6) * UNIT)
        return cp


class LedgerRules(Base):
    # ---- the live shape: the purse's numbers are not settled by the checkpoint, its receipts stay ----
    def test_live_shape_waits_without_checkpoint_then_pages_complete_it(self):
        M = self._fresh()
        M2 = self._ledger(self.me)   # a phone that never heard the funder's receipt (the PC's rewards are derived, not gossiped)
        cp = checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1})
        self.assertEqual(cp["checkpoint"]["accounts"][self.pc.id], [10_000 * UNIT, 0, 0])
        self.assertTrue(self.payer.adopt_checkpoint(cp, trusted=True))   # the PC: funder receipt deleted, own kept
        self.assertEqual(sorted(q["counter"] for q in self.payer.redeemed.values() if q["from"] == self.pc.id), [41, 42, 43])
        self.assertEqual(self.payer.available(), (10_000 - 6) * UNIT)
        q = self.payer.pay(self.me.id, 100 * UNIT)   # number 44, context = 41..43 (the funder's receipt is gone)
        ctx = self.payer.context(q)
        self.assertEqual([x["counter"] for x in ctx], [41, 42, 43])
        with self.assertRaises(Rejected) as e:
            M2.accept(q, online=False, context=ctx)
        self.assertEqual(e.exception.reason, "offline")
        self.assertIn("history is missing", str(e.exception))
        self.assertEqual([x["why"] for x in M2.pending_in()], ["waiting"])
        self.assertEqual(M2.available(), 0)
        self.assertEqual([x for x in M2.redeemed.values() if x["from"] == self.pc.id], [], "nothing of the PC absorbed: not covered")
        # the checkpoint arrives (on trust, first one): the base says where the PC's money came from; the neighbour's
        # pages bring the PC's receipts, which are covered now; the waiting payment completes offline
        self.assertTrue(M2.unanchored())
        self.assertTrue(M2.adopt_checkpoint(cp, trusted=True))
        self.assertEqual(M2.checkpoint["checkpoint"]["epoch"], 10_001)
        self.assertEqual([x["why"] for x in M2.pending_in()], ["waiting"], "the waiting payment is kept (number >= base)")
        self.assertGreaterEqual(M2.absorb_list(self.payer.entries())["new"], 3)
        done = M2.check_waiting(online=False)
        self.assertEqual([receipt_id(x) for x in done], [receipt_id(q)])
        self.assertEqual(M2.pending_in(), [])
        self.assertEqual(M2.available(), 100 * UNIT)
        self.assertFalse(M2.unanchored(), "with a checkpoint nothing is taken on trust any more")
        # M (with the foreign receipt) was «not brand-new» before 0.98 but is unanchored: nothing secure of its own
        self.assertTrue(M.unanchored())

    def test_certificate_settles_the_waiting_tpm_payment_without_the_history(self):
        """Fix (c): the confirmers' certificate makes a waiting TPM payment secure, as it does for every other payer."""
        M = self._fresh()
        s = self.C.stake(500 * UNIT)
        for led in (M, self.payer, self.ref):
            self.assertTrue(led.take_stake(s))
        self.clk[0] = T0 + E + 5
        self.assertTrue(M.committee_active())
        q = self.payer.pay(self.me.id, 100 * UNIT)
        with self.assertRaises(Rejected):
            M.accept(q, online=False, context=[])   # no history at all: waits
        self.assertEqual([x["why"] for x in M.pending_in()], ["waiting"])
        self.assertGreaterEqual(self.C.absorb_list(self.payer.entries())["new"], 1)
        cert = notary.make_cert(q, "receipt", [self.C.vote_for(q, self.conf)], M.committee())
        self.assertIsNotNone(cert)
        self.assertTrue(M.take_cert(cert))
        self.assertEqual(M.pending_in(), [])
        self.assertEqual(M.available(), 100 * UNIT)
        self.assertEqual([x["counter"] for x in M.redeemed.values() if x["from"] == self.pc.id], [q["counter"]],
                         "the history itself never arrived; the certificate was the check")

    # ---- a checkpoint that settled the purse's numbers and deleted its receipts ----
    def test_complete_starts_at_the_checkpoint_when_the_history_before_it_is_deleted(self):
        cp = self._settled()
        self.payer.pay(self.me.id, 100 * UNIT)         # 44
        q5 = self.payer.pay(self.me.id, 300 * UNIT)    # 45, context = [44]
        ctx = self.payer.context(q5)
        self.assertEqual([x["counter"] for x in ctx], [44])
        M = self._fresh()
        self.assertTrue(M.adopt_checkpoint(cp, trusted=True))
        self.assertEqual(M.base[self.pc.id], [10_000 * UNIT, 6 * UNIT, 44])
        self.assertEqual(M.accept(q5, online=False, context=ctx), q5)
        self.assertEqual(M.pending_in(), [])
        self.assertEqual(M.available(), 400 * UNIT, "44 came with the history, 45 is the payment: both secure")
        self.assertTrue(M.complete(q5))
        self.assertEqual(M.balance(self.pc.id), (10_000 - 6 - 400) * UNIT)

    def test_double_spends_are_still_refused_after_the_checkpoint(self):
        cp = self._settled()
        self.payer.pay(self.me.id, 100 * UNIT)         # 44
        q5 = self.payer.pay(self.me.id, 300 * UNIT)    # 45
        M = self._fresh()
        self.assertTrue(M.adopt_checkpoint(cp, trusted=True))
        M.accept(q5, online=False, context=self.payer.context(q5))
        # (1) a number from before the checkpoint: replay, whatever it carries
        with self.assertRaises(Rejected) as e:
            M.accept(tpm_receipt(self.pc, self.tpm, self.net, self.me.id, 1 * UNIT, 42), online=False)
        self.assertEqual(e.exception.reason, "replay")
        # (2) a second version of number 45 with a proof for exactly it: the slot is taken, a fraud proof blocks the purse
        with self.assertRaises(Rejected) as e:
            M.accept(tpm_receipt(self.pc, self.tpm, self.net, self.me.id, 300 * UNIT, 45, "other text"), online=False)
        self.assertEqual(e.exception.reason, "duplicate")
        self.assertTrue(M.is_blocked(self.pc.id))
        # (3) a gap: number 47 without 46 waits, offline and online
        M3 = self._fresh()
        self.assertTrue(M3.adopt_checkpoint(cp, trusted=True))
        M3.accept(q5, online=False, context=self.payer.context(q5))
        with self.assertRaises(Rejected) as e:
            M3.accept(tpm_receipt(self.pc, self.tpm, self.net, self.me.id, 1 * UNIT, 47), online=True)
        self.assertEqual(e.exception.reason, "offline")
        # (4) more than the purse owns: the checkpoint's outgoing (41..43 = 6 BYTE) counts although the receipts are
        # gone (fix in _spent): 10,000 - 6 - 100 - 300 = 9,594 BYTE is the most it can still spend
        self.assertEqual(M3.balance(self.pc.id), 9_594 * UNIT)
        with self.assertRaises(Rejected) as e:
            M3.accept(tpm_receipt(self.pc, self.tpm, self.net, self.me.id, 9_595 * UNIT, 46), online=False)
        self.assertEqual(e.exception.reason, "coverage")
        M4 = self._fresh()
        self.assertTrue(M4.adopt_checkpoint(cp, trusted=True))
        M4.accept(q5, online=False, context=self.payer.context(q5))
        M4.accept(tpm_receipt(self.pc, self.tpm, self.net, self.me.id, 9_594 * UNIT, 46), online=False)
        self.assertEqual(M4.available(), (400 + 9_594) * UNIT)
        self.assertEqual(M4.balance(self.pc.id), 0)


class FakeLink:
    def __init__(self, id_, name="peer"):
        self.id, self.peer, self.sent, self.open = id_, {"name": name}, [], True

    def send(self, msg):
        self.sent.append(msg)


class FakeOwn:
    def __init__(self, *ids):
        self.ids = {i: {} for i in ids}

    def members(self):
        return self.ids


class FakeNode:
    """The pieces of mesh.node.Node that _first_checkpoint_trusted / _checkpoint_msg / _ask_* touch."""

    def __init__(self, ledger, own=(), contacts=(), online=False):
        self.ledger, self.own, self.contacts, self.online = ledger, FakeOwn(*own), set(contacts), online
        self.links, self.events, self.asked, self.saved = {}, [], [], 0
        self.after = threading.Event()

    def may_talk(self, dev):
        return dev in self.contacts or dev in self.own.members()

    def save_ledger(self):
        self.saved += 1

    def save_ledger_soon(self):
        self.saved += 1

    def event(self, type_, text, **kw):
        self.events.append((type_, text))

    def collect_cert(self, q, timeout=0):
        self.asked.append(receipt_id(q))
        return None

    def _waiting_accepted(self, acc):
        pass

    def _after_first_checkpoint(self):
        self.after.set()

    cfg = {}
    _first_checkpoint_trusted = nodemod.Node._first_checkpoint_trusted
    _pinned_checkpoint_peers = nodemod.Node._pinned_checkpoint_peers
    _checkpoint_msg = nodemod.Node._checkpoint_msg
    _ask_certs_for_waiting = nodemod.Node._ask_certs_for_waiting
    _ask_checkpoint = nodemod.Node._ask_checkpoint


class NodeRules(Base):
    def test_first_checkpoint_trust_rule(self):
        M = self._fresh()
        n = FakeNode(M, own=("pc-dev",), contacts=("friend",))
        self.assertTrue(n._first_checkpoint_trusted("pc-dev"), "own device: always (while no checkpoint is held)")
        # a contact is checked like everybody else since 0.130 (audit 6373 C3, task 3812): the body's stakes ARE the committee
        self.assertFalse(n._first_checkpoint_trusted("friend"), "contact: never on trust, it mints the history (task 909d)")
        self.assertFalse(n._first_checkpoint_trusted("stranger"))
        # something secure of my own in the list: an own device's checkpoint is still taken
        M.accept(self.F.pay(self.me.id, 5 * UNIT), online=True)
        self.assertFalse(M.unanchored())
        self.assertFalse(n._first_checkpoint_trusted("friend"))
        self.assertTrue(n._first_checkpoint_trusted("pc-dev"))
        # with a checkpoint nobody is trusted
        self.assertTrue(M.adopt_checkpoint(checkpoint_of(self.ref, 10_001, {}), trusted=True))
        self.assertFalse(n._first_checkpoint_trusted("pc-dev"))
        self.assertFalse(n._first_checkpoint_trusted("friend"))

    def test_a_pinned_peer_is_trusted_also_with_a_checkpoint_but_only_for_a_newer_one(self):
        """Task c95d: config trusted_checkpoint_peers = the owner's own pick (his entry point) lifts a node whose
        checkpoint the majority contradicts; nobody else is trusted, nothing is pinned by default."""
        M = self._fresh()
        n = FakeNode(M, contacts=("friend",))
        self.assertFalse(n._first_checkpoint_trusted("vps"), "nothing pinned by default")
        n.cfg = {"trusted_checkpoint_peers": ["vps", 5, None]}
        self.assertTrue(n._first_checkpoint_trusted("vps"))
        self.assertFalse(n._first_checkpoint_trusted("friend"))
        self.assertTrue(M.adopt_checkpoint(checkpoint_of(self.ref, 9_999, {}), trusted=True))
        self.assertTrue(n._first_checkpoint_trusted("vps"), "still trusted with a checkpoint held")
        self.assertFalse(n._first_checkpoint_trusted("friend"))
        vps = FakeLink("vps", "entry")
        n._checkpoint_msg(vps, {"cert": checkpoint_of(self.ref, 9_998, {})})
        self.assertEqual(M.checkpoint["checkpoint"]["epoch"], 9_999, "an older checkpoint is never taken")
        n._checkpoint_msg(vps, {"cert": checkpoint_of(self.ref, 10_001, {})})
        self.assertEqual(M.checkpoint["checkpoint"]["epoch"], 10_001, "a newer one of the pinned peer is")

    def test_node_adopts_the_first_checkpoint_from_an_own_device_despite_foreign_receipts(self):
        """Phone A's case: foreign receipts in the list, no checkpoint, the PC is an own device."""
        M = self._fresh()
        n = FakeNode(M, own=("pc-dev",))
        pc, other = FakeLink("pc-dev", "PC"), FakeLink("other-dev", "laptop")
        n.links = {pc.id: pc, other.id: other}
        cp = checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1})
        # a stranger's checkpoint: no committee here, so it fails the check and nothing happens
        n._checkpoint_msg(FakeLink("stranger"), {"cert": cp})
        self.assertIsNone(M.checkpoint)
        n._checkpoint_msg(pc, {"cert": cp})
        self.assertEqual(M.checkpoint["checkpoint"]["epoch"], 10_001)
        self.assertEqual(n.saved, 1)
        self.assertIn("taken on trust", n.events[-1][1])
        self.assertEqual([m["type"] for m in other.sent], ["checkpoint"], "spread to the other links")
        self.assertEqual(pc.sent, [])
        self.assertTrue(n.after.wait(5), "stakes, waiting payments and certificates are looked at right away")
        # a second one from the same device is checked (no committee here: refused), the first stays
        n._checkpoint_msg(pc, {"cert": checkpoint_of(self.ref, 10_002, settled={self.funder.id: 1})})
        self.assertEqual(M.checkpoint["checkpoint"]["epoch"], 10_001)

    def test_node_asks_the_confirmers_for_waiting_tpm_payments_too(self):
        M = self._fresh()
        M.committee_active = lambda: True
        q = self.payer.pay(self.me.id, 100 * UNIT)
        with self.assertRaises(Rejected):
            M.accept(q, online=False, context=[])
        n = FakeNode(M)
        n._ask_certs_for_waiting()
        self.assertEqual(n.asked, [receipt_id(q)])

    def test_node_without_checkpoint_asks_its_neighbours_once_per_interval(self):
        M = self._fresh()
        n = FakeNode(M)
        a, b = FakeLink("a"), FakeLink("b")
        n.links = {"a": a, "b": b}
        n._ask_checkpoint()
        n._ask_checkpoint()
        self.assertEqual(a.sent, [{"type": "checkpoint_ask"}])
        self.assertEqual(b.sent, [{"type": "checkpoint_ask"}])
        self.assertTrue(M.adopt_checkpoint(checkpoint_of(self.ref, 10_001, {}), trusted=True))
        n._cp_asked = 0
        n._ask_checkpoint()
        self.assertEqual(len(a.sent), 1, "with a checkpoint nothing is asked")


class StaleStake(Base):
    """0.99 (task 5874): the «Phone A» case. Phone A's first checkpoint deleted the round rewards it had derived for the
    Phone A phone's account, but that account's stake statement stayed: committee {PC 56 %, Phone A 44 %}, no certificate
    of the PC alone passed any more. Now every held statement is checked again against base + list after a checkpoint
    (Ledger._recheck_stakes); and a waiting payment whose payer the list does not cover is shown as «uncovered»."""

    def _forked(self):
        """M: the fresh phone with a stale view. X (the Phone A) got 900 from conf in M's view only; X staked 800 (covered
        there); the PC staked 1,000 (covered everywhere, 55.6 % next to X). The reference view never saw conf -> X."""
        M = self._fresh()
        with M.lock:   # M holds the PC's money as secure (derived rewards in the real case; stake cover since task 3812)
            M._make_final(next(q for q in self.F.entries() if q["to"] == self.pc.id))
        X = self._ledger(SigningKey())
        qx = self.C.pay(X.k.id, 900 * UNIT)
        X.accept(qx, online=True)
        # M holds X's money as SECURE in its own view (the Phone A case: round rewards M had derived itself); since task
        # 3812 (audit 6373, C5) a stake is covered by secure/certified money only, a receipt heard by gossip covers nothing
        with M.lock:
            M._record(qx, checked=True)
        sx = X.stake(800 * UNIT)
        self.assertTrue(M.take_stake(sx))
        spc = self.payer.stake(1_000 * UNIT)
        self.assertTrue(M.take_stake(spc))
        self.clk[0] = T0 + E + 5
        self.assertEqual(M.committee().weights, {X.k.id: 800 * UNIT, self.pc.id: 1_000 * UNIT})
        self.assertAlmostEqual(M.committee().share(self.pc.id), 0.5556, places=3)
        cp = checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1, self.conf.id: 1})
        cp["checkpoint"]["stakes"] = [spc]
        self.assertNotIn(X.k.id, cp["checkpoint"]["accounts"], "the certified state knows nothing of X's money")
        return M, X, sx, spc, cp

    def test_stale_stake_leaves_the_committee_with_the_checkpoint_and_the_certificate_passes(self):
        M, X, sx, spc, cp = self._forked()
        q = self.payer.pay(self.me.id, 100 * UNIT)
        with self.assertRaises(Rejected):
            M.accept(q, online=False, context=[])
        cert = notary.make_cert(q, "receipt", [self.payer.vote_for(q, self.pc)], self.payer.committee())
        self.assertIsNotNone(cert)
        self.assertFalse(notary.check_cert(cert, M.committee()), "55.6 % of a committee with the stale staker: refused")
        self.assertFalse(M.take_cert(cert))
        self.assertTrue(M.adopt_checkpoint(cp, trusted=True))
        self.assertEqual(M.committee().weights, {self.pc.id: 1_000 * UNIT}, "only the staker the base covers")
        self.assertIn((X.k.id, sx["t"]), M.stake_wait, "parked, not discarded")
        self.assertEqual(M.retry_stakes(), [], "its money is still not here")
        self.assertTrue(M.take_cert(cert), "the PC alone is more than 2/3 now")
        self.assertEqual(M.pending_in(), [])
        self.assertEqual(M.available(), 100 * UNIT)
        # X's money arrives after all (a certified receipt would do the same): the statement comes back by itself
        self.assertEqual(M.stake_state()["stakers"], 1)

    def test_saved_stale_stake_is_rechecked_at_start(self):
        M, X, sx, spc, cp = self._forked()
        st = M.state()
        st["checkpoint"] = cp   # the phone saved its list with the stale statement and then the checkpoint
        M2 = self._ledger(self.me)
        M2 = Ledger(self.g, self.me, st, bindings=self.bindings)
        M2.clock = lambda: self.clk[0]
        self.assertEqual(M2.committee().weights, {self.pc.id: 1_000 * UNIT})
        self.assertIn((X.k.id, sx["t"]), M2.stake_wait)

    def test_covered_staker_is_never_evicted(self):
        """Attack surface: a checkpoint can only park a statement the certified (or own-device) state does not cover; a
        staker whose money is in that state stays, whatever else the checkpoint carries."""
        M, X, sx, spc, cp = self._forked()
        cp["checkpoint"]["accounts"][X.k.id] = [900 * UNIT, 0, 0]   # a state that does know X's money
        self.assertTrue(M.adopt_checkpoint(cp, trusted=True))
        self.assertEqual(M.committee().weights, {X.k.id: 800 * UNIT, self.pc.id: 1_000 * UNIT})
        self.assertEqual(M.stake_wait, {})

    def test_pending_in_marks_uncovered_payers_after_a_checkpoint(self):
        M, X, sx, spc, cp = self._forked()
        qx = X.pay(self.me.id, 50 * UNIT)        # X: 900 - 800 locked = 100 free in its own view
        qc = self.C.pay(self.me.id, 50 * UNIT)   # conf: genesis money everybody sees
        for q in (qx, qc):
            with self.assertRaises(Rejected):
                M.accept(q, online=False)        # committee active: both wait for a certificate
        self.assertEqual({x["why"] for x in M.pending_in()}, {"waiting"}, "without a checkpoint nothing is called uncovered")
        self.assertTrue(M.adopt_checkpoint(cp, trusted=True))
        why = {x["from"]: x["why"] for x in M.pending_in()}
        self.assertEqual(why, {X.k.id: "uncovered", self.conf.id: "waiting"})
        self.assertEqual(len(M.waiting), 2, "both stay in the slot")
        # the node says it once per receipt
        n = FakeNode(M)
        n._note_uncovered = nodemod.Node._note_uncovered.__get__(n)
        n._note_uncovered()
        n._note_uncovered()
        said = [e for e in n.events if "cannot be confirmed" in e[1]]
        self.assertEqual(len(said), 1)
        self.assertIn("not covered in the list this device holds", said[0][1])


if __name__ == "__main__":
    unittest.main()
