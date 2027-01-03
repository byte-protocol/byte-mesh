"""Security audit of 26.12.2026, the owner's decisions on the ledger side (task 3812, docs/SECURITY-AUDIT-6373.md §2):
mesh/balance.py and mesh/notary.py. Every test that touches a changed behaviour is RED on the branch before 3812.

- C1/C8 certificates: from the network only for an epoch at least max(checkpoint epoch, now - CERT_FRESH_EPOCHS); older
  ones only from the own saved state; a version certified here is never replaced by another certified version, the
  confirmers that signed both are slashed.
- C4 unbonding: an unlocking lot is locked until 21 days after THIS node first saw it unlocking, whatever its date says;
  a lot the holder drops («collect») before that counts on; the sight survives state and journal.
- C5 stake cover: certified or secure money only (base, own derivation, certificates), never a receipt heard by gossip.
- C6 stake_wait: a parked statement of an unfunded key makes room first; a free key never evicts a funded one;
  `stake_worth_forwarding` for the node.
- A3 checkpoint body: never cut; a body too big for one frame is not built (None, `cp_refused`).

python -I -X utf8 -m unittest discover -s tests -t . -p test_security_3812_ledger.py
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, fraud, notary  # noqa: E402
from mesh.balance import Ledger, Rejected, commitment, create_genesis, receipt_id, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE as B  # noqa: E402
from tests.test_audit_gaps import fund  # noqa: E402
from tests.test_notary import E, T0, certify, setup  # noqa: E402

DAY = 86400


def observer(g, clk, L, b):
    """A ledger that holds the stake records (the committee) but is nobody's recipient."""
    O = Ledger(g, SigningKey())
    O.clock = lambda: clk[0]
    for s in L[b.id].stake_records():
        O.take_stake(s)
    return O


class CertificateWindow(unittest.TestCase):
    """C1: a certificate is checked against the committee OF ITS EPOCH; from the network that epoch must be recent."""

    def test_old_epoch_certificate_from_the_network_is_refused_and_the_payment_waits(self):
        g, clk, payer, b, c, keys, L = setup()
        q = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        cert = certify(q, keys[:3], L, L[b.id].committee())
        self.assertIsNotNone(cert)
        clk[0] = T0 + (notary.CERT_FRESH_EPOCHS + 1) * E + 5   # the committee of that epoch is history now
        W = L[b.id]
        self.assertFalse(W.take_cert(cert), "an old epoch from the network: refused")
        self.assertNotIn(receipt_id(q), W.certs)
        with self.assertRaises(Rejected) as cm:
            W.accept(q, online=False, cert=cert)
        self.assertEqual(cm.exception.reason, "offline", "waits for the current committee, never a false secure")
        self.assertEqual(W.available(), 0)
        self.assertIn(receipt_id(q), {receipt_id(w) for w in W.waiting}, "in the slot: the node asks the confirmers again")
        O = observer(g, clk, L, b)
        self.assertFalse(O.take_cert(cert))

    def test_recent_certificate_passes_and_the_own_saved_state_keeps_old_ones(self):
        g, clk, payer, b, c, keys, L = setup()
        q = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        cert = certify(q, keys[:3], L, L[b.id].committee())
        clk[0] = T0 + notary.CERT_FRESH_EPOCHS * E + 5          # exactly at the edge of the window: still fine
        W = L[b.id]
        self.assertTrue(W.take_cert(cert))
        self.assertEqual(W.available(), 900 * B)
        st = W.state()
        clk[0] = T0 + 10 * DAY                                  # a restart ten days later: my own state, my own check back then
        with mock.patch.object(balance.time, "time", lambda: clk[0]):   # the constructor reads the clock before a test can set it
            W2 = Ledger(g, b, st)
        W2.clock = lambda: clk[0]
        self.assertIn(receipt_id(q), W2.certs)
        self.assertEqual(W2.available(), 900 * B, "secure stays secure over a restart")
        O = observer(g, clk, L, b)
        self.assertFalse(O.take_cert(cert), "the same certificate from the network is too old")

    def test_certificate_below_the_checkpoint_epoch_is_refused(self):
        g, clk, payer, b, c, keys, L = setup()
        q = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        e = L[b.id].committee().epoch
        cert = certify(q, keys[:3], L, L[b.id].committee())   # epoch e, but W never got it before the checkpoint
        W = L[b.id]
        clk[0] = T0 + E + 5                                    # epoch e + 1: well inside the window
        body = W.checkpoint_body(e + 1)
        self.assertTrue(W.adopt_checkpoint({"checkpoint": body}, trusted=True))
        self.assertEqual(W.checkpoint["checkpoint"]["epoch"], e + 1)
        self.assertFalse(W.take_cert(cert), "an epoch below the adopted checkpoint: the current committee certifies again")
        self.assertNotIn(receipt_id(q), W.certs)

    def test_a_certified_version_is_never_replaced_and_the_double_signers_are_slashed(self):
        g, clk, payer, b, c, keys, L = setup()
        W = L[b.id]
        com = W.committee()
        q1 = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        q2 = sign_receipt(payer, g["network"], b.id, 800 * B, 0, "other")
        cert1 = certify(q1, keys[:3], L, com)
        W.accept(q1, online=False, cert=cert1)
        self.assertEqual(W.available(), 900 * B)
        # keys[1] and keys[2] sign the second version as well (they do not run the honest code), keys[3] honestly
        votes2 = [notary.sign_vote(k, g["network"], com.epoch, receipt_id(q2), commitment(q2)) for k in keys[1:]]
        cert2 = notary.make_cert(q2, "receipt", votes2, com)
        self.assertIsNotNone(cert2)
        with self.assertRaises(Rejected) as cm:
            W.accept(q2, online=False, cert=cert2)
        self.assertEqual(cm.exception.reason, "duplicate")
        self.assertEqual(receipt_text(W.redeemed[receipt_id(q1)]), receipt_text(q1), "the first certified version stands")
        self.assertEqual(W.available(), 900 * B)
        self.assertEqual(W.certs[receipt_id(q1)]["receipt"]["amount"], 900 * B, "the first certificate is the one kept")
        self.assertTrue(W.is_blocked(payer.id), "two versions of one number: a fraud proof against the payer")
        slashed = sorted(p["notary"] for p in W.pop_new_slashes())
        self.assertEqual(slashed, sorted([keys[1].id, keys[2].id]), "exactly the confirmers that signed both")
        later = W.committee(com.epoch + 1).weights
        self.assertNotIn(keys[1].id, later)
        self.assertIn(keys[0].id, later)
        self.assertIn(keys[3].id, later)


class UnbondingClock(unittest.TestCase):
    """C4: the 21 days run from the moment this node first saw the lot unlocking, not from the statement's own date."""

    def _two(self):
        clk = [T0 - 25 * DAY]
        me, other = SigningKey(), SigningKey()
        g = create_genesis("unbond-3812 | units:8", [[me.id, 1000 * B], [other.id, 1000 * B]])
        a, b = Ledger(g, me), Ledger(g, other)
        for L in (a, b):
            L.clock = lambda: clk[0]
        s0 = a.stake(100 * B)              # locked 25 days ago, known everywhere
        self.assertTrue(b.take_stake(s0))
        clk[0] = T0
        return clk, me, g, a, b, s0

    def _back_dated_unlock(self, me, g, s0, t):
        lot = notary.lots_of(s0)[0]
        return notary.sign_lots(me, g["network"], t, [dict(lot, until=t + notary.UNBOND_S)])

    def test_back_dated_unlock_is_locked_21_days_from_first_sight(self):
        clk, me, g, a, b, s0 = self._two()
        s = self._back_dated_unlock(me, g, s0, T0 - 20 * DAY)   # «I unlocked 20 days ago»: free tomorrow, says the holder
        self.assertTrue(notary.check_stake(s, g["network"]))
        self.assertTrue(b.take_stake(s), "well formed and newer: taken (the body stays deterministic)")
        clk[0] = T0 + 2 * DAY
        self.assertEqual(b.locked(me.id), 100 * B, "locked here until 21 days after b saw the unlock")
        self.assertEqual(b.unlock_seen[me.id][notary.lots_of(s)[0]["id"]], [T0, 100 * B])
        clk[0] = T0 + notary.UNBOND_S + 1
        self.assertEqual(b.locked(me.id), 0, "free 21 days after the sight")

    def test_an_honest_unlock_takes_exactly_21_days_everywhere(self):
        clk, me, g, a, b, s0 = self._two()
        s = a.unstake()
        self.assertTrue(b.take_stake(s))
        clk[0] = s["t"] + notary.UNBOND_S - 1
        self.assertEqual((a.locked(), b.locked(me.id)), (100 * B, 100 * B))
        self.assertEqual(a.my_lots()[0]["state"], "unlocking")
        self.assertEqual(a.my_lots()[0]["free_at"], s["t"] + notary.UNBOND_S)
        clk[0] = s["t"] + notary.UNBOND_S + 1
        self.assertEqual((a.locked(), b.locked(me.id)), (0, 0))
        self.assertEqual(a.available(), 1000 * B)
        self.assertEqual(a.my_lots()[0]["state"], "free")
        a.collect_stake()
        self.assertEqual(a.my_lots(), [])

    def test_collecting_the_lot_does_not_free_it_early(self):
        clk, me, g, a, b, s0 = self._two()
        s = self._back_dated_unlock(me, g, s0, T0 - 20 * DAY)
        self.assertTrue(b.take_stake(s))
        clk[0] = T0 + 2 * DAY                                  # the lot's own date has passed: the holder drops it
        gone = notary.sign_stake(me, g["network"], 0, int(clk[0]))
        self.assertTrue(notary.lots_follow(s, gone))
        self.assertTrue(b.take_stake(gone))
        self.assertEqual(notary.lots_of(b.stakes[me.id][-1]), [])
        self.assertEqual(b.locked(me.id), 100 * B, "still locked here: the sight counts, not the list")
        self.assertFalse(b._covered(sign_receipt(me, g["network"], SigningKey().id, 950 * B, 0)), "not covering a payment either")
        clk[0] = T0 + notary.UNBOND_S + 1
        self.assertEqual(b.locked(me.id), 0)
        self.assertTrue(b.take_stake(notary.sign_stake(me, g["network"], 0, int(clk[0]))))
        self.assertNotIn(me.id, b.unlock_seen, "forgotten with the next statement once free and dropped")

    def test_the_sight_survives_state_and_journal(self):
        clk, me, g, a, b, s0 = self._two()
        before = b.state()
        s = self._back_dated_unlock(me, g, s0, T0 - 20 * DAY)
        self.assertTrue(b.take_stake(s))
        ops, _full = b.take_log()
        self.assertIn("n", {op[0] for op in ops}, "the journal carries the sight")
        clk[0] = T0 + 2 * DAY
        for st in (b.state(), Ledger.replay(before, ops)):
            b2 = Ledger(g, SigningKey(), st)
            b2.clock = lambda: clk[0]
            self.assertEqual(b2.locked(me.id), 100 * B)
        # a saved state WITHOUT the sight (an upgrade): the lot's own date, as this node admitted it before
        st = b.state()
        del st["unlock_seen"]
        b3 = Ledger(g, SigningKey(), st)
        b3.clock = lambda: clk[0]
        self.assertEqual(b3.locked(me.id), 0)

    def test_a_statement_from_a_checkpoint_dates_from_that_epoch(self):
        clk, me, g, a, b, s0 = self._two()
        s = self._back_dated_unlock(me, g, s0, T0 - 20 * DAY)
        clk[0] = T0 + 5 * DAY
        e = notary.epoch_of(T0 + DAY)
        body = dict(b.checkpoint_body(e), stakes=[s])          # the network held this statement by epoch e
        self.assertTrue(b.adopt_checkpoint({"checkpoint": body}, trusted=True))
        self.assertEqual(b.unlock_seen[me.id][notary.lots_of(s)[0]["id"]][0], e * E)
        clk[0] = e * E + notary.UNBOND_S - 1
        self.assertEqual(b.locked(me.id), 100 * B)
        clk[0] = e * E + notary.UNBOND_S + 1
        self.assertEqual(b.locked(me.id), 0)


class StakeCover(unittest.TestCase):
    """C5: a stake is covered by certified or secure money only."""

    def test_gossip_money_covers_no_stake_the_certificate_does(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        A = SigningKey()
        v = sign_receipt(payer, g["network"], A.id, 500 * B, 0)
        self.assertEqual(O.absorb_list([v])["new"], 1)
        sA = notary.sign_stake(A, g["network"], 500 * B, int(clk[0]))
        self.assertFalse(O.take_stake(sA), "heard by gossip only: no cover")
        self.assertIn((A.id, sA["t"]), O.stake_wait, "parked, not dropped")
        self.assertNotIn(A.id, O.committee(O.now_epoch() + 1).weights)
        cert = certify(v, keys[:3], L, O.committee())
        self.assertTrue(O.take_cert(cert))
        self.assertEqual(O.cert_in.get(A.id), 500 * B)
        self.assertEqual([x["account"] for x in O.retry_stakes()], [A.id], "certified: the statement comes in by itself")
        self.assertIn(A.id, O.committee(O.now_epoch() + 1).weights)
        self.assertEqual(O.stake_wait, {})

    def test_two_versions_to_two_own_accounts_give_one_committee_not_two(self):
        g, clk, payer, b, c, keys, L = setup()
        A1, A2 = SigningKey(), SigningKey()
        v1 = sign_receipt(payer, g["network"], A1.id, 500 * B, 0)
        v2 = sign_receipt(payer, g["network"], A2.id, 500 * B, 0)
        X, Y = observer(g, clk, L, b), observer(g, clk, L, b)   # X heard v1 first, Y heard v2 first
        X.absorb_list([v1]); Y.absorb_list([v2])
        s1 = notary.sign_stake(A1, g["network"], 500 * B, int(clk[0]))
        s2 = notary.sign_stake(A2, g["network"], 500 * B, int(clk[0]))
        for O in (X, Y):
            O.take_stake(s1); O.take_stake(s2)
        self.assertEqual(X.committee(X.now_epoch() + 1).weights, Y.committee(Y.now_epoch() + 1).weights,
                         "the same committee on both, whichever version each heard first")
        self.assertNotIn(A1.id, X.committee(X.now_epoch() + 1).weights)
        self.assertNotIn(A2.id, Y.committee(Y.now_epoch() + 1).weights)

    def test_base_and_own_derivation_still_cover(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        A = SigningKey()
        e = O.now_epoch()
        body = O.checkpoint_body(e)
        body["accounts"][A.id] = [500 * B, 0, 0]                # the certified state knows A's money
        self.assertTrue(O.adopt_checkpoint({"checkpoint": body}, trusted=True))
        self.assertTrue(O.take_stake(notary.sign_stake(A, g["network"], 500 * B, int(clk[0]))))
        R = SigningKey()
        fund(O, R.id, 300 * B)                                  # secure here (as a round reward this node derived)
        self.assertTrue(O.take_stake(notary.sign_stake(R, g["network"], 300 * B, int(clk[0]))))

    def test_certified_cover_moves_to_final_and_back_without_double_counting(self):
        g, clk, payer, b, c, keys, L = setup()
        W = L[b.id]
        q = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        self.assertEqual(W.absorb_list([q])["new"], 1)         # listed by gossip first
        cert = certify(q, keys[:3], L, W.committee())
        self.assertTrue(W.take_cert(cert))                       # to me: final at once
        self.assertEqual(W.cert_in.get(b.id, 0), 0)
        self.assertEqual(W._stake_cover(b.id), 900 * B)
        O = observer(g, clk, L, b)
        self.assertTrue(O.take_cert(cert))                       # not to O: certified cover
        self.assertEqual(O.cert_in[b.id], 900 * B)
        self.assertEqual(O._stake_cover(b.id), 900 * B)
        e = O.now_epoch()
        clk[0] = T0 + E + 5
        self.assertTrue(O.adopt_checkpoint({"checkpoint": O.checkpoint_body(e + 1)}, trusted=True))
        self.assertEqual(O.cert_in.get(b.id, 0), 0, "settled into the base ...")
        self.assertEqual(O._stake_cover(b.id), 900 * B, "... and covers from there")

    def test_a_blocked_payer_rechecks_its_recipients_but_certified_cover_stays(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        A = SigningKey()
        v = sign_receipt(payer, g["network"], A.id, 500 * B, 0)
        self.assertTrue(O.take_cert(certify(v, keys[:3], L, O.committee())))
        sA = notary.sign_stake(A, g["network"], 500 * B, int(clk[0]))
        self.assertTrue(O.take_stake(sA))
        other = sign_receipt(payer, g["network"], c.id, 500 * B, 1)
        twin = sign_receipt(payer, g["network"], b.id, 500 * B, 1)
        O.absorb_list([other])
        self.assertEqual(O.take_proofs([fraud.make(other, twin)]), 1)
        self.assertTrue(O.is_blocked(payer.id))
        self.assertIn(A.id, O.stakes, "the confirmers settled v: the stake it covers stays")
        self.assertIn(A.id, O.committee(O.now_epoch() + 1).weights)


class StakeWaitEviction(unittest.TestCase):
    """C6: free keys cannot evict honestly waiting statements."""

    def _parked(self, O, g, funded: bool, t):
        k = SigningKey()
        if funded:
            fund(O, k.id, 10 * B)
        s = notary.sign_stake(k, g["network"], 100 * B, t)
        self.assertFalse(O.take_stake(s))
        return k, s

    def test_unfunded_keys_make_room_first_and_never_evict_a_funded_one(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        t = int(clk[0])
        with mock.patch.object(balance, "STAKE_WAIT_MAX", 4):
            f1, _ = self._parked(O, g, True, t)
            u1, _ = self._parked(O, g, False, t)
            f2, _ = self._parked(O, g, True, t)
            u2, _ = self._parked(O, g, False, t)
            self.assertEqual(len(O.stake_wait), 4)
            u3, _ = self._parked(O, g, False, t)              # a fifth free key: the oldest FREE key makes room, never a funded one
            self.assertEqual({k[0] for k in O.stake_wait}, {f1.id, f2.id, u2.id, u3.id})
            f3, _ = self._parked(O, g, True, t)               # a funded newcomer: the oldest free key makes room
            self.assertEqual({k[0] for k in O.stake_wait}, {f1.id, f2.id, u3.id, f3.id})
            f4, _ = self._parked(O, g, True, t)
            self.assertEqual({k[0] for k in O.stake_wait}, {f1.id, f2.id, f3.id, f4.id})
            u4, _ = self._parked(O, g, False, t)              # all funded: a free key is not parked, nothing is evicted
            self.assertEqual({k[0] for k in O.stake_wait}, {f1.id, f2.id, f3.id, f4.id})
            f5, _ = self._parked(O, g, True, t)               # all funded: the oldest funded one goes, as before
            self.assertEqual({k[0] for k in O.stake_wait}, {f2.id, f3.id, f4.id, f5.id})
        self.assertTrue(O.stake_worth_forwarding(f5.id))
        self.assertFalse(O.stake_worth_forwarding(u4.id))

    def test_stake_worth_forwarding(self):
        g, clk, payer, b, c, keys, L = setup()
        O = observer(g, clk, L, b)
        free, placed = SigningKey(), SigningKey()
        self.assertFalse(O.stake_worth_forwarding(free.id), "nothing here, no place: not worth a forward")
        self.assertTrue(O.stake_worth_forwarding(keys[0].id), "a staker")
        self.assertTrue(O.stake_worth_forwarding(payer.id), "holds money here")
        O.places_hook = lambda: {placed.id: "A:phone"}
        self.assertTrue(O.stake_worth_forwarding(placed.id), "holds a chip place the node remembers")
        self.assertFalse(O.stake_worth_forwarding(free.id))


class CheckpointBodyNeverCut(unittest.TestCase):
    """A3: no account ever vanishes from a checkpoint body; a body too big for one frame is not built."""

    def test_more_accounts_than_the_old_cap_are_not_cut_but_refused(self):
        g, clk, payer, b, c, keys, L = setup()
        W = L[b.id]
        n = 100_001
        W.base = {os.urandom(32).hex(): [1, 0, 0] for _ in range(n)}
        body = W.checkpoint_body(W.now_epoch())
        self.assertIsNone(body, "no body instead of a body without the last accounts")
        self.assertEqual(W.cp_refused[0], W.now_epoch())
        self.assertGreaterEqual(int(W.cp_refused[1].split()[3]), n, "the reason names every account, none is cut")
        self.assertIsNone(W.vote_checkpoint(keys[0], W.now_epoch()) if keys[0].id == W.k.id else None)
        me = L[keys[0].id]
        me.base = dict(W.base)
        self.assertIsNone(me.vote_checkpoint(keys[0], me.now_epoch()), "no vote for a cut state")
        self.assertEqual(me.cp_voted, {})

    def test_small_body_carries_every_account_and_the_frame_bound_decides(self):
        g, clk, payer, b, c, keys, L = setup()
        W = L[b.id]
        W.base = {os.urandom(32).hex(): [1, 0, 0] for _ in range(12)}
        body = W.checkpoint_body(W.now_epoch())
        self.assertTrue(set(W.base) <= set(body["accounts"]))
        self.assertIsNone(W.cp_refused)
        with mock.patch.object(balance, "CP_ACCOUNTS_WARN", 2), mock.patch.object(balance, "CP_BODY_BYTES_MAX", 100):
            self.assertIsNone(W.checkpoint_body(W.now_epoch()))
        self.assertIsNotNone(W.cp_refused)
        self.assertIsNotNone(W.checkpoint_body(W.now_epoch()), "the real bound: fine again")
        self.assertFalse(hasattr(balance, "CP_ACCOUNTS_MAX"), "the cap is gone")


if __name__ == "__main__":
    unittest.main()
