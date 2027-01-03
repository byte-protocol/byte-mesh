"""Audit dc24 of the account ledger (25.12.2026, mesh/balance.py): nine verified findings, one test class each.

1 a TPM payer's context carried forged round rewards; 2 a slashed staker freed its stake by hand-signed statements;
3 an honest confirmer could be driven into a valid equivocation proof; 4 a full proof store switched blocking off;
5 no receipt size bound (an unprovable double spend); 6 the replay check ran outside the lock; 7 the checkpoint body
carried every held stake record; 8 stake weight survived the receipt that covered it; 9 a parked staker escaped the slash.

python -I -X utf8 -m unittest discover -s tests -p test_audit_dc24_ledger.py
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, fraud, notary, reward, tpmchip, tpmproof as tp  # noqa: E402
from mesh.balance import Ledger, Rejected, commitment, create_genesis, receipt_id, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE as B  # noqa: E402
from tests.test_notary import E, T0, certify, setup  # noqa: E402
from tests.test_stake_live import RENEW, T0 as LT0, setup as live_setup  # noqa: E402
from tests.test_tpm_purse import FakeTpm  # noqa: E402


def forged_reward(network: str, to: str, r: int = 0) -> dict:
    """A round-reward receipt to `to` that passes reward.check_receipt (the rule's own arithmetic; no key can sign one,
    so its shape is all a stranger can forge)."""
    return reward.rule_receipts(network, r, {to: 1}, "0" * 64)[0]


def double_vote(key, network: str, epoch: int, payer, b, c) -> dict:
    """An equivocation proof against `key`: two votes for two versions of one slot of `payer`."""
    q1 = sign_receipt(payer, network, b.id, 900 * B, 0)
    q2 = sign_receipt(payer, network, c.id, 900 * B, 0)
    a1 = notary.sign_vote(key, network, epoch, receipt_id(q1), commitment(q1))
    a2 = notary.sign_vote(key, network, epoch, receipt_id(q2), commitment(q2))
    return notary.equivocation(a1, a2, network)


class ForgedRewardInContext(unittest.TestCase):
    """Finding 1 (critical): accept() absorbed the TPM payer's context unfiltered; a rule receipt in it was booked as
    secure by origin (50 forged relay receipts = 2000 EB from nothing)."""

    def setUp(self):
        self.pc, self.mac, self.phone_b, self.thief = (SigningKey() for _ in range(4))
        self.g = create_genesis("dc24 tpm", [[self.pc.id, 100000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm()
        trusted = {tp.name_of(self.tpm.ak_public).hex(): {"tpm": "FakeTpm (test)"}}
        b = tpmchip.make_binding(self.pc, self.net, self.tpm.ak_public, self.tpm.cpub, 41, 0, [])
        self.bindings = {self.pc.id: tpmchip.ready(b, trusted)}
        self.payer = Ledger(self.g, self.pc, bindings=self.bindings, chip=self.tpm)
        self.mac_l = Ledger(self.g, self.mac, bindings=self.bindings)
        self.phone_b_l = Ledger(self.g, self.phone_b, bindings=self.bindings)

    def test_rule_receipt_in_a_tpm_payers_context_is_not_absorbed(self):
        q1 = self.payer.pay(self.mac.id, 30000)
        self.mac_l.accept(q1, online=False, context=self.payer.context(q1))
        q2 = self.payer.pay(self.phone_b.id, 50000)
        forged = forged_reward(self.net, self.thief.id)
        reward.check_receipt(forged, self.net)   # well formed by the rule's own arithmetic
        self.phone_b_l.accept(q2, online=False, context=self.payer.context(q2) + [forged])
        self.assertEqual(self.phone_b_l.balance(), 50000, "the payment itself is fine")
        self.assertIn(f"{self.pc.id}:41", self.phone_b_l.redeemed, "the legitimate history came along")
        self.assertEqual(self.phone_b_l.available(self.thief.id), 0)
        self.assertEqual(self.phone_b_l.balance(self.thief.id), 0)
        rule = reward.RULE_ACCOUNT + ":"
        self.assertFalse(any(rid.startswith(rule) for rid in self.phone_b_l.redeemed))
        self.assertFalse(any(rid.startswith(rule) for rid in self.phone_b_l.final_ids))

    def test_gossip_and_absorb_never_take_a_rule_receipt_but_own_state_does(self):
        forged = forged_reward(self.net, self.thief.id)
        self.assertEqual(self.mac_l.absorb_list([forged])["new"], 0)
        self.assertEqual(self.mac_l._absorb([forged], passes=1)["new"], 0)
        own = Ledger(self.g, self.thief)
        own.record_rule([forged])                           # my own derivation ...
        self.assertEqual(own.available(), forged["amount"])
        again = Ledger(self.g, self.thief, json.loads(json.dumps(own.state())))   # ... and my own saved state
        self.assertEqual(again.available(), forged["amount"])

    def test_mint_of_a_settled_round_is_a_replay(self):
        L = Ledger(self.g, self.mac)
        L.base[reward.RULE_ACCOUNT] = [0, 0, 6 << reward.COUNTER_SHIFT]   # rounds 0..5 inside the checkpoint
        self.assertEqual(L.rule_pruned_round(), 5)
        with self.assertRaises(Rejected) as cm:
            L._check_format(forged_reward(self.net, self.thief.id, r=5))
        self.assertEqual(cm.exception.reason, "replay")
        L._check_format(forged_reward(self.net, self.thief.id, r=6))


class SlashedStakeFrozen(unittest.TestCase):
    """Finding 2 (high): take_stake had no slash check; an unlock and, 21 days later, an empty statement set locked to 0."""

    def test_slashed_account_cannot_free_its_stake_by_hand_signed_statements(self):
        g, clk, payer, b, c, keys, L = setup()
        bad, V = keys[3], L[b.id]
        self.assertTrue(V.take_slash(double_vote(bad, g["network"], V.committee().epoch, payer, b, c)))
        self.assertEqual(V.locked(bad.id), 100 * B)
        held = V.stakes[bad.id][-1]
        t = int(clk[0]) + 1          # the slashed node's own code refuses; a modified one signs an unlock by hand
        unlock = notary.sign_lots(bad, g["network"], t, [dict(x, until=t + notary.UNBOND_S) for x in notary.lots_of(held)])
        self.assertTrue(notary.check_stake(unlock, g["network"]) and notary.lots_follow(held, unlock))
        V.take_stake(unlock)         # harmless either way: a slashed stake counts every lot for ever
        self.assertEqual(V.locked(bad.id), 100 * B)
        clk[0] = t + notary.UNBOND_S + 5
        empty = notary.sign_stake(bad, g["network"], 0, int(clk[0]))   # the lot «collected»: this would free the money
        self.assertTrue(notary.lots_follow(V.stakes[bad.id][-1], empty), "the form is fine: only the slash refuses it")
        self.assertFalse(V.take_stake(empty))
        self.assertEqual(V.locked(bad.id), 100 * B, "locked for ever")
        self.assertEqual(V.available(bad.id), 0)
        self.assertEqual(V.stakes[bad.id][-1]["t"], unlock["t"] if unlock["t"] in {x["t"] for x in V.stakes[bad.id]} else held["t"])
        again = Ledger(g, b, json.loads(json.dumps(V.state())))   # saved state: stakes load before the slashes
        again.clock = lambda: clk[0]
        self.assertEqual(again.locked(bad.id), 100 * B)
        self.assertFalse(again.take_stake(empty))

    def test_first_record_of_a_slashed_account_is_still_taken(self):
        """A node that learned the slash before any statement (slashes travel on connect): the statement can only add
        locked money, so it is taken once and frozen from then on."""
        g, clk, payer, b, c, keys, L = setup()
        bad = keys[3]
        O = Ledger(g, SigningKey())
        O.clock = lambda: clk[0]
        self.assertTrue(O.take_slash(double_vote(bad, g["network"], O.now_epoch(), payer, b, c)), "funded by the genesis")
        self.assertEqual(O.locked(bad.id), 0)
        self.assertTrue(O.take_stake(L[b.id].stakes[bad.id][-1]))
        self.assertEqual(O.locked(bad.id), 100 * B)
        self.assertNotIn(bad.id, O.committee(O.now_epoch() + 1).weights)


class OneVotePerSlotPerEpoch(unittest.TestCase):
    """Finding 3 (high): vote_for refused a second vote only while the list still held the other version; after
    take_cert replaced it the confirmer signed the new version = a valid equivocation proof against an honest node."""

    def test_certificate_for_another_version_cannot_make_an_honest_confirmer_vote_twice(self):
        g, clk, payer, b, c, keys, L = setup()      # four equal stakes: H holds 25 %, the other three 75 %
        H, others = keys[0], keys[1:]
        Hl = L[H.id]
        qa = sign_receipt(payer, g["network"], b.id, 900 * B, 0)
        qb = sign_receipt(payer, g["network"], c.id, 900 * B, 0)
        va = Hl.vote_for(qa, H)
        self.assertIsNotNone(va)
        cert_b = certify(qb, others, L, Hl.committee())
        self.assertIsNotNone(cert_b, "75 % settle the slot with version B")
        self.assertTrue(Hl.take_cert(cert_b))
        self.assertEqual(receipt_text(Hl.redeemed[receipt_id(qb)]), receipt_text(qb), "B replaced A in H's list")
        vb = Hl.vote_for(qb, H)
        self.assertIsNone(vb, "H voted A in this epoch: never a second signature for the slot")
        key = f"{receipt_id(qa)}@{va['epoch']}"
        self.assertEqual(Hl.voted.get(key), commitment(qa))
        again = Ledger(g, H, json.loads(json.dumps(Hl.state())))   # the record survives a restart
        again.clock = lambda: clk[0]
        self.assertEqual(again.voted.get(key), commitment(qa))
        self.assertIsNone(again.vote_for(qb, H))
        clk[0] = T0 + 5 * E + 5                                      # ... and goes once its epoch is long over
        again._prune_voted(again.now_epoch())
        self.assertEqual(again.voted, {})

    def test_the_same_vote_again_is_fine(self):
        g, clk, payer, b, c, keys, L = setup()
        q = L[payer.id].pay(b.id, 10 * B)
        v1, v2 = L[keys[0].id].vote_for(q, keys[0]), L[keys[0].id].vote_for(q, keys[0])
        self.assertEqual(v1["commitment"], v2["commitment"])
        self.assertEqual(len(L[keys[0].id].voted), 1)


class FullProofStoreStillBlocks(unittest.TestCase):
    """Finding 4 (high): above fraud.PROOFS_MAX _add_proof neither stored nor blocked, and nothing ever pruned the store."""

    def test_new_double_spender_is_blocked_with_a_full_store(self):
        a, b, c, d = (SigningKey() for _ in range(4))
        g = create_genesis("dc24 proofs", [[a.id, 10000], [d.id, 10000]])
        net = g["network"]
        L = Ledger(g, c)
        old = fraud.PROOFS_MAX
        fraud.PROOFS_MAX = 1
        L.proofs["taken"] = {}   # the one slot is taken
        try:
            q1 = sign_receipt(a, net, b.id, 6000, 0)
            q2 = sign_receipt(a, net, c.id, 6000, 0)
            self.assertEqual(L.take_proofs([fraud.make(q1, q2)]), 1, "new here: the node spreads it once")
            self.assertEqual(L.fraud_state()["dropped"], 1)
            self.assertEqual(L.fraud_state()["proofs"], 1, "the body was dropped, the store did not grow")
            self.assertTrue(L.is_blocked(a.id))
            self.assertEqual(len(L.take_fresh_proofs()), 1)
            self.assertEqual(L.absorb_list([q1])["new"], 0, "nothing of the blocked key is recorded")
            with self.assertRaises(Rejected) as cm:
                L.accept(q2, True)
            self.assertEqual(cm.exception.reason, "fraud")
            self.assertEqual(L.absorb_list([sign_receipt(d, net, b.id, 500, 0)])["new"], 1, "the ledger keeps working")
            self.assertEqual(L.take_proofs([fraud.make(q1, q2)]), 0, "once")
            L.proofs.pop("taken")
            again = Ledger(g, c, json.loads(json.dumps(L.state())))   # the block survives a restart without its body
            self.assertTrue(again.is_blocked(a.id))
            self.assertEqual(again.absorb_list([q1])["new"], 0)
        finally:
            fraud.PROOFS_MAX = old


class ReceiptSizeBound(unittest.TestCase):
    """Finding 5 (high): any reference passed _check_format, but fraud._signed_receipt refuses receipts above 32 KB:
    two 40 KB versions were a double spend nobody could prove."""

    def test_receipt_above_the_fraud_proof_bound_is_malformed(self):
        a, b = SigningKey(), SigningKey()
        g = create_genesis("dc24 size", [[a.id, 10000]])
        L = Ledger(g, b)
        big = sign_receipt(a, g["network"], b.id, 100, 0, reference="x" * 40_000)
        self.assertGreater(len(receipt_text(big)), fraud.PROOF_BYTES_MAX // 2)
        with self.assertRaises(fraud.BadProof):
            fraud._signed_receipt(big, g["network"])   # could never be part of a proof
        with self.assertRaises(Rejected) as cm:
            L._check_format(big)
        self.assertEqual(cm.exception.reason, "format")
        with self.assertRaises(Rejected):
            L.accept(big, True)
        self.assertEqual(L.absorb_list([big])["new"], 0)
        ok = sign_receipt(a, g["network"], b.id, 100, 0, reference="r" * 200)
        L.accept(ok, True)
        self.assertEqual(L.available(), 100)


class ReplayCheckUnderTheLock(unittest.TestCase):
    """Finding 6 (medium): _check_format read the base outside the lock; a checkpoint adopted before the lock was taken
    let a settled receipt be credited a second time."""

    def _settled_payment(self):
        g, clk, payer, b, c, keys, L = setup()
        q = L[payer.id].pay(b.id, 300 * B)
        cert = certify(q, keys[:3], L, L[b.id].committee())
        for k in keys:
            L[k.id].take_cert(cert)
        clk[0] = T0 + E + 5
        e = L[b.id].now_epoch()
        body = L[keys[0].id].checkpoint_body(e)
        self.assertEqual(body["accounts"][payer.id][2], 1, "the payment is settled in the checkpoint")
        cp = notary.make_cert(body, "checkpoint", [L[k.id].vote_checkpoint(k, e) for k in keys[:3]], L[b.id].committee(e))
        self.assertIsNotNone(cp)
        return g, clk, payer, b, keys, L, q, cert, cp

    def _race(self, led, cp):
        """_check_format passes, then (as another thread would) the checkpoint is adopted before the lock is taken."""
        orig = led._check_format

        def patched(q, epoch=None):   # epoch: the later-rules epoch (R15, test_rule_switch)
            orig(q, epoch)
            led._check_format = orig
            self.assertTrue(led.adopt_checkpoint(cp))
        led._check_format = patched

    def test_accept_refuses_a_receipt_the_checkpoint_settled_meanwhile(self):
        g, clk, payer, b, keys, L, q, cert, cp = self._settled_payment()
        V = L[b.id]                       # the recipient has not seen its payment yet
        self.assertNotIn(receipt_id(q), V.redeemed)
        self._race(V, cp)
        with self.assertRaises(Rejected) as cm:
            V.accept(q, online=False, cert=cert)
        self.assertEqual(cm.exception.reason, "replay")
        self.assertEqual(V.available(), 300 * B, "the base alone, not the base plus the receipt again")
        self.assertNotIn(receipt_id(q), V.redeemed)

    def test_take_cert_refuses_it_too(self):
        g, clk, payer, b, keys, L, q, cert, cp = self._settled_payment()
        V = L[b.id]
        self._race(V, cp)
        self.assertFalse(V.take_cert(cert))
        self.assertEqual(V.balance(b.id), 300 * B)
        self.assertNotIn(receipt_id(q), V.redeemed)

    def test_vote_for_refuses_it_too(self):
        g, clk, payer, b, keys, L, q, cert, cp = self._settled_payment()
        H = L[keys[3].id]                 # holds q by certificate; the checkpoint prunes it
        self._race(H, cp)
        self.assertIsNone(H.vote_for(q, keys[3]))
        self.assertEqual(H.balance(payer.id), 700 * B, "not debited a second time")
        self.assertNotIn(receipt_id(q), H.redeemed)


class OneStakeRecordPerAccountInTheBody(unittest.TestCase):
    """Finding 7 (medium): the body carried every held record (up to 8 per account); a node that missed one «stake:live»
    renewal derived another digest for up to 16 h."""

    def test_a_missed_renewal_does_not_change_the_checkpoint_digest(self):
        g, clk, payer, rcpt, keys, L = live_setup(fairnet.LIVE)
        A, Bl = L[payer.id], L[rcpt.id]
        e0 = notary.epoch_of(LT0 - E + 5)
        renewals = []
        for n in (1, 2, 3):
            clk[0] = (e0 + n * RENEW) * E + 5
            renewals.append(L[keys[0].id].renew_stake())
        for s in renewals:
            self.assertTrue(A.take_stake(s))
        self.assertTrue(Bl.take_stake(renewals[0]))
        self.assertTrue(Bl.take_stake(renewals[2]))          # B missed the second one
        self.assertFalse(Bl.take_stake(renewals[1]), "older than the newest held: dropped, as before")
        self.assertEqual(len(A.stakes[keys[0].id]), 4)
        self.assertEqual(len(Bl.stakes[keys[0].id]), 3)
        clk[0] = (e0 + 3 * RENEW + 1) * E + 5
        e = A.now_epoch()
        ba, bb = A.checkpoint_body(e), Bl.checkpoint_body(e)
        self.assertEqual(notary.cp_commitment(ba), notary.cp_commitment(bb))
        self.assertEqual([s["account"] for s in ba["stakes"]], sorted(k.id for k in keys), "one record per account")
        self.assertEqual({s["account"]: s["t"] for s in ba["stakes"]}[keys[0].id], renewals[2]["t"])
        # a ledger without any record takes the body's one (adopt_checkpoint does the same) and chains from there
        fresh = Ledger(g, SigningKey())
        fresh.clock = lambda: clk[0]
        for s in ba["stakes"]:
            self.assertTrue(fresh.take_stake(s, check_cover=False))
        self.assertEqual(fresh.committee(e).weights, A.committee(e).weights)
        later = L[keys[0].id].renew_stake()
        self.assertTrue(fresh.take_stake(later))
        self.assertTrue(notary.lots_follow(renewals[2], later))


class StakeRecheckAfterReplacedVersion(unittest.TestCase):
    """Finding 8 (medium): _unrecord touched no stake; a statement covered by the replaced version kept its weight
    until the next checkpoint. Since task 3812 (security audit 6373, C5) a receipt heard by gossip covers no stake at
    all: the statement is parked from the start and the certified other version changes nothing about that (the
    weight never existed), so the committee no longer splits between the nodes that heard either version."""

    def _staked_from_gossip(self):
        g, clk, payer, b, c, keys, L = setup()
        A = SigningKey()
        O = Ledger(g, SigningKey())
        O.clock = lambda: clk[0]
        for s in L[b.id].stake_records():
            O.take_stake(s)
        v1 = sign_receipt(payer, g["network"], A.id, 500 * B, 0)
        self.assertEqual(O.absorb_list([v1])["new"], 1)
        sA = notary.sign_stake(A, g["network"], 500 * B, int(clk[0]))
        self.assertFalse(O.take_stake(sA), "gossip money covers no stake (task 3812)")
        self.assertIn((A.id, sA["t"]), O.stake_wait, "parked, not discarded")
        self.assertNotIn(A.id, O.committee(O.now_epoch() + 1).weights)
        v2 = sign_receipt(payer, g["network"], c.id, 500 * B, 0)
        cert = certify(v2, keys[:3], L, O.committee())     # the confirmers never saw v1
        self.assertIsNotNone(cert)
        return g, clk, A, O, sA, v1, v2, cert, L, c

    def test_certified_other_version_by_gossip_takes_the_weight_with_it(self):
        g, clk, A, O, sA, v1, v2, cert, L, c = self._staked_from_gossip()
        self.assertTrue(O.take_cert(cert))
        self.assertEqual(receipt_text(O.redeemed[receipt_id(v2)]), receipt_text(v2))
        self.assertEqual(O.balance(A.id), 0)
        self.assertNotIn(A.id, O.committee(O.now_epoch() + 1).weights, "no money, no weight")
        self.assertIn((A.id, sA["t"]), O.stake_wait, "parked, not discarded")
        self.assertTrue(O.is_blocked(v1["from"]))

    def test_certified_other_version_as_my_payment_takes_the_weight_with_it(self):
        g, clk, A, O, sA, v1, v2, cert, L, c = self._staked_from_gossip()
        Lc = L[c.id]                                         # the recipient of v2 heard v1 by gossip first
        self.assertEqual(Lc.absorb_list([v1])["new"], 1)
        self.assertFalse(Lc.take_stake(sA), "gossip money covers no stake (task 3812)")
        self.assertNotIn(A.id, Lc.committee(Lc.now_epoch() + 1).weights)
        Lc.accept(v2, online=False, cert=cert)
        self.assertEqual(Lc.available(), 500 * B)
        self.assertNotIn(A.id, Lc.committee(Lc.now_epoch() + 1).weights)
        self.assertIn((A.id, sA["t"]), Lc.stake_wait)


class SlashWithoutCurrentRecord(unittest.TestCase):
    """Finding 9 (low): take_slash returned False for an account not in self.stakes right now (parked by
    _recheck_stakes), so it escaped the slash."""

    def test_parked_staker_is_slashed_and_an_unknown_key_is_noise(self):
        g, clk, payer, b, c, keys, L = setup()
        V, bad = L[b.id], keys[3]
        e = V.committee().epoch
        s = V.stakes.pop(bad.id)[-1]                         # parked, as _recheck_stakes does after a checkpoint
        V.stake_wait[(bad.id, s["t"])] = s
        V._committees.clear()
        self.assertTrue(V.take_slash(double_vote(bad, g["network"], e, payer, b, c)))
        self.assertIn(bad.id, V.slashes)
        self.assertEqual([x["account"] for x in V.retry_stakes()], [bad.id], "its statement comes back ...")
        self.assertEqual(V.locked(bad.id), 100 * B, "... frozen")
        self.assertNotIn(bad.id, V.committee(e + 1).weights)
        nobody = SigningKey()                                # never funded, never staked: noise
        self.assertFalse(V.take_slash(double_vote(nobody, g["network"], e, payer, b, c)))
        self.assertNotIn(nobody.id, V.slashes)


if __name__ == "__main__":
    unittest.main()
