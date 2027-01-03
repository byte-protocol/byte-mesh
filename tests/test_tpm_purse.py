"""TPM purse in the node's ledger (mesh/tpmchip.py, mesh/balance.py, docs/TPM-PURSE.md): offline acceptance with the
payer's whole history, and every way of spending the same money twice refused.

python -m unittest tests.test_tpm_purse -v

The chip here is a software stand-in with the TPM's rules (counter never goes back, proof only for counter + 1) and
the real proof format; the real TPM is checked by the fixture test at the end and by tools/tpm_helper/live_check.py.
"""
import base64
import copy
import json
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

from mesh import tpmchip, tpmproof as tp  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, fingerprint, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "pc-tpm-live-2026-12-11.json")


class FakeTpm:
    """Proof format of the real TPM (session audit attestation signed by a restricted ECDSA AK)."""

    def __init__(self, start=40):
        self.key = ec.generate_private_key(ec.SECP256R1())
        n = self.key.public_key().public_numbers()
        self.ak_public = (tp.u16(tp.ALG_ECC) + tp.u16(tp.ALG_SHA256) + tp.u32(0x00050072) + tp.b2(b"") + tp.u16(tp.ALG_NULL)
                          + tp.u16(tp.ALG_ECDSA) + tp.u16(tp.ALG_SHA256) + tp.u16(3) + tp.u16(tp.ALG_NULL)
                          + tp.b2(n.x.to_bytes(32, "big")) + tp.b2(n.y.to_bytes(32, "big")))
        attrs = (1 << 4) | (1 << 2) | (1 << 18) | (1 << 25) | (1 << 29)
        self.cpub = tp.u32(0x0150B17E) + tp.u16(tp.ALG_SHA256) + tp.u32(attrs) + tp.b2(b"") + tp.u16(8)
        self.value = start
        self.asked = 0

    # the HelperChip interface
    def counter(self):
        return self.value

    def proof(self, text: bytes, value: int) -> str:
        self.asked += 1
        if value != self.value + 1:
            raise tpmchip.ChipError(f"counter is at {self.value}, value {value} is already used")
        self.value += 1
        return tp.proof_hex(self.attest(text, value))

    def attest(self, text, value, exclusive=1):
        digest = tp.audit_digest(tp.spend_sequence(tp.sha256(text), tp.name_of(self.cpub), value))
        a = (tp.u32(tp.TPM_GENERATED) + tp.u16(tp.ST_ATTEST_SESSION_AUDIT) + tp.b2(tp.name_of(self.ak_public))
             + tp.b2(os.urandom(16)) + struct.pack(">QIIB", 1000, 1, 0, 1) + struct.pack(">Q", 1) + bytes([exclusive])
             + tp.b2(digest))
        r, s = decode_dss_signature(self.key.sign(a, ec.ECDSA(hashes.SHA256())))
        sig = tp.u16(tp.ALG_ECDSA) + tp.u16(tp.ALG_SHA256) + tp.b2(r.to_bytes(32, "big")) + tp.b2(s.to_bytes(32, "big"))
        return {"attest": base64.b64encode(a).decode(), "sig": base64.b64encode(sig).decode()}


class TpmPurse(unittest.TestCase):
    def setUp(self):
        self.pc, self.mac, self.phone_b, self.other = SigningKey(), SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("tpm purse test", [[self.pc.id, 100000], [self.other.id, 50000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm()
        trusted = {tp.name_of(self.tpm.ak_public).hex(): {"tpm": "FakeTpm (test)"}}
        # one old receipt from before the binding (number 0), then bound from number 41 (= TPM counter + 1)
        pre = Ledger(self.g, self.pc, bindings={})
        self.old = pre.pay(self.other.id, 10000)
        b = tpmchip.make_binding(self.pc, self.net, self.tpm.ak_public, self.tpm.cpub, 41, 10000, [fingerprint(self.old)])
        self.bindings = {self.pc.id: tpmchip.ready(b, trusted)}
        self.payer = Ledger(self.g, self.pc, pre.state(), bindings=self.bindings, chip=self.tpm)
        self.mac_l = Ledger(self.g, self.mac, bindings=self.bindings)
        self.phone_b_l = Ledger(self.g, self.phone_b, bindings=self.bindings)

    def pay(self, to, amount, ledger=None):
        ledger = ledger or self.payer
        q = ledger.pay(to.id, amount)
        return q, ledger.context(q)

    def forged_next(self, ledger, to, amount):
        """A modified app: next TPM number, no own balance or counter check, history from its (restored) file."""
        n = self.tpm.value + 1
        q = {"network": self.net, "from": self.pc.id, "to": to.id, "amount": amount, "counter": n, "reference": "",
             "chip": {"kind": "tpm"}}
        q["chip"] = {"kind": "tpm", "proof": self.tpm.proof(receipt_text(q), n)}
        q["sig"] = self.pc.sign(receipt_text(q))
        return q, ledger.context(q)

    def test_offline_payment_accepted_with_proof(self):
        q, ctx = self.pay(self.mac, 30000)
        self.assertEqual(q["counter"], 41)
        self.assertEqual(q["chip"]["kind"], "tpm")
        self.mac_l.accept(q, online=False, context=ctx)
        self.assertEqual(self.mac_l.balance(), 30000)
        self.assertEqual(self.payer.balance(), 100000 - 10000 - 30000)

    def test_history_travels_along_to_a_third_device(self):
        q1, c1 = self.pay(self.mac, 30000)
        self.mac_l.accept(q1, False, c1)
        q2, c2 = self.pay(self.phone_b, 50000)
        self.phone_b_l.accept(q2, False, c2)            # Phone B never saw q1: it came along in the context
        self.assertEqual(self.phone_b_l.balance(), 50000)
        self.assertIn(f"{self.pc.id}:41", self.phone_b_l.redeemed)

    def test_no_upper_limit(self):
        g = create_genesis("big", [[self.pc.id, 10**18]])
        b = tpmchip.make_binding(self.pc, g["network"], self.tpm.ak_public, self.tpm.cpub, 41, 0, [])
        bd = {self.pc.id: tpmchip.ready(b, {tp.name_of(self.tpm.ak_public).hex(): {}})}
        payer, mac = Ledger(g, self.pc, bindings=bd, chip=self.tpm), Ledger(g, self.mac, bindings=bd)
        q = payer.pay(self.mac.id, 999_999_999_999_999)
        mac.accept(q, False, payer.context(q))
        self.assertEqual(mac.balance(), 999_999_999_999_999)

    def test_restored_app_state_cannot_spend_the_same_money_again(self):
        backup = copy.deepcopy(self.payer.state())
        q1, c1 = self.pay(self.mac, 80000)                     # the whole purse to the Laptop
        self.mac_l.accept(q1, False, c1)
        clone = Ledger(self.g, self.pc, backup, bindings=self.bindings, chip=self.tpm)   # old ledger.json put back
        self.assertEqual(clone.balance(), 90000)               # the clone believes the money is still there
        # 1) same number again: the TPM is already past it
        q_same = dict(q1, to=self.phone_b.id)
        with self.assertRaises(tpmchip.ChipError):
            self.tpm.proof(tpmchip.signed_text(q_same), q1["counter"])
        # 2) the unmodified app with the restored file notices the TPM is ahead and does not pay
        with self.assertRaises(Rejected) as e:
            clone.pay(self.mac.id, 80000)
        self.assertEqual(e.exception.reason, "chip")
        # 3) a modified app pays the Laptop with the NEXT number; the Laptop knows q1, so the same money is spent
        #    twice -> not covered
        q2, c2 = self.forged_next(clone, self.mac, 80000)
        self.assertEqual(q2["counter"], q1["counter"] + 1)
        with self.assertRaises(Rejected) as e:
            self.mac_l.accept(q2, False, c2)
        self.assertEqual(e.exception.reason, "coverage")
        self.assertEqual(self.mac_l.balance(), 80000)
        # 4) a second clone pays the Phone B, which knows neither q1 nor q2: gaps in the history -> waits, counts nothing
        clone2 = Ledger(self.g, self.pc, copy.deepcopy(backup), bindings=self.bindings, chip=self.tpm)
        q3, c3 = self.forged_next(clone2, self.phone_b, 80000)
        with self.assertRaises(Rejected) as e:
            self.phone_b_l.accept(q3, False, c3)
        self.assertEqual(e.exception.reason, "offline")
        self.assertEqual(self.phone_b_l.balance(), 0)
        # when the history reaches the Phone B later (gossip), q3 stays refused: not covered
        self.phone_b_l.absorb_list([q1, q2])
        self.assertEqual(self.phone_b_l.check_waiting(False), [])
        self.assertEqual(self.phone_b_l.balance(), 0)

    def test_proof_of_one_receipt_does_not_fit_another(self):
        q, _ = self.pay(self.mac, 30000)
        for forged in (dict(q, amount=30100), dict(q, to=self.phone_b.id), dict(q, counter=42), dict(q, reference="x")):
            forged = dict(forged)
            forged["sig"] = self.pc.sign(receipt_text(forged))          # the account key is in the attacker's hands
            with self.assertRaises(Rejected) as e:
                Ledger(self.g, forged["to"] == self.phone_b.id and self.phone_b or self.mac, bindings=self.bindings).accept(
                    forged, False, [])
            self.assertIn(e.exception.reason, ("chip", "recipient"))

    def test_bound_account_without_proof_refused(self):
        for counter in (41, 50, 1):        # new numbers, and an old number that was never used before the binding
            q = sign_receipt(self.pc, self.net, self.mac.id, 1000, counter)
            with self.assertRaises(Rejected) as e:
                self.mac_l.accept(q, True, [])
            self.assertEqual(e.exception.reason, "chip")
        r = self.mac_l.absorb_list([sign_receipt(self.pc, self.net, self.mac.id, 1000, 60)])
        self.assertEqual(r["new"], 0)
        self.assertEqual(self.mac_l.absorb_list([self.old])["new"], 1)     # the real receipt from before the binding

    def test_not_exclusive_or_unknown_ak_refused(self):
        q = {"network": self.net, "from": self.pc.id, "to": self.mac.id, "amount": 500, "counter": 41, "reference": "",
             "chip": {"kind": "tpm"}}
        q["chip"] = {"kind": "tpm", "proof": tp.proof_hex(self.tpm.attest(receipt_text(q), 41, exclusive=0))}
        q["sig"] = self.pc.sign(receipt_text(q))
        with self.assertRaises(Rejected) as e:
            self.mac_l.accept(q, False, [])
        self.assertEqual(e.exception.reason, "chip")
        stranger = FakeTpm()
        b = tpmchip.make_binding(self.pc, self.net, stranger.ak_public, stranger.cpub, 41, 0, [])
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.ready(b, {})            # AK not enrolled against an EK certificate
        b["v0"] = 1
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.check_binding(b, {tp.name_of(stranger.ak_public).hex(): {}})   # signature no longer fits

    def test_unbound_account_with_chip_field_refused(self):
        q = {"network": self.net, "from": self.other.id, "to": self.mac.id, "amount": 500, "counter": 0, "reference": "",
             "chip": {"kind": "tpm", "proof": "00"}}
        q["sig"] = self.other.sign(receipt_text(q))
        with self.assertRaises(Rejected) as e:
            self.mac_l.accept(q, True, [])
        self.assertEqual(e.exception.reason, "format")

    def test_counter_moved_outside_the_purse_stops_paying(self):
        self.tpm.value += 1                     # another program incremented the counter: number 41 burnt
        with self.assertRaises(Rejected) as e:
            self.payer.pay(self.mac.id, 5000)
        self.assertEqual(e.exception.reason, "chip")

    def test_gap_waits_also_online(self):
        """Review 2026-12-11: a gap accepted online let a restored purse spend the same money at a second recipient."""
        q1, c1 = self.pay(self.mac, 90000)
        self.mac_l.accept(q1, False, c1)
        clone = Ledger(self.g, self.pc, copy.deepcopy(self.payer.state()), bindings=self.bindings, chip=self.tpm)
        clone.redeemed.pop(f"{self.pc.id}:41")          # the clone 'forgets' q1 and leaves it out of its history
        clone.counter, clone.chip_out = 42, {}
        q2 = clone.pay(self.phone_b.id, 90000)
        for online in (True, False):
            with self.assertRaises(Rejected) as e:
                self.phone_b_l.accept(q2, online, clone.context(q2))
            self.assertEqual(e.exception.reason, "offline")
        self.assertEqual(self.phone_b_l.check_waiting(True), [])
        self.assertEqual(self.phone_b_l.balance(), 0)
        self.phone_b_l.absorb_list([q1])                     # the history arrives: now complete, but not covered
        self.assertEqual(self.phone_b_l.check_waiting(True), [])
        self.assertEqual(self.phone_b_l.balance(), 0)

    def test_money_from_an_unchecked_receipt_does_not_count_offline(self):
        """Review 2026-12-11: an unbound payer's second spend of the same money, laundered through the TPM purse."""
        y = SigningKey()
        other = Ledger(self.g, self.other, bindings=self.bindings)
        to_y = other.pay(y.id, 40000)
        Ledger(self.g, y, bindings=self.bindings).accept(to_y, True)       # Y took it online
        again = sign_receipt(self.other, self.net, self.pc.id, 40000, 7)     # the same 400 again, to the purse
        self.payer.absorb_list([again])
        self.assertEqual(self.payer.balance(), 130000)
        self.assertEqual(self.payer.available(), 90000, "the 400 are an offline payment (unchecked): not available")
        with self.assertRaises(Rejected) as e:                              # the honest purse refuses to spend them (14.12.)
            self.pay(self.mac, 120000)
        self.assertEqual(e.exception.reason, "coverage")
        self.assertIn("offline payments, not confirmed yet", str(e.exception))
        q, c = self.forged_next(self.payer, self.mac, 120000)                 # a modified app signs anyway
        with self.assertRaises(Rejected) as e:                              # offline only genesis money counts: 900
            self.mac_l.accept(q, False, c)
        self.assertEqual(e.exception.reason, "coverage")
        self.assertEqual(self.mac_l.balance(), 0)

    def test_malformed_waiting_entries_are_dropped_on_load(self):
        l = Ledger(self.g, self.mac, {"waiting": ["junk", 5, None, {"network": self.net, "amount": 3}]}, bindings=self.bindings)
        self.assertEqual(l.check_waiting(False), [])
        self.assertEqual(l.check_waiting(True), [])

    def test_reload_keeps_history_and_balance(self):
        q1, c1 = self.pay(self.mac, 30000)
        self.mac_l.accept(q1, False, c1)
        q2, c2 = self.pay(self.mac, 20000)
        self.mac_l.accept(q2, False, c2)
        again = Ledger(self.g, self.mac, json.loads(json.dumps(self.mac_l.state())), bindings=self.bindings)
        self.assertEqual(again.balance(), 50000)
        payer = Ledger(self.g, self.pc, json.loads(json.dumps(self.payer.state())), bindings=self.bindings, chip=self.tpm)
        self.assertEqual(payer.balance(), 40000)
        q3, _ = self.pay(self.mac, 40000, payer)
        self.assertEqual(q3["counter"], 43)

    def test_no_chip_access_no_payment(self):
        payer = Ledger(self.g, self.pc, self.payer.state(), bindings=self.bindings, chip=None)
        with self.assertRaises(Rejected) as e:
            payer.pay(self.mac.id, 100)
        self.assertEqual(e.exception.reason, "chip")


class RealTpmFixture(unittest.TestCase):
    def test_copied_verifier_accepts_the_real_pc_tpm_proof(self):
        """The 18:55 live run on the PC's Intel PTT: its proof is valid for its text only."""
        d = json.load(open(FIXTURE))
        akpub, cpub = base64.b64decode(d["ak_public"]), base64.b64decode(d["counter_public"])
        v, text = d["proof_a"]["value"], d["proof_a"]["text"]
        tp.verify_spend(d["proof_a"], text.encode(), akpub, cpub, v)
        with self.assertRaises(tp.Bad):
            tp.verify_spend(d["proof_a"], text.encode() + b"x", akpub, cpub, v)
        self.assertIn(tp.name_of(akpub).hex(), tp.trusted_aks())


if __name__ == "__main__":
    unittest.main()
