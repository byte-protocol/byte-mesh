"""Open security tasks of the ledger, each pinned by a test (task 0ffc, 14.12.2026; byte docs/AUDIT-SCOPE.md §4,
SECURITY_REVIEW.md F17-F19). F17 and F18 are fixed, F19 stays a recorded residual risk:

- G1 (F17) LIST_MAX wall, FIXED 14.12. (tasks ec13/8d98): the list goes out in pages of LIST_MAX (`Ledger.pages`, `node._new_link`);
  one message above LIST_MAX is still refused. Before: a node sent its WHOLE list on connect, the receiver
  refuses any list longer than 4096 entirely (`balance.absorb_list` -> «list too long»). From the 4097th receipt in the
  network, honest nodes stop reconciling at all. Test is an expected failure: it asserts the wanted behaviour (the
  honest entries are taken), and fails today. When it passes, unittest reports «unexpected success»: remove the marker.
- G2 (F18) Witnesses on one hotspot, FIXED 15.12. (task 096e): witnesses count per network attachment (`node._net_tag`,
  the relays' rule), own devices each on its own. Before: «online» = fresh signed heads from K distinct node ids, three
  devices of one attacker on the same hotspot were three ids and made the victim «online».
- G3 (F19) Leaked chip key: the TPM purse makes offline double spending impossible only while the AK key stays inside
  the TPM. With the AK key in software (leaked, or the helper compromised) one number is proven twice and two offline
  recipients both accept. Coverage still bounds it to the payer's real balance (no money from nothing, unlike the Rust
  account vault, byte `tests/stress_test.rs` R1). This is a residual risk, recorded as such: the test asserts what
  happens today and must keep passing until the design changes (per-chip revocation, two chips, or online-only above a sum).

python -I -X utf8 -m unittest discover -s tests -p test_security_gaps.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, tpmchip, tpmproof as tp, witness  # noqa: E402
from mesh.balance import Ledger, create_genesis, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh import units  # noqa: E402
from tests.test_tpm_purse import FakeTpm  # noqa: E402



def setUpModule():
    units.configure(units.DECIMALS_OLD, units.SUPPLY_LEGACY)   # the blocks here carry no tag: legacy unit (task 44bc)


def tearDownModule():
    units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)


class G1ListMaxWall(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("list max", [[self.a.id, 1_000_000]])
        self.net = self.g["network"]
        # smallest receipt each (1 BYTE = units.MIN_RECEIPT units since 0.37), 4097 of them
        self.entries = [sign_receipt(self.a, self.net, self.b.id, units.MIN_RECEIPT, n) for n in range(balance.LIST_MAX + 1)]

    def test_one_message_above_list_max_is_still_refused(self):
        """One message holds at most LIST_MAX entries (a flood guard); the sender pages instead (fixed 14.12., task ec13/8d98)."""
        c = Ledger(self.g, self.c)
        r = c.absorb_list(self.entries)
        self.assertEqual(r.get("rejected"), "list too long")
        self.assertEqual(r["new"], 0)
        self.assertEqual(Ledger(self.g, self.c).absorb_list(self.entries[:balance.LIST_MAX])["new"], balance.LIST_MAX)

    def test_fixed_a_long_honest_list_reconciles_in_pages(self):
        """FIXED (was the expected failure F17): the sender sends `Ledger.pages()` (node._new_link), the receiver takes
        page by page; no honest list is lost any more."""
        a = Ledger(self.g, self.a)
        for _ in range(balance.LIST_MAX + 1):
            a.pay(self.b.id, units.MIN_RECEIPT)
        c = Ledger(self.g, self.c)
        pages = a.pages()
        self.assertEqual([len(p) for p in pages], [balance.LIST_MAX, 1])
        for p in pages:
            c.absorb_list(p)
        self.assertEqual(c.balance(self.b.id), (balance.LIST_MAX + 1) * units.MIN_RECEIPT)


class G2WitnessesOnOneHotspot(unittest.TestCase):
    def setUp(self):
        self.k = SigningKey()
        self.g = create_genesis("witness", [[self.k.id, 100]])
        self.net = self.g["network"]
        self.ledger = Ledger(self.g, self.k)
        self.attacker = [SigningKey() for _ in range(3)]

    def heads(self, t=1_000_000):
        return [(witness.make_head(a, self.net, self.ledger, t), a.id) for a in self.attacker]

    def test_three_ids_without_attachment_still_count_three(self):
        """Links without an address (Bluetooth, sound, a call) carry no tag: they count per node, like for the relays."""
        w = witness.Witnesses(self.net, k=3)
        for h, i in self.heads():
            self.assertTrue(w.take(h, i, now=1_000_000))
        self.assertTrue(w.online(now=1_000_000))

    def test_fixed_witnesses_behind_one_attachment_count_once(self):
        """F18, fixed 15.12.2026 (task 096e): K witnesses must come from K different network attachments (node._net_tag),
        the way relays do; three devices on one hotspot are ONE witness."""
        w = witness.Witnesses(self.net, k=3)
        for h, i in self.heads():
            w.take(h, i, now=1_000_000, tag="n:hotspot")
        self.assertFalse(w.online(now=1_000_000))
        self.assertEqual(w.count(now=1_000_000), 1)
        self.assertEqual(w.state(now=1_000_000)["nodes"], 3)
        # two more on other attachments: three distinct attachments = online
        more = [SigningKey(), SigningKey()]
        for n, a in enumerate(more):
            w.take(witness.make_head(a, self.net, self.ledger, 1_000_000), a.id, now=1_000_000, tag=f"p:{n}")
        self.assertTrue(w.online(now=1_000_000))


class G3LeakedChipKey(unittest.TestCase):
    def setUp(self):
        self.pc, self.mac, self.phone_b = SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("leaked ak", [[self.pc.id, 1000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm()
        trusted = {tp.name_of(self.tpm.ak_public).hex(): {"tpm": "FakeTpm (test)"}}
        b = tpmchip.make_binding(self.pc, self.net, self.tpm.ak_public, self.tpm.cpub, 41, 0, [])
        self.bindings = {self.pc.id: tpmchip.ready(b, trusted)}
        self.payer = Ledger(self.g, self.pc, bindings=self.bindings, chip=self.tpm)
        self.mac_l = Ledger(self.g, self.mac, bindings=self.bindings)
        self.phone_b_l = Ledger(self.g, self.phone_b, bindings=self.bindings)

    def leaked_proof(self, to, amount, number):
        """The attacker holds the AK key (FakeTpm.attest signs any value): a proof for a number the TPM already used."""
        q = {"network": self.net, "from": self.pc.id, "to": to.id, "amount": amount, "counter": number, "reference": "",
             "chip": {"kind": "tpm"}}
        q["chip"] = {"kind": "tpm", "proof": tp.proof_hex(self.tpm.attest(receipt_text(q), number))}
        q["sig"] = self.pc.sign(receipt_text(q))
        return q

    def test_residual_risk_leaked_ak_spends_the_same_number_twice_offline(self):
        q1 = self.payer.pay(self.mac.id, 800)                      # honest: the TPM moved to 41
        self.mac_l.accept(q1, online=False, context=self.payer.context(q1))
        self.assertEqual(self.mac_l.balance(), 800)
        with self.assertRaises(tpmchip.ChipError):                 # the real TPM refuses number 41 again
            self.tpm.proof(tpmchip.signed_text(dict(q1, to=self.phone_b.id)), 41)
        q2 = self.leaked_proof(self.phone_b, 800, 41)                 # software with the leaked AK key does not
        self.phone_b_l.accept(q2, online=False, context=[])           # the Phone B never saw q1: accepted offline
        self.assertEqual(self.phone_b_l.balance(), 800, "double spend offline despite the chip: the chip IS the AK key")
        # bounded by coverage: a receipt above the payer's real balance is still refused (no money from nothing)
        q3 = self.leaked_proof(self.phone_b, 5000, 42)
        with self.assertRaises(balance.Rejected):
            Ledger(self.g, self.phone_b, bindings=self.bindings).accept(q3, online=False, context=[])
        # once the lists meet, the two versions of number 41 are a fraud proof (mesh/fraud.py): caught afterwards
        r = self.mac_l.absorb_list([q2])
        self.assertEqual(r["conflicts"], 1)
        self.assertIn(self.pc.id, self.mac_l.blocked)


if __name__ == "__main__":
    unittest.main()
