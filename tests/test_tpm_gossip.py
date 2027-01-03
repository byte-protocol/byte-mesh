"""TPM purse bindings by gossip (task 96c3, mesh/tpmchip.Book, docs/TPM-PURSE.md «What travels by gossip»).

Up to 0.76 a binding (account <-> TPM counter) reached a node only inside the build (mesh/roots/tpm_purses.json): a new
network had no checked chip until everything was built again. Now a binding STAMPED by the TPM (value v0-1 spent on the
binding text) is a self-contained record: every node checks it, keeps it per network and passes it on.

1. The record: account signature, stamp of exactly this text and value, AK enrolled; each fault refused.
2. The rule for every node: a newer binding (higher v0) on the same chain replaces the older one only if it carries the
   older one on; another TPM counter, an older or equal v0, a binding that leaves out a receipt the node holds: refused.
3. Double spend through a re-binding: a binding that drops a TPM receipt of the old range (to spend its money again)
   is refused by every node that holds the receipt; after an honest re-binding the TPM gives no number of the old range.
4. Three nodes in the process (A - B - C, real links): the binding known only to A holds on C after gossip, place T:...;
   a forged binding (wrong signature, AK not enrolled) is refused by A and never reaches B or C.
5. bind_purse.py writes the stamped binding into the node's store (data_dir/tpm_bindings.json) with v0 = stamp + 1.

python -I -X utf8 -m unittest discover -s tests -p test_tpm_gossip.py -v
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import network as netmod, places, tpmchip, tpmproof as tp  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, fingerprint  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from test_tpm_purse import FakeTpm  # noqa: E402


def stamped(account, net, tpm, out_before=0, before=(), v0=None):
    """A binding the way bind_purse.py makes it: the TPM spends v0-1 on the binding text (default: its next value)."""
    v0 = tpm.value + 2 if v0 is None else v0
    return tpmchip.make_binding(account, net, tpm.ak_public, tpm.cpub, v0, out_before, list(before), stamp=tpm.proof)


def ak_name(tpm):
    return tp.name_of(tpm.ak_public).hex()


def pc_ek():
    """The PC's EK certificate and its full chain up to Intel (mesh/roots/tpm_aks.json, task fbd3), as DER."""
    import base64
    with open(os.path.join(HERE, "mesh", "roots", "tpm_aks.json"), encoding="utf-8") as f:   # trusted_aks may be patched
        e = next(r for r in json.load(f).values() if "Intel" in r.get("tpm", ""))   # the Notebook's Nuvoton AK sits next to it since 0.129
    return base64.b64decode(e["ek_cert"]), [base64.b64decode(c) for c in e["ek_chain"]]


def chip_doubles(tpm):
    """tools/tpm_helper/tpm_helper.Tpm and the elevated helper task on a FakeTpm (bind_purse.py never sees the PC's chip)."""
    class Tpm:   # on the real chip: AK, counter area, counter value
        def ak(self):
            return 1, tpm.ak_public

        def flush(self, h):
            pass

        def nv_public(self, index):
            return tpm.cpub, tp.name_of(tpm.cpub)

        def read_counter(self, index):
            return tpm.value

        def call(self, *a, **k):
            tpm.value += 1

    class Helper:   # the elevated helper task: spends one counter value on a text
        def __init__(self, index=None):
            pass

        def proof(self, text, value):
            return tpm.proof(text, value)
    return Tpm, Helper


def load_bind_purse():
    spec = importlib.util.spec_from_file_location("bind_purse_96c3", os.path.join(HERE, "tools", "tpm_helper",
                                                                                  "bind_purse.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Record(unittest.TestCase):
    def setUp(self):
        self.acc, self.net, self.tpm = SigningKey(), "net-96c3", FakeTpm(start=100)
        self.trusted = {ak_name(self.tpm): {"tpm": "FakeTpm (test)"}}

    def test_stamped_binding_is_self_contained(self):
        b = stamped(self.acc, self.net, self.tpm)
        self.assertEqual(b["v0"], 102)
        self.assertEqual(self.tpm.value, 101)               # the stamp took value v0-1 of the counter
        r = tpmchip.ready(b, self.trusted, stamped=True)
        self.assertEqual(r["v0"], 102)

    def test_faults_refused(self):
        b = stamped(self.acc, self.net, self.tpm)
        bad = [("signature", dict(b, sig=SigningKey().sign(tpmchip.binding_text(b)))),
               ("no stamp", {k: v for k, v in b.items() if k != "stamp"}),
               ("text changed after the stamp", dict(b, out_before=5)),     # also breaks the account signature
               ("stamp of another value", None),
               ("stamp of another TPM", None)]
        other = stamped(self.acc, self.net, self.tpm)                       # a real stamp, but of value 103
        b2 = dict(b, v0=other["v0"])
        b2["sig"] = self.acc.sign(tpmchip.binding_text(b2))
        bad[3] = ("stamp of another value", dict(b2, stamp=b["stamp"]))
        t2 = FakeTpm(start=100)
        b3 = dict(b, ak_public=t2.ak_public.hex())
        b3["sig"] = self.acc.sign(tpmchip.binding_text(b3))
        bad[4] = ("stamp of another TPM", b3)
        for what, x in bad:
            with self.assertRaises(tpmchip.ChipError, msg=what):
                tpmchip.ready(x, dict(self.trusted, **{ak_name(t2): {}}), stamped=True)
        with self.assertRaises(tpmchip.ChipError, msg="AK not enrolled"):
            tpmchip.ready(b, {}, stamped=True)
        # the bundled file may still carry unstamped bindings (curated, shipped with the code), gossip never
        unst = tpmchip.make_binding(self.acc, self.net, self.tpm.ak_public, self.tpm.cpub, 500, 0, [])
        tpmchip.ready(unst, self.trusted)
        with self.assertRaises(tpmchip.ChipError):
            tpmchip.ready(unst, self.trusted, stamped=True)


class Rule(unittest.TestCase):
    """tpmchip.Book: which binding holds, the same for every node."""

    def setUp(self):
        self.pc, self.other, self.mac = SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("tpm gossip test", [[self.pc.id, 100000], [self.other.id, 50000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm(start=40)
        self.trusted = {ak_name(self.tpm): {"tpm": "FakeTpm (test)"}}

    def book(self, ledger, path=None):
        return tpmchip.Book(self.net, path, ledger.bound.get, lambda a, b: tpmchip.apply_to_ledger(ledger, a, b),
                            lambda a: [q for q in ledger.redeemed.values() if q["from"] == a], self.trusted)

    def test_newer_replaces_older_only_on_the_same_chain(self):
        led = Ledger(self.g, self.mac, bindings={})
        bk = self.book(led)
        b1 = stamped(self.pc, self.net, self.tpm)                           # v0 42
        self.assertTrue(bk.take(b1))
        self.assertEqual(led.bound[self.pc.id]["v0"], 42)
        self.assertFalse(bk.take(b1))                                       # the same again: nothing new, not passed on
        b2 = stamped(self.pc, self.net, self.tpm)                           # v0 43 on the same counter
        self.assertTrue(bk.take(b2))
        self.assertEqual(led.bound[self.pc.id]["v0"], 43)
        self.assertFalse(bk.take(b1))                                       # the older one never comes back
        self.assertIn("not newer", bk.refused[self.pc.id])
        t2 = FakeTpm(start=900)                                             # another enrolled TPM, a higher v0
        bk.trusted = dict(self.trusted, **{ak_name(t2): {}})
        self.assertFalse(bk.take(stamped(self.pc, self.net, t2)))
        self.assertIn("another TPM counter", bk.refused[self.pc.id])
        self.assertEqual(led.bound[self.pc.id]["v0"], 43)
        self.assertFalse(bk.take(dict(stamped(SigningKey(), "other-net", self.tpm))))   # another network: ignored

    def test_newer_must_carry_the_older_on(self):
        led = Ledger(self.g, self.mac, bindings={})
        bk = self.book(led)
        pre = Ledger(self.g, self.pc, bindings={})
        old = pre.pay(self.other.id, 10000)
        self.assertTrue(bk.take(stamped(self.pc, self.net, self.tpm, 10000, [fingerprint(old)])))
        self.assertFalse(bk.take(stamped(self.pc, self.net, self.tpm, 0, [])))             # forgets the old receipt
        self.assertIn("carry the older", bk.refused[self.pc.id])
        self.assertTrue(bk.take(stamped(self.pc, self.net, self.tpm, 10000, [fingerprint(old)])))

    def test_disk_and_place(self):
        folder = tempfile.mkdtemp(prefix="byte-96c3-")
        try:
            path = os.path.join(folder, tpmchip.STORE)
            led = Ledger(self.g, self.mac, bindings={})
            self.assertTrue(self.book(led, path).take(stamped(self.pc, self.net, self.tpm)))
            led2 = Ledger(self.g, self.mac, bindings={})
            bk2 = self.book(led2, path)                                     # a restart: the store holds it again
            self.assertIn(self.pc.id, led2.bound)
            self.assertEqual(len(bk2.records()), 1)
            self.assertEqual(places.tpm_place(led2.bound[self.pc.id], self.trusted), "T:" + ak_name(self.tpm))
            self.assertIsNone(places.tpm_place(led2.bound[self.pc.id], {}))
            self.assertIn(tpmchip.STORE, netmod.BOUND)                      # a new network moves it aside
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class DoubleSpend(unittest.TestCase):
    """Can an old, replaced binding be used to spend the same money twice?"""

    def setUp(self):
        self.pc, self.mac, self.phone_b, self.other = SigningKey(), SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("tpm gossip double spend", [[self.pc.id, 100000], [self.other.id, 50000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm(start=40)
        self.trusted = {ak_name(self.tpm): {"tpm": "FakeTpm (test)"}}
        self.b1 = stamped(self.pc, self.net, self.tpm)                      # v0 42
        r1 = tpmchip.ready(self.b1, self.trusted, stamped=True)
        self.payer = Ledger(self.g, self.pc, bindings={self.pc.id: r1}, chip=self.tpm)
        self.mac_l = Ledger(self.g, self.mac, bindings={self.pc.id: r1})
        self.phone_b_l = Ledger(self.g, self.phone_b, bindings={self.pc.id: tpmchip.ready(self.b1, self.trusted)})

    def book(self, ledger):
        return tpmchip.Book(self.net, None, ledger.bound.get, lambda a, b: tpmchip.apply_to_ledger(ledger, a, b),
                            lambda a: [q for q in ledger.redeemed.values() if q["from"] == a], self.trusted)

    def test_rebinding_that_drops_a_receipt_is_refused(self):
        q = self.payer.pay(self.mac.id, 60000)                              # number 42, TPM-proven, to the laptop offline
        self.assertEqual(q["counter"], 42)
        self.mac_l.accept(q, online=False, context=self.payer.context(q))
        self.assertEqual(self.mac_l.balance(), 60000)
        # the purse holder re-binds and leaves the payment out (out_before 0): the 60000 would be free to spend again
        forged = stamped(self.pc, self.net, self.tpm)                       # v0 44, before = []
        self.assertFalse(self.book(self.mac_l).take(forged))
        self.assertEqual(self.mac_l.bound[self.pc.id]["v0"], 42)            # the laptop keeps the old binding
        # a node that holds the receipt refuses the binding and never passes it on; with the receipt in `before` (the
        # honest re-binding, as bind_purse.py makes it from the node's ledger) it holds
        honest = stamped(self.pc, self.net, self.tpm, 60000, [fingerprint(q)])
        bk = self.book(self.mac_l)
        self.assertIn("leaves out receipt number 42", (bk.take(forged), bk.refused[self.pc.id])[1])
        self.assertTrue(bk.take(honest))
        self.assertEqual(self.mac_l.balance(), 60000)

    def test_after_rebinding_the_old_range_cannot_be_spent_again(self):
        q = self.payer.pay(self.mac.id, 60000)                              # number 42
        self.mac_l.accept(q, online=False, context=self.payer.context(q))
        honest = stamped(self.pc, self.net, self.tpm, 60000, [fingerprint(q)])   # stamp 43, v0 44
        for led in (self.payer, self.phone_b_l):
            tpmchip.apply_to_ledger(led, self.pc.id, tpmchip.ready(honest, self.trusted, stamped=True))
        self.assertEqual(self.payer.counter, 44)
        # the TPM gives no proof for a number of the old range again (42 spent, 43 the stamp)
        with self.assertRaises(tpmchip.ChipError):
            self.tpm.proof(b"the same money again", 42)
        # a receipt that reuses number 42's proof for another recipient: refused by old and new binding alike
        q2 = dict(q, to=self.phone_b.id)
        q2["sig"] = self.pc.sign(__import__("mesh.balance", fromlist=["receipt_text"]).receipt_text(q2))
        for led in (self.phone_b_l, self.mac_l):
            with self.assertRaises(Rejected):
                led.accept(q2, online=False, context=[q])
        # the purse spends the rest honestly under the new binding: the Phone B (new binding) accepts it offline,
        # covered by what the purse still has: 100000 - 60000
        q3 = self.payer.pay(self.phone_b.id, 40000)
        self.assertEqual(q3["counter"], 44)
        self.phone_b_l.accept(q3, online=False, context=self.payer.context(q3))
        self.assertEqual(self.phone_b_l.balance(), 40000)
        with self.assertRaises(Rejected):                                   # and not one unit more
            self.payer.pay(self.phone_b.id, 100)


class ReviewFixes(unittest.TestCase):
    """Faults the independent review of 96c3 found in the first version (each red there, green now)."""

    def setUp(self):
        self.pc, self.mac, self.phone_b, self.other = SigningKey(), SigningKey(), SigningKey(), SigningKey()
        self.g = create_genesis("review 96c3", [[self.pc.id, 100000], [self.other.id, 50000]])
        self.net = self.g["network"]
        self.tpm = FakeTpm(start=40)
        self.trusted = {ak_name(self.tpm): {}}
        self.folder = tempfile.mkdtemp(prefix="byte-96c3-review-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def book(self, led, path=None):
        return tpmchip.Book(self.net, path, led.bound.get, lambda a, b: tpmchip.apply_to_ledger(led, a, b),
                            lambda a: [q for q in led.redeemed.values() if q["from"] == a], self.trusted)

    def test_restart_keeps_the_tpm_receipts_of_a_gossip_binding(self):
        """A node's ledger opened with the bundled bindings only and took the stored one after: the saved TPM receipts
        were dropped as «unknown chip» (payer got its money back, recipient lost it). with_store opens with both."""
        b1 = stamped(self.pc, self.net, self.tpm)
        path = os.path.join(self.folder, tpmchip.STORE)
        mac_l = Ledger(self.g, self.mac, bindings={})
        self.assertTrue(self.book(mac_l, path).take(b1))
        payer = Ledger(self.g, self.pc, bindings={self.pc.id: tpmchip.ready(b1, self.trusted, stamped=True)}, chip=self.tpm)
        q = payer.pay(self.mac.id, 60000)
        mac_l.accept(q, online=False, context=payer.context(q))
        self.assertEqual(mac_l.balance(), 60000)
        mac2 = Ledger(self.g, self.mac, mac_l.state(),
                      bindings=tpmchip.with_store(self.net, self.folder, {}, self.trusted))   # what node._load_ledger does
        self.assertEqual(mac2.balance(), 60000)
        self.assertIn(f"{self.pc.id}:42", mac2.redeemed)
        self.assertEqual(mac2._spent(self.pc.id), 60000)

    def test_rebinding_cannot_lower_what_was_spent(self):
        pre = Ledger(self.g, self.pc, bindings={})
        old = pre.pay(self.other.id, 30000)                                  # before the binding; the laptop never hears it
        b1 = stamped(self.pc, self.net, self.tpm, 30000, [fingerprint(old)])
        payer = Ledger(self.g, self.pc, pre.state(), bindings={self.pc.id: tpmchip.ready(b1, self.trusted, stamped=True)},
                       chip=self.tpm)
        mac_l = Ledger(self.g, self.mac, bindings={})
        bk = self.book(mac_l)
        self.assertTrue(bk.take(b1))
        q = payer.pay(self.mac.id, 60000)
        mac_l.accept(q, online=False, context=payer.context(q))
        self.assertEqual(mac_l._spent(self.pc.id), 90000)
        low = stamped(self.pc, self.net, self.tpm, 60000, [fingerprint(old), fingerprint(q)])   # 60000 instead of 90000
        self.assertFalse(bk.take(low))
        self.assertIn("counts less spent", bk.refused[self.pc.id])
        self.assertEqual(mac_l._spent(self.pc.id), 90000)
        self.assertTrue(bk.take(stamped(self.pc, self.net, self.tpm, 90000, [fingerprint(old), fingerprint(q)])))
        self.assertEqual(mac_l._spent(self.pc.id), 90000)

    def test_bind_purse_ledger_sees_the_own_tpm_receipts(self):
        """bind_purse.py opened the node's ledger with bindings={}: the purse's own TPM receipts were dropped and a
        re-binding left them out. It now opens with with_store (bundled + the node's store)."""
        b1 = stamped(self.pc, self.net, self.tpm)
        payer = Ledger(self.g, self.pc, bindings={self.pc.id: tpmchip.ready(b1, self.trusted, stamped=True)}, chip=self.tpm)
        payer.pay(self.mac.id, 60000)
        with open(os.path.join(self.folder, tpmchip.STORE), "w", encoding="utf-8") as f:
            json.dump({"recs": [b1]}, f)
        led = Ledger(self.g, self.pc, payer.state(), bindings=tpmchip.with_store(self.net, self.folder, {}, self.trusted))
        mine = [q for q in led.redeemed.values() if q["from"] == self.pc.id]
        self.assertEqual([q["counter"] for q in mine], [42])

    def test_old_range_tpm_receipt_after_rebinding_at_a_new_node(self):
        """Below v0 Ledger._check_format took only receipts WITHOUT a chip from `before`: after an honest re-binding a
        node that did not hold a TPM receipt of the old range refused it (the recipient's money was invisible there).
        Now a receipt in `before` with a chip passes when its proof holds on the binding's counter; a forged one not."""
        b1 = stamped(self.pc, self.net, self.tpm)
        payer = Ledger(self.g, self.pc, bindings={self.pc.id: tpmchip.ready(b1, self.trusted, stamped=True)}, chip=self.tpm)
        q = payer.pay(self.mac.id, 60000)
        honest = stamped(self.pc, self.net, self.tpm, 60000, [fingerprint(q)])
        phone_b_l = Ledger(self.g, self.phone_b, bindings={})
        self.assertTrue(self.book(phone_b_l).take(honest))
        phone_b_l._check_format(q)
        bad = dict(q, chip={"kind": "tpm", "proof": q["chip"]["proof"]}, amount=q["amount"] + 100)   # proof of another text
        from mesh.balance import receipt_text
        bad["sig"] = self.pc.sign(receipt_text(bad))
        with self.assertRaises(Rejected):
            phone_b_l._check_format(bad)


class AkRecord(unittest.TestCase):
    """The AK record that travels inside a binding: AK public area + EK certificate + EK chain (tpmproof.check_ak_record)."""

    def setUp(self):
        import base64
        fx = json.load(open(os.path.join(HERE, "tests", "fixtures", "pc-tpm-live-2026-12-11.json"), encoding="utf-8"))
        self.ak, self.ek = base64.b64decode(fx["ak_public"]), base64.b64decode(fx["ek_cert"])

    def test_real_pc_record_checks_and_is_enrolled_only_by_the_list(self):
        r = tp.ak_record(self.ak, self.ek, tpm="Intel PTT")
        c = tp.check_ak_record(r)                                # the bundled list (mesh/roots/tpm_aks.json)
        self.assertTrue(c["ok"] and c["enrolled"], c)
        self.assertEqual(c["name"], tp.name_of(self.ak).hex())
        c = tp.check_ak_record(r, trusted={})                    # the same record where the AK is not enrolled
        self.assertTrue(c["ok"])
        self.assertFalse(c["enrolled"])                          # the record cannot enroll its AK by itself
        self.assertEqual(tpmchip.bundled_ak_record(self.ak)["ek_cert"], r["ek_cert"])   # bind_purse.py puts it in

    def test_pc_record_reaches_intels_root(self):
        ek, chain = pc_ek()
        self.assertEqual(ek, self.ek)
        self.assertEqual(len(chain), 5)                          # PTT 01SVN, Kernel CA, ROM CA, P_ADL Issuing, ODCA CA2
        r = tpmchip.bundled_ak_record(self.ak)
        c = tpmchip.check_ak(r, tp.name_of(self.ak).hex())       # what every node runs on a binding's record
        self.assertTrue(c["ok"] and c["enrolled"] and c["ek_issuer_root"], c)
        roots = tp.load_ek_roots()                               # Intel OnDie CA Root + Nuvoton (mesh/roots/tpm_ek_roots.pem)
        self.assertEqual(sum(1 for x in roots if b"OnDie CA Root" in x), 1)
        for drop in range(5):                                    # any missing link: refused
            short = dict(r, ek_chain=r["ek_chain"][:drop] + r["ek_chain"][drop + 1:])
            with self.assertRaises(tpmchip.ChipError):
                tpmchip.check_ak(short, tp.name_of(self.ak).hex())
        with self.assertRaises(tpmchip.ChipError):               # the EK certificate alone: no maker root
            tpmchip.check_ak(tp.ak_record(self.ak, self.ek), tp.name_of(self.ak).hex())
        with self.assertRaises(tpmchip.ChipError):               # a valid chain, but no root bundled
            tpmchip.check_ak(r, tp.name_of(self.ak).hex(), roots=[])

    def test_broken_records_refused(self):
        r = tp.ak_record(self.ak, self.ek)
        ek = bytearray(self.ek)
        ek[-5] ^= 1
        for what, x in (("EK certificate not DER", dict(r, ek_cert="AAAA")),
                        ("AK area of no restricted key", dict(r, ak_public="00" * 10)),
                        ("chain link not signed by the next", dict(r, ek_chain=[r["ek_cert"]]))):
            self.assertFalse(tp.check_ak_record(x)["ok"], what)

    def test_chain_to_a_maker_root(self):
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

        def cert(subject, issuer, pub, key):
            return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
                    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(pub)
                    .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9))
                    .sign(key, hashes.SHA384()).public_bytes(serialization.Encoding.DER))
        root_k, mid_k, ek_k = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1()),             rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = cert("Maker Root", "Maker Root", root_k.public_key(), root_k)
        mid = cert("Maker PTT", "Maker Root", mid_k.public_key(), root_k)
        ek = cert("EK", "Maker PTT", ek_k.public_key(), mid_k)
        r = tp.ak_record(self.ak, ek, [mid])
        c = tp.check_ak_record(r, trusted={}, roots=[root])
        self.assertTrue(c["ok"] and c["ek_issuer_root"], c)
        self.assertFalse(c["enrolled"])
        other = cert("Other Root", "Other Root", ek_k.public_key(), ek_k)
        self.assertFalse(tp.check_ak_record(r, trusted={}, roots=[other])["ek_issuer_root"])
        self.assertFalse(tp.check_ak_record(tp.ak_record(self.ak, ek, [root]), trusted={})["ok"])   # mid missing

    def test_binding_with_a_wrong_ak_record_is_refused(self):
        tpm, acc = FakeTpm(start=10), SigningKey()
        trusted = {ak_name(tpm): {}, tp.name_of(self.ak).hex(): {}}
        led = Ledger(create_genesis("ak rec", [[acc.id, 100]]), SigningKey(), bindings={})
        bk = tpmchip.Book(led.network, None, led.bound.get, lambda a, b: tpmchip.apply_to_ledger(led, a, b),
                          trusted=trusted)
        b = stamped(acc, led.network, tpm)
        self.assertFalse(bk.take(dict(b, ak=tp.ak_record(self.ak, self.ek))))   # the PC's real AK record, other AK
        self.assertIn("another AK", bk.refused[acc.id])
        self.assertFalse(bk.take(dict(b, ak={"ak_public": tpm.ak_public.hex(), "ek_cert": "AAAA"})))
        self.assertFalse(bk.take(dict(b, ak=tp.ak_record(tpm.ak_public, self.ek))))  # EK without its chain to Intel
        self.assertIn("maker root", bk.refused[acc.id])
        ek, chain = pc_ek()
        self.assertTrue(bk.take(dict(b, ak=tp.ak_record(tpm.ak_public, ek, chain))))   # own AK, full chain: travels


# ---------- three nodes in the process ----------

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.2):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


class Gossip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tpm = FakeTpm(start=700)
        cls.trusted = {ak_name(cls.tpm): {"tpm": "FakeTpm (test)"}}
        cls.patch = mock.patch.object(tp, "trusted_aks", lambda *a, **k: cls.trusted)
        cls.patch.start()
        cls.folder = tempfile.mkdtemp(prefix="byte-96c3-nodes-")
        cls.nodes = []

    @classmethod
    def tearDownClass(cls):
        for x in cls.nodes:
            x.running = False
            x.nearby.on = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.3)
        cls.patch.stop()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def node(self, name, listen=(), connect=()):
        c = {"name": name, "data_dir": os.path.join(self.folder, name), "join_key": "96" * 32, "token": "t",
             "pause_relay": False, "markup": 0, "app_port": free_port(), "settings": {"profile": "cheapest"},
             "contacts_only": False, "privacy": {"relays": 0}, "nearby": {"allowed": ["wifi", "lan"], "on": False},
             "listen": [{"host": "127.0.0.1", "port": p, "kind": "lan"} for p in listen],
             "connect": [{"host": "127.0.0.1", "port": p, "kind": "lan"} for p in connect]}
        os.makedirs(c["data_dir"], exist_ok=True)
        with open(os.path.join(c["data_dir"], "hotspot.json"), "w", encoding="utf-8") as f:   # never touch the PC hotspot
            json.dump({"enabled": False, "share": False}, f)
        p = os.path.join(self.folder, name + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(c, f)
        n = Node(p)
        self.nodes.append(n)
        return n

    def test_binding_known_to_one_node_holds_everywhere_forgeries_stay_put(self):
        purse = SigningKey()                                  # the PC's account (not one of the three nodes)
        net = netmod.load_main()["network"]
        b = stamped(purse, net, self.tpm)
        ek, chain = pc_ek()   # the AK record travels inside the binding (AK area + the PC's EK certificate + Intel chain)
        b["ak"] = tp.ak_record(self.tpm.ak_public, ek, chain, tpm="FakeTpm")
        pab, pbc = free_port(), free_port()
        # only A knows the binding: bind_purse.py wrote it into A's store while A was stopped
        os.makedirs(os.path.join(self.folder, "A"), exist_ok=True)
        with open(os.path.join(self.folder, "A", netmod.MARKER), "w", encoding="utf-8") as f:   # A's data of this network
            json.dump({"network": net}, f)
        with open(os.path.join(self.folder, "A", tpmchip.STORE), "w", encoding="utf-8") as f:
            json.dump({"recs": [b]}, f)
        a = self.node("A", listen=[pab])
        bn = self.node("B", connect=[pab], listen=[pbc])
        c = self.node("C", connect=[pbc])
        self.assertEqual(a.ledger.network, net)
        place = "T:" + ak_name(self.tpm)
        self.assertEqual(a.rounds.place_of(purse.id), place)
        self.assertIsNone(c.rounds.place_of(purse.id))
        for n in (a, bn, c):
            n.online = True
            n.start()
        self.assertTrue(wait(lambda: c.rounds.place_of(purse.id) == place), "C never took the binding")
        self.assertEqual(bn.rounds.place_of(purse.id), place)
        self.assertEqual(c.ledger.bound[purse.id]["v0"], b["v0"])
        self.assertEqual(c.place_state()["kind"], None)       # C's own account has no place: only the purse's
        with open(os.path.join(c.data_dir, tpmchip.STORE), encoding="utf-8") as f:
            kept = json.load(f)["recs"][0]
        self.assertEqual(kept["sig"], b["sig"])                         # kept on disk for the next start
        self.assertEqual(kept["ak"]["ek_cert"], b["ak"]["ek_cert"])     # with the AK record (EK certificate)
        self.assertTrue(tp.check_ak_record(kept["ak"])["ek_issuer_root"])   # C checked the EK up to Intel itself

        # forgeries handed to A as if from a neighbour: refused there and never passed on
        link_ab = next(iter(a.links.values()))
        evil, other_tpm = SigningKey(), FakeTpm(start=5)
        wrong_sig = stamped(evil, net, self.tpm)
        wrong_sig["sig"] = SigningKey().sign(tpmchip.binding_text(wrong_sig))
        not_enrolled = stamped(SigningKey(), net, other_tpm)
        sent = []
        orig = {n.name: n._tpm_bind_msg for n in (bn, c)}
        for n in (bn, c):
            n._tpm_bind_msg = (lambda n: lambda l, h: (sent.append((n.name, h)), orig[n.name](l, h)))(n)
        a._tpm_bind_msg(link_ab, {"recs": [wrong_sig, not_enrolled]})
        time.sleep(1.5)
        self.assertNotIn(evil.id, a.ledger.bound)
        self.assertNotIn(not_enrolled["account"], a.ledger.bound)
        self.assertIn("signed", a.tpm_book().refused[evil.id])
        self.assertIn("enrolled", a.tpm_book().refused[not_enrolled["account"]])
        self.assertEqual(sent, [])                                       # nothing went on to B or C
        for n in (bn, c):
            self.assertNotIn(evil.id, n.ledger.bound)

        # a newer honest binding of the same purse, made at C: reaches A through B
        b2 = stamped(purse, net, self.tpm)
        self.assertTrue(c.tpm_book().take(b2))
        for x in list(c.links.values()):
            x.send({"type": "tpm_bind", "recs": [b2]})
        self.assertTrue(wait(lambda: a.ledger.bound[purse.id]["v0"] == b2["v0"]), "A kept the older binding")
        self.assertIn("B", [n for n, _ in sent])                        # the watch on B sees real gossip

    def test_bind_purse_into_a_stopped_node_reaches_two_more_nodes(self):
        """bind_purse.py on the purse node's own data dir (node stopped), the node starts: Q and R hold the binding, the
        purse has place T:<AK> everywhere; no build and no bundled file involved."""
        net = netmod.load_main()["network"]
        pab, pbc = free_port(), free_port()
        folder = os.path.join(self.folder, "P")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, netmod.MARKER), "w", encoding="utf-8") as f:
            json.dump({"network": net}, f)
        first = self.node("P", listen=[pab])                    # made once (keys.json), never started: the stopped node
        purse = first.account
        self.nodes.remove(first)
        bp = load_bind_purse()
        Tpm, Helper = chip_doubles(self.tpm)
        ek, chain = pc_ek()
        rec = tp.ak_record(self.tpm.ak_public, ek, chain, tpm="FakeTpm")
        out, bundle = io.StringIO(), os.path.join(self.folder, "never-built-tpm_purses.json")
        with mock.patch.object(bp, "running_nodes", lambda: []), mock.patch.object(bp.tpm_helper, "Tpm", Tpm), \
                mock.patch.object(bp.tpmchip, "HelperChip", Helper), \
                mock.patch.object(bp.tpmchip, "bundled_ak_record", lambda akpub, trusted=None: rec), \
                mock.patch.object(sys, "argv", ["bind_purse.py", "--data", folder, "--out", bundle]), \
                contextlib.redirect_stdout(out):
            bp.main()                                            # the node's store, and the file a later build would take
        self.assertIn(tpmchip.STORE, out.getvalue())
        with open(os.path.join(folder, tpmchip.STORE), encoding="utf-8") as f:
            (b,) = json.load(f)["recs"]
        self.assertEqual((b["account"], b["network"]), (purse.id, net))
        self.assertNotIn(purse.id, tpmchip.load_bindings(net))   # the bundled file of this build does not know it
        p = self.node("P", listen=[pab])                         # the purse node starts again
        q = self.node("Q", connect=[pab], listen=[pbc])
        r = self.node("R", connect=[pbc])
        place = "T:" + ak_name(self.tpm)
        self.assertEqual(p.rounds.place_of(purse.id), place)
        self.assertIsNone(r.rounds.place_of(purse.id))
        for n in (p, q, r):
            n.online = True
            n.start()
        self.assertTrue(wait(lambda: r.rounds.place_of(purse.id) == place), "R never took the binding")
        self.assertEqual(q.rounds.place_of(purse.id), place)
        for n in (q, r):
            self.assertEqual(n.ledger.bound[purse.id]["v0"], b["v0"])
            with open(os.path.join(n.data_dir, tpmchip.STORE), encoding="utf-8") as f:
                kept = json.load(f)["recs"][0]
            self.assertEqual(kept["stamp"], b["stamp"])
            self.assertTrue(tpmchip.check_ak(kept["ak"], ak_name(self.tpm), self.trusted)["ek_issuer_root"])


class BindPurse(unittest.TestCase):
    """tools/tpm_helper/bind_purse.py: stamped binding into the node's store (gossip) and the bundled file."""

    def test_writes_stamped_binding_into_the_store(self):
        m = load_bind_purse()
        tpm = FakeTpm(start=777)
        trusted = {ak_name(tpm): {}}
        Tpm, Helper = chip_doubles(tpm)

        acc = SigningKey()
        g = create_genesis("bind purse test", [[acc.id, 1000]])
        folder = tempfile.mkdtemp(prefix="byte-96c3-bind-")
        try:
            from mesh import keystore
            with open(os.path.join(folder, "keys.json"), "w") as f:   # read through keystore.decode (patched below)
                json.dump({}, f)
            with open(os.path.join(folder, "genesis.json"), "w") as f:
                json.dump(g, f)
            out = os.path.join(folder, "roots.json")
            argv = ["bind_purse.py", "--data", folder, "--out", out]
            with mock.patch.object(m, "running_nodes", lambda: []), \
                    mock.patch.object(m.tpm_helper, "Tpm", Tpm), \
                    mock.patch.object(m.tpmchip, "HelperChip", Helper), \
                    mock.patch.object(keystore, "decode", lambda d: ({"account": acc}, "plain")), \
                    mock.patch.object(tp, "trusted_aks", lambda *a, **k: trusted), \
                    mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                m.main()
            with open(os.path.join(folder, tpmchip.STORE), encoding="utf-8") as f:
                recs = json.load(f)["recs"]
            self.assertEqual(len(recs), 1)
            b = recs[0]
            self.assertEqual(b["v0"], 779)                   # value 778 went to the stamp
            self.assertEqual(tpm.value, 778)
            tpmchip.ready(b, trusted, stamped=True)
            with open(out, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["purses"][0]["stamp"], b["stamp"])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
