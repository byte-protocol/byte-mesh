"""Secure element with a maker's chain -> one place per chip (mesh/attest_se.py, task c5a4, prototype).

Synthetic chains in the shape of Microchip Trust&GO (own root CA -> signer CA -> device certificate, P-256), no chip
needed; the device key stands in for the ATECC608's slot 0:
- a chip that signs this account's challenge: own place S:<sha256 of the chip key>, the Book hands the chip key to the
  rounds, the chip's per-round signatures (raw r||s wrapped in DER) verify with attest.verify_chip;
- two accounts bound to the same chip share one place;
- wrong challenge (another account), chain to a foreign root, signer CA posing as the chip, a chain without the signer,
  a tampered record: refused; Android records are untouched by the dispatch; the bundled Microchip root loads.

python -I -X utf8 -m unittest discover -s tests -p test_attest_se.py
"""
import base64
import datetime
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from mesh import attest, attest_se  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

NET = "net-se-test"
NOW = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def _name(cn, org="Test Maker Inc"):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer_key, serial, ca):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub).serial_number(serial)
         .not_valid_before(NOW).not_valid_after(NOW + datetime.timedelta(days=365 * 28)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    else:
        b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    return b.sign(signer_key, hashes.SHA256())


def make_maker():
    """(root cert, root key, signer cert, signer key): a maker's root and one production-lot signer CA."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert(_name("Test Root CA 002"), _name("Test Root CA 002"), root_key.public_key(), root_key, 1, True)
    signer_key = ec.generate_private_key(ec.SECP256R1())
    signer = _cert(_name("Test Signer 1234"), root.subject, signer_key.public_key(), root_key, 2, True)
    return root, root_key, signer, signer_key


def make_chip(signer, signer_key, serial=3):
    """(device cert, device key): one chip of the lot; the key never leaves the chip (here: the test)."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _cert(_name("sn0123ABCD"), signer.subject, key.public_key(), signer_key, serial, False)
    return cert, key


def chip_sign_raw(key, text: bytes) -> bytes:
    """What an ATECC608 returns: r||s over sha256(text) (atcab_sign signs the digest)."""
    der = key.sign(text, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def b64(*certs):
    return [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in certs]


def record(account, device, key, signer, network=NET, challenge_account=None, t=1000):
    ch = attest.challenge(network, challenge_account or account.id)
    sig = base64.b64encode(attest_se.raw_to_der(chip_sign_raw(key, ch))).decode()
    return attest_se.sign_record(account, network, b64(device, signer), sig, t)


class AttestSE(unittest.TestCase):
    def setUp(self):
        self.root, self.root_key, self.signer, self.signer_key = make_maker()
        self.roots = [self.root]
        self.device, self.key = make_chip(self.signer, self.signer_key)
        self.acc = SigningKey()

    def test_chip_that_signs_the_challenge_is_its_own_place(self):
        r = record(self.acc, self.device, self.key, self.signer)
        c = attest.check_record(r, NET, se_roots=self.roots)   # through the dispatch of attest.check_record
        self.assertTrue(c["ok"], c)
        self.assertTrue(c["own_place"], c)
        self.assertEqual(c["kind"], "se")
        spki = self.device.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(c["place"], "S:" + hashlib.sha256(spki).hexdigest()[:32])
        self.assertEqual(c["spki"], spki.hex())
        self.assertIn("Test Maker Inc", c["why"])

    def test_book_gives_place_and_chip_key_and_the_rounds_verify_the_chip(self):
        book = attest.Book(NET, None, se_roots=self.roots)
        r = record(self.acc, self.device, self.key, self.signer)
        self.assertTrue(book.take(r))
        self.assertTrue(book.place_of(self.acc.id).startswith("S:"))
        key = book.chip_key(self.acc.id)
        self.assertEqual(key, r and attest.check_record(r, NET, se_roots=self.roots)["spki"])
        st = book.state(self.acc.id)
        self.assertEqual((st["kind"], st["own_place"]), ("se", True))
        # the beacon of a round: the chip signs commit and reveal texts (raw r||s -> DER), mesh/rounds.py checks them
        text = b"BYTE-commit|anything the round says"
        sig = base64.b64encode(attest_se.raw_to_der(chip_sign_raw(self.key, text))).decode()
        self.assertTrue(attest.verify_chip(key, text, sig))
        self.assertFalse(attest.verify_chip(key, text + b"x", sig))
        other_key = ec.generate_private_key(ec.SECP256R1())
        sig2 = base64.b64encode(attest_se.raw_to_der(chip_sign_raw(other_key, text))).decode()
        self.assertFalse(attest.verify_chip(key, text, sig2))

    def test_two_accounts_on_one_chip_share_the_place(self):
        a, b = SigningKey(), SigningKey()
        ca = attest_se.check_record(record(a, self.device, self.key, self.signer), NET, self.roots)
        cb = attest_se.check_record(record(b, self.device, self.key, self.signer), NET, self.roots)
        self.assertTrue(ca["ok"] and cb["ok"])
        self.assertEqual(ca["place"], cb["place"])
        # a second chip of the same lot is another place
        dev2, key2 = make_chip(self.signer, self.signer_key, serial=4)
        c2 = attest_se.check_record(record(a, dev2, key2, self.signer), NET, self.roots)
        self.assertTrue(c2["ok"])
        self.assertNotEqual(c2["place"], ca["place"])

    def test_wrong_challenge_is_refused(self):
        other = SigningKey()
        r = record(self.acc, self.device, self.key, self.signer, challenge_account=other.id)
        c = attest_se.check_record(r, NET, self.roots)
        self.assertFalse(c["ok"])
        self.assertIn("chip signature", c["why"])
        # same chain, other network
        c = attest_se.check_record(record(self.acc, self.device, self.key, self.signer), "other-net", self.roots)
        self.assertFalse(c["ok"])

    def test_foreign_root_and_bad_chains_are_refused(self):
        r = record(self.acc, self.device, self.key, self.signer)
        foreign, *_ = make_maker()
        c = attest_se.check_record(r, NET, [foreign])
        self.assertFalse(c["ok"])
        self.assertIn("root", c["why"])
        # the signer CA posing as the chip (nobody holds its key, but the form must refuse it anyway)
        ch = attest.challenge(NET, self.acc.id)
        sig = base64.b64encode(attest_se.raw_to_der(chip_sign_raw(self.signer_key, ch))).decode()
        r2 = attest_se.sign_record(self.acc, NET, b64(self.signer, self.root), sig, 1000)
        c = attest_se.check_record(r2, NET, self.roots)
        self.assertFalse(c["ok"])
        self.assertIn("CA", c["why"])
        # device alone (no signer): bad form
        r3 = attest_se.sign_record(self.acc, NET, b64(self.device), sig, 1000)
        self.assertFalse(attest_se.check_record(r3, NET, self.roots)["ok"])
        # device signed by a key nobody certified
        stray_key = ec.generate_private_key(ec.SECP256R1())
        stray = _cert(_name("Stray CA"), self.root.subject, stray_key.public_key(), stray_key, 9, True)
        dev, key = make_chip(stray, stray_key)
        self.assertFalse(attest_se.check_record(record(self.acc, dev, key, stray), NET, self.roots)["ok"])

    def test_tampered_record_is_refused(self):
        r = record(self.acc, self.device, self.key, self.signer)
        bad = dict(r, t=r["t"] + 1)
        self.assertEqual(attest_se.check_record(bad, NET, self.roots)["why"], "record: bad signature")
        bad = dict(r, chain=list(reversed(r["chain"])))
        self.assertEqual(attest_se.check_record(bad, NET, self.roots)["why"], "record: chain hash")
        bad = dict(r, chip_sig="AAAA")
        self.assertFalse(attest_se.check_record(bad, NET, self.roots)["ok"])
        bad = dict(r, kind="android")
        self.assertFalse(attest.check_record(bad, NET, roots=self.roots)["ok"])

    def test_android_records_untouched_and_the_microchip_root_loads(self):
        self.assertEqual(attest.check_record({"kind": "android"}, NET)["why"], "record: bad form")
        roots = attest_se.load_roots()
        self.assertEqual(len(roots), 1)
        self.assertIn("Crypto Authentication Root CA 002", roots[0].subject.rfc4514_string())
        self.assertIn("Microchip", roots[0].subject.rfc4514_string())
        self.assertEqual(roots[0].public_key().curve.name, "secp256r1")
        # a record against the real root with a test chain is refused (the test chain does not end there)
        c = attest_se.check_record(record(self.acc, self.device, self.key, self.signer), NET)
        self.assertFalse(c["ok"])

    def test_raw_to_der_roundtrip(self):
        text = b"hello chip"
        raw = chip_sign_raw(self.key, text)
        der = attest_se.raw_to_der(raw)
        self.key.public_key().verify(der, text, ec.ECDSA(hashes.SHA256()))
        with self.assertRaises(ValueError):
            attest_se.raw_to_der(raw[:63])


if __name__ == "__main__":
    unittest.main()
