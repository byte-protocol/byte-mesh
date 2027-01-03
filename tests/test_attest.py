"""Android key attestation -> one place per phone (mesh/attest.py, task b17c, owner 16.12.2026 12:16).

Synthetic chains (own root + intermediate + leaf with a hand-built attestation extension), no phone needed:
- a TEE key with a locked boot loader and verified boot: own place A:<sha256 of the key>;
- the same key with an unlocked boot loader (the rooted Phone C): valid, but shared place, said so;
- software level: shared; wrong challenge (another account): refused; chain not ending at a root: refused;
- a forged record (wrong signature, tampered chain hash): refused; the Book keeps the newest valid record per account;
- the real Google roots load (6 roots on 16.12.2026).

python -I -X utf8 -m unittest discover -s tests -p test_attest.py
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
from cryptography.x509.oid import NameOID  # noqa: E402

from mesh import attest  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402


# ---------- tiny DER writers ----------
def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        k = (n.bit_length() + 7) // 8
        ln = bytes([0x80 | k]) + n.to_bytes(k, "big")
    return bytes([tag]) + ln + content


def der_int(v: int) -> bytes:
    k = max(1, (v.bit_length() + 8) // 8)
    return tlv(0x02, v.to_bytes(k, "big", signed=True))


def der_enum(v: int) -> bytes:
    return tlv(0x0A, bytes([v]))


def der_oct(b: bytes) -> bytes:
    return tlv(0x04, b)


def der_bool(v: bool) -> bytes:
    return tlv(0x01, b"\xff" if v else b"\x00")


def der_seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def ctx(tag: int, content: bytes) -> bytes:
    """[tag] EXPLICIT with a high tag number (>= 31) when needed."""
    if tag < 31:
        return tlv(0xA0 | tag, content)
    body = []
    while tag:
        body.append(tag & 0x7F)
        tag >>= 7
    body = bytes([b | 0x80 for b in body[:0:-1]] + [body[0]])
    n = len(content)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0xBF]) + body + ln + content


def key_description(challenge: bytes, level=1, locked=True, boot=0, app="org.bytenet.app", digest=b"\x11" * 32) -> bytes:
    rot = der_seq(der_oct(b"\x22" * 32), der_bool(locked), der_enum(boot), der_oct(b"\x33" * 32))
    app_id = der_seq(der_set(der_seq(der_oct(app.encode()), der_int(68))), der_set(der_oct(digest)))
    sw = der_seq(ctx(attest.TAG_APP_ID, der_oct(app_id)))
    hw = der_seq(ctx(attest.TAG_ROOT_OF_TRUST, rot))
    return der_seq(der_int(4), der_enum(level), der_int(41), der_enum(level), der_oct(challenge), der_oct(b""), sw, hw)


def make_chain(challenge: bytes, root=None, mid=None, **kw):
    """(chain_der leaf->root, roots list, leaf key, (root cert, root key)); mid=(cert, key) reuses one chip's attestation
    key (the certificate that signs the leaf), make_chain.last_mid holds the one made last."""
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Attestation Root")])
    root_cert = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
                 .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(root_key, hashes.SHA256()))
    if root is not None:
        root_cert, root_key = root
    mid_key = ec.generate_private_key(ec.SECP256R1())
    mid_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Keymaster CA")])
    mid_cert = (x509.CertificateBuilder().subject_name(mid_name).issuer_name(root_cert.subject).public_key(mid_key.public_key())
                .serial_number(2).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(root_key, hashes.SHA256()))
    if mid is not None:
        mid_cert, mid_key = mid
    make_chain.last_mid = (mid_cert, mid_key)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Keystore Key")])
    leaf_cert = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(mid_name).public_key(leaf_key.public_key())
                 .serial_number(3).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                 .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(attest.OID_ATTESTATION), key_description(challenge, **kw)), critical=False)
                 .sign(mid_key, hashes.SHA256()))
    chain = [c.public_bytes(serialization.Encoding.DER) for c in (leaf_cert, mid_cert, root_cert)]
    return chain, [root_cert], leaf_key, (root_cert, root_key)


def b64(chain):
    return [base64.b64encode(c).decode() for c in chain]


NET = "net-test"


class Attest(unittest.TestCase):
    def test_locked_tee_key_is_its_own_place(self):
        acc = SigningKey()
        chain, roots, leaf_key, _ = make_chain(attest.challenge(NET, acc.id))
        r = attest.sign_record(acc, NET, b64(chain), 1000)
        c = attest.check_record(r, NET, roots)
        self.assertTrue(c["ok"], c)
        self.assertTrue(c["own_place"], c)
        spki = leaf_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        # the place is the CHIP's attestation key (the certificate that signed the app's key), not the key itself
        # (audit 16.12.2026 K3, task e6fa); the key is kept to check the chip's signatures on the beacon messages
        mid = x509.load_der_x509_certificate(chain[1]).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(c["place"], "A:" + hashlib.sha256(mid).hexdigest()[:32])
        self.assertEqual(c["key_place"], "A:" + hashlib.sha256(spki).hexdigest()[:32])
        self.assertEqual(c["spki"], spki.hex())
        # a second key of the same chip (same attestation certificate, another build or account): the same place
        acc2 = SigningKey()
        chain2, roots2, _, _ = make_chain(attest.challenge(NET, acc2.id), root=_, mid=make_chain.last_mid, digest=b"\x99" * 32)
        c2 = attest.check_record(attest.sign_record(acc2, NET, b64(chain2), 1000), NET, roots2)
        self.assertTrue(c2["own_place"], c2)
        self.assertEqual(c2["place"], c["place"], "another app's key from the same chip is the same place")
        self.assertNotEqual(c2["key_place"], c["key_place"])
        self.assertEqual((c["level"], c["locked"], c["boot"]), ("tee", True, "verified"))
        self.assertEqual(c["app"]["packages"][0]["name"], "org.bytenet.app")
        self.assertEqual(c["app"]["digests"], ["11" * 32])

    def test_unlocked_bootloader_is_the_shared_place_said_so(self):
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id), locked=False, boot=2)
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1000), NET, roots)
        self.assertTrue(c["ok"])
        self.assertFalse(c["own_place"])
        self.assertIn("unlocked", c["why"])
        self.assertEqual(c["boot"], "unverified")

    def test_software_key_shared_strongbox_own(self):
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id), level=0)
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1), NET, roots)
        self.assertTrue(c["ok"]); self.assertFalse(c["own_place"]); self.assertIn("software", c["why"])
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id), level=2)
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1), NET, roots)
        self.assertTrue(c["own_place"]); self.assertEqual(c["level"], "strongbox")

    def test_wrong_challenge_wrong_root_forged_record_refused(self):
        acc, other = SigningKey(), SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, other.id))   # a chain made for another account
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1), NET, roots)
        self.assertFalse(c["ok"]); self.assertIn("challenge", c["why"])
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id))
        _, other_roots, _, _ = make_chain(attest.challenge(NET, acc.id))
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1), NET, other_roots)
        self.assertFalse(c["ok"]); self.assertIn("root", c["why"])
        r = attest.sign_record(acc, NET, b64(chain), 1)
        bad = dict(r, t=2)
        self.assertFalse(attest.check_record(bad, NET, roots)["ok"])
        bad = dict(r, chain=b64(chain[:2]))
        self.assertFalse(attest.check_record(bad, NET, roots)["ok"])
        self.assertFalse(attest.check_record(dict(r, network="other"), NET, roots)["ok"])
        # the chain without the root at its end is still fine when the last certificate is signed by a root
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain[:2]), 3), NET, roots)
        self.assertTrue(c["ok"])

    def test_book_keeps_the_newest_valid_record_and_gives_places(self):
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id))
        book = attest.Book(NET, None, roots)
        r1 = attest.sign_record(acc, NET, b64(chain), 10)
        self.assertTrue(book.take(r1))
        self.assertFalse(book.take(r1))
        self.assertTrue(book.place_of(acc.id).startswith("A:"))
        self.assertIsNone(book.place_of("x" * 64))
        chain2, _, _, _ = make_chain(attest.challenge(NET, acc.id), roots and None, locked=False, boot=2)
        # the second chain hangs on another root: refused, the old record stays
        self.assertFalse(book.take(attest.sign_record(acc, NET, b64(chain2), 20)))
        self.assertEqual(book.records(), [r1])
        st = book.state(acc.id)
        self.assertTrue(st["own_place"]); self.assertEqual(st["devices"], 1)
        self.assertEqual(st["challenge"], attest.challenge(NET, acc.id).hex())
        self.assertFalse(book.state("y" * 64)["have"])

    def test_google_roots_load(self):
        roots = attest.load_roots()
        self.assertGreaterEqual(len(roots), 4)
        self.assertTrue(all(r.issuer == r.subject for r in roots))

    def test_key_description_reader_on_odd_input(self):
        with self.assertRaises(attest.Bad):
            attest.key_description(b"\x30\x05\x02\x01")
        with self.assertRaises(attest.Bad):
            attest.key_description(der_seq(der_int(1)))


if __name__ == "__main__":
    unittest.main()
