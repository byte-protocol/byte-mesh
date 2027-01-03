"""ESP32 as the carrier of an ATECC608 (tools/esp32_se.py, mesh/attest_se.classify_chain, task 110b).

A fake ESP32 answers the JSON-line serial protocol with a synthetic Trust&GO-shaped chip (tests/test_attest_se.py helpers):
- the maker's chip: Esp32Chip -> chain + signatures -> a record that attest_se.check_record accepts as an own place;
- a blank chip provisioned by its owner (self-signed chain, what esp_cryptoauth_utility makes): classified «self-signed»,
  the record is refused (no maker proof, so no place);
- a chain to a foreign CA: «unknown-root»; garbage: «bad»;
- no chip on the board: refused at start; the ESP32 not answering: an error, not a hang;
- two chips = two places, one chip behind two accounts = one place (the Sybil price is the chip, nothing else).

python -I -X utf8 -m unittest discover -s tests -p test_esp32_se.py
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature  # noqa: E402

import test_attest_se as T  # noqa: E402
from mesh import attest, attest_se  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tools.esp32_se import Esp32Chip  # noqa: E402


class FakeEsp32:
    """Serial port of an ESP32 with an ATECC608: write() takes a command line, readline() gives the answer."""

    def __init__(self, chain_b64, key, kind="trustgo", silent=False):
        self.chain, self.key, self.kind, self.silent, self.out = chain_b64, key, kind, silent, b""

    def write(self, data):
        cmd = json.loads(data.decode())
        if cmd["cmd"] == "se_info":
            r = {"ok": True, "type": self.kind, "sn": "0123", "addr": 53}
        elif cmd["cmd"] == "se_chain":
            r = {"ok": True, "chain": self.chain}
        elif cmd["cmd"] == "se_sign":
            sig = self.key.sign(bytes.fromhex(cmd["digest"]), ec.ECDSA(Prehashed(hashes.SHA256())))
            a, b = decode_dss_signature(sig)
            r = {"ok": True, "sig": (a.to_bytes(32, "big") + b.to_bytes(32, "big")).hex()}
        else:
            r = {"ok": False, "error": "unknown"}
        self.out = b"" if self.silent else (json.dumps(r) + "\n").encode()

    def readline(self):
        out, self.out = self.out, b""
        return out


class Esp32SeTest(unittest.TestCase):
    def setUp(self):
        self.root, self.root_key, self.signer, self.signer_key = T.make_maker()
        self.roots = [self.root]

    def chip(self, n=3):
        device, key = T.make_chip(self.signer, self.signer_key, serial=n)
        return device, key

    def enroll(self, esp, account):
        chip = Esp32Chip(ser=esp)
        challenge = attest.challenge(T.NET, account.id)
        chain = [base64.b64encode(c).decode() for c in chip.chain()]
        sig = base64.b64encode(chip.sign(challenge)).decode()
        return attest_se.sign_record(account, T.NET, chain, sig, 1000)

    def test_makers_chip_gets_a_place_and_signs_a_beacon(self):
        device, key = self.chip()
        esp = FakeEsp32(T.b64(device, self.signer), key)
        acc = SigningKey()
        r = self.enroll(esp, acc)
        c = attest_se.check_record(r, T.NET, self.roots)
        self.assertTrue(c["ok"], c)
        self.assertTrue(c["place"].startswith("S:"))
        beacon = b"BYTE-round|1|beacon"
        sig = base64.b64encode(Esp32Chip(ser=esp).sign(beacon)).decode()
        self.assertTrue(attest.verify_chip(c["spki"], beacon, sig))
        self.assertEqual(attest_se.classify_chain(r["chain"], self.roots)["kind"], "maker")

    def test_blank_chip_with_own_signer_is_no_place(self):
        own_root_key = ec.generate_private_key(ec.SECP256R1())
        own_root = T._cert(T._name("Own Signer FFFF"), T._name("Own Signer FFFF"), own_root_key.public_key(), own_root_key, 9, True)
        key = ec.generate_private_key(ec.SECP256R1())
        dev = T._cert(T._name("sn99"), own_root.subject, key.public_key(), own_root_key, 10, False)
        esp = FakeEsp32(T.b64(dev, own_root), key, kind="custom")
        r = self.enroll(esp, SigningKey())
        self.assertEqual(attest_se.classify_chain(r["chain"], self.roots)["kind"], "self-signed")
        self.assertFalse(attest_se.check_record(r, T.NET, self.roots)["ok"])

    def test_foreign_ca_and_garbage(self):
        other = T.make_maker()
        dev, key = T.make_chip(other[2], other[3])
        k = attest_se.classify_chain(T.b64(dev, other[2], other[0]), self.roots)
        self.assertEqual(k["kind"], "self-signed")   # a foreign root is signed by itself too: still not ours
        k = attest_se.classify_chain(T.b64(dev, other[2]), self.roots)
        self.assertEqual(k["kind"], "unknown-root")
        self.assertEqual(attest_se.classify_chain(["AAAA", "BBBB"], self.roots)["kind"], "bad")
        self.assertEqual(attest_se.classify_chain(T.b64(dev), self.roots)["kind"], "bad")

    def test_no_chip_and_no_answer(self):
        with self.assertRaises(SystemExit):
            Esp32Chip(ser=FakeEsp32([], None, kind="none"))
        with self.assertRaises(RuntimeError):
            Esp32Chip(ser=FakeEsp32([], None, silent=True))

    def test_two_chips_two_places_one_chip_two_accounts_one_place(self):
        (d1, k1), (d2, k2) = self.chip(3), self.chip(4)
        e1, e2 = FakeEsp32(T.b64(d1, self.signer), k1), FakeEsp32(T.b64(d2, self.signer), k2)
        a, b, c = SigningKey(), SigningKey(), SigningKey()
        p1 = attest_se.check_record(self.enroll(e1, a), T.NET, self.roots)["place"]
        p1b = attest_se.check_record(self.enroll(e1, b), T.NET, self.roots)["place"]
        p2 = attest_se.check_record(self.enroll(e2, c), T.NET, self.roots)["place"]
        self.assertEqual(p1, p1b)
        self.assertNotEqual(p1, p2)


if __name__ == "__main__":
    unittest.main()
