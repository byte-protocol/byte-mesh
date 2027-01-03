"""Keys at rest (mesh/keystore.py, node._load_keys; owner 14.12.2026 10:43): keys.json holds the three seeds only inside
an encrypted blob; public ids stay readable; an old plain file is read once and rewritten encrypted; a file this device
cannot open is left untouched and reported, never overwritten.

python -I -X utf8 -m unittest discover -s tests -p test_keystore.py
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import keystore  # noqa: E402
from mesh.crypto import Sealer, SigningKey  # noqa: E402

SEEDS = ("node", "x", "account")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class KeyStore(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-keystore-")
        self.path = os.path.join(self.folder, "keys.json")
        self.env = dict(os.environ)
        os.environ.pop("BYTE_KEYS_PASSPHRASE", None)
        self.device_key = keystore.DEVICE_KEY
        keystore.DEVICE_KEY = os.path.join(self.folder, "home", "device.key")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)
        keystore.DEVICE_KEY = self.device_key
        shutil.rmtree(self.folder, ignore_errors=True)

    def ids(self, keys):
        return (keys["node"].id, keys["x"].pub, keys["account"].id)

    def file(self):
        with open(self.path) as f:
            return json.load(f)

    def test_plain_only_when_asked_for(self):
        keys, scheme = keystore.load_or_create(self.path, {"keys_at_rest": "plain"})
        self.assertEqual(scheme, "plain")
        d = self.file()
        self.assertEqual(d["v"], 2)
        self.assertTrue(all(len(d[s]) == 64 for s in SEEDS))
        again, _ = keystore.load_or_create(self.path, {"keys_at_rest": "plain"})
        self.assertEqual(self.ids(keys), self.ids(again))

    def test_passphrase_roundtrip_wrong_passphrase_leaves_the_file_alone(self):
        os.environ["BYTE_KEYS_PASSPHRASE"] = "correct horse"
        keys, scheme = keystore.load_or_create(self.path, {})
        self.assertEqual(scheme, "pass")
        d = self.file()
        self.assertFalse(any(s in d for s in SEEDS), "no seed in the clear")
        self.assertEqual(d["kdf"]["kdf"], "scrypt")
        self.assertEqual(d["node_id"], keys["node"].id)
        self.assertEqual(keystore.public_ids(self.path), {"node_id": keys["node"].id, "account_id": keys["account"].id,
                                                          "x_pub": keys["x"].pub})
        before = open(self.path, "rb").read()
        os.environ["BYTE_KEYS_PASSPHRASE"] = "wrong"
        with self.assertRaises(keystore.KeyStoreError):
            keystore.load_or_create(self.path, {})
        self.assertEqual(open(self.path, "rb").read(), before, "never overwrite keys we cannot read")
        os.environ["BYTE_KEYS_PASSPHRASE"] = "correct horse"
        again, _ = keystore.load_or_create(self.path, {})
        self.assertEqual(self.ids(keys), self.ids(again))
        self.assertTrue(keys["account"].sign(b"x") == again["account"].sign(b"x"), "the same secret account key")

    def test_machine_scheme_is_bound_to_the_device_secret(self):
        if os.path.exists("/etc/machine-id"):
            self.skipTest("this device has /etc/machine-id: the machine scheme uses it, not a file we can swap here")
        keys = {"node": SigningKey(), "x": Sealer(), "account": SigningKey()}
        keystore.write(self.path, keys, "machine", {})
        self.assertTrue(os.path.exists(keystore.DEVICE_KEY))
        again, scheme = keystore.decode(self.file(), {})
        self.assertEqual(scheme, "machine")
        self.assertEqual(self.ids(keys), self.ids(again))
        os.remove(keystore.DEVICE_KEY)   # another device (a copied data folder): a fresh device secret cannot open it
        with self.assertRaises(keystore.KeyStoreError):
            keystore.decode(self.file(), {})

    @unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows")
    def test_dpapi_roundtrip_for_this_windows_user(self):
        keys, scheme = keystore.load_or_create(self.path, {})
        self.assertEqual(scheme, "dpapi")
        d = self.file()
        self.assertEqual(d["kdf"]["kdf"], "dpapi")
        self.assertFalse(any(s in d for s in SEEDS))
        again, _ = keystore.load_or_create(self.path, {})
        self.assertEqual(self.ids(keys), self.ids(again))

    def test_old_plain_file_is_migrated_once(self):
        old = {"node": SigningKey(), "x": Sealer(), "account": SigningKey()}
        with open(self.path, "w") as f:
            json.dump({s: old[s].raw().hex() for s in SEEDS}, f)   # what nodes before 0.23 and profiles.rs write
        os.environ["BYTE_KEYS_PASSPHRASE"] = "pw"
        keys, scheme = keystore.load_or_create(self.path, {})
        self.assertEqual(scheme, "pass")
        self.assertEqual(self.ids(keys), self.ids(old), "the same keys, now encrypted")
        d = self.file()
        self.assertEqual(d["v"], 2)
        self.assertFalse(any(s in d for s in SEEDS))
        self.assertEqual(d["account_id"], old["account"].id)
        # tampered public id: refused (the blob and the header must agree)
        d["account_id"] = "00" * 32
        with open(self.path, "w") as f:
            json.dump(d, f)
        with self.assertRaises(keystore.KeyStoreError):
            keystore.load_or_create(self.path, {})

    def test_choose_scheme(self):
        self.assertEqual(keystore.choose_scheme({"keys_at_rest": "plain"}), "plain")
        os.environ["BYTE_KEYS_PASSPHRASE"] = "x"
        self.assertEqual(keystore.choose_scheme({}), "pass")
        os.environ.pop("BYTE_KEYS_PASSPHRASE")
        self.assertEqual(keystore.choose_scheme({}), "dpapi" if sys.platform == "win32" else "machine")

    def test_node_migrates_its_keys_at_start_and_reports_the_scheme(self):
        from mesh.node import Node
        d = os.path.join(self.folder, "node")
        os.makedirs(d)
        with open(os.path.join(d, "hotspot.json"), "w") as f:
            json.dump({"enabled": False, "share": False, "offers": []}, f)
        old = {"node": SigningKey(), "x": Sealer(), "account": SigningKey()}
        with open(os.path.join(d, "keys.json"), "w") as f:
            json.dump({s: old[s].raw().hex() for s in SEEDS}, f)
        cfg = {"name": "K", "data_dir": d, "join_key": "49" * 32, "token": "t", "app_port": free_port(), "listen": [],
               "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False}, "lab_loopback": True}
        p = os.path.join(self.folder, "node.json")
        json.dump(cfg, open(p, "w"))
        n = Node(p)   # not started: no sockets, no threads
        self.assertEqual(n.account.id, old["account"].id)
        self.assertEqual(n.signing_key.id, old["node"].id)
        want = "dpapi" if sys.platform == "win32" else "machine"
        self.assertEqual(n.keys_at_rest, want)
        self.assertEqual(n.status()["keys"], {"at_rest": want})
        with open(os.path.join(d, "keys.json")) as f:
            d2 = json.load(f)
        self.assertFalse(any(s in d2 for s in SEEDS), "the node rewrote the plain file encrypted")
        n2 = Node(p)
        self.assertEqual(n2.account.id, old["account"].id)
        n.running = n2.running = False


if __name__ == "__main__":
    unittest.main()
