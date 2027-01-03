"""The account's words (mesh/words.py, task 4616): 12 words exactly as the desktop shell (BIP39 -> PBKDF2 -> SLIP-0010),
24 words = the account seed itself, plain error sentences, and the node routes: the owner reads the words, a foreign
app never, restore previews and then replaces the account key in keys.json and restarts the node.

python -I -X utf8 -m unittest discover -s tests -t . -p test_words.py
"""
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import keystore, words  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402
from tests.test_core_api import call  # noqa: E402

PORT = 19571
ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
LEGAL = "legal winner thank year wave sausage worth useful legal winner thank yellow"


class Words(unittest.TestCase):
    def test_bip39_vectors_as_in_words_rs(self):
        self.assertEqual(len(words.wordlist()), 2048)
        self.assertEqual(" ".join(words.from_entropy(bytes(16))), ABANDON)
        self.assertEqual(" ".join(words.from_entropy(bytes([0x7f] * 16))), LEGAL)
        self.assertEqual(" ".join(words.from_entropy(bytes([0xff] * 16))), "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong")
        self.assertEqual(words.bip39_seed(words.split(ABANDON)).hex(),
                         "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4")
        self.assertEqual(words.slip10_master(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).hex(),
                         "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7")
        # 12 words -> account seed: the desktop's derivation, deterministic, 32 bytes, a valid ed25519 key
        a = words.account_seed(words.split(LEGAL))
        b = words.account_seed(words.split("1. Legal 2. winner thank year wave sausage worth useful legal winner thank yellow"))
        self.assertEqual((len(a), a), (32, b))
        self.assertEqual(SigningKey(a).id, SigningKey(b).id)

    def test_24_words_are_the_seed_itself(self):
        for seed in (bytes(32), bytes(range(32)), os.urandom(32)):
            w = words.words_of_seed(seed)
            self.assertEqual(len(w), 24)
            self.assertEqual(words.account_seed(w), seed)
            numbered = "  ".join("%d. %s" % (i + 1, x.upper()) for i, x in enumerate(w))
            self.assertEqual(words.account_seed(words.split(numbered)), seed)
        # public BIP39 vector: 256 zero bits
        self.assertEqual(" ".join(words.words_of_seed(bytes(32))), " ".join(["abandon"] * 23 + ["art"]))
        g = words.generate()
        self.assertEqual(len(g), 12)
        self.assertNotEqual(g, words.generate())

    def test_check_says_in_plain_words_what_is_wrong(self):
        with self.assertRaises(ValueError) as e:
            words.check(words.split("legal winner thank year wave sausage worth useful legal winner thank"))
        self.assertEqual(str(e.exception), "11 of 12 words")
        with self.assertRaises(ValueError) as e:
            words.check(words.split(" ".join(["abandon"] * 20)))
        self.assertEqual(str(e.exception), "20 of 24 words")
        with self.assertRaises(ValueError) as e:
            words.check(words.split(LEGAL.replace("yellow", "yellowx")))
        self.assertEqual(str(e.exception), "Word 12 is not on the list")
        with self.assertRaises(ValueError) as e:
            words.check(words.split(LEGAL.replace("yellow", "zoo")))
        self.assertIn("do not fit together", str(e.exception))
        with self.assertRaises(ValueError):
            words.check(words.split(" ".join(["abandon"] * 24)))   # 24 words with a wrong check


class Routes(unittest.TestCase):
    """One node with its app server: the owner reads the words, a foreign app never, restore preview + confirm."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.k = Node(make_config(cls.folder, "A", PORT))
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()
        cls.restarts = []
        cls._restart = words._restart
        words._restart = lambda node, delay=0: cls.restarts.append(node)

    @classmethod
    def tearDownClass(cls):
        words._restart = cls._restart
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_owner_reads_24_words_foreign_app_never(self):
        code, _, r = call(PORT, "/api/account/words")
        self.assertEqual(code, 200, r)
        self.assertEqual((r["count"], len(r["words"]), r["account"]), (24, 24, self.k.account.id))
        self.assertEqual(words.account_seed(r["words"]), self.k.account.raw())
        # a paired app with every right that can be asked for: the words stay the owner's
        secret = secrets.token_hex(16)
        rights = {"pay": {"on": True}, "services": True, "settings": True, "send": True}
        code, _, p = call(PORT, "/api/apps/pair", {"name": "Greedy", "rights": rights, "secret": secret}, plain=True)
        call(PORT, "/api/apps/approve", {"id": p["id"]})
        code, _, c = call(PORT, "/api/apps/pair", {"id": p["id"], "secret": secret}, plain=True)
        code, _, e = call(PORT, "/api/account/words", token=c["token"], app=p["id"])
        self.assertEqual(code, 403, e)
        code, _, e = call(PORT, "/api/account/restore", {"words": LEGAL, "confirm": True}, token=c["token"], app=p["id"])
        self.assertEqual(code, 403, e)
        self.assertEqual(self.restarts, [])
        # nothing of the words in the events
        self.assertFalse(any(w in json.dumps(self.k.events) for w in r["words"][:3]))

    def test_2_restore_preview_then_confirm_replaces_the_account_key(self):
        old = self.k.account.id
        mine_words = " ".join(words.words_of_seed(self.k.account.raw()))
        code, _, r = call(PORT, "/api/account/restore", {"words": "legal winner thank"})
        self.assertEqual((code, r["ok"], r["text"]), (200, False, "3 of 12 words"))
        code, _, mine = call(PORT, "/api/account/restore", {"words": mine_words})
        self.assertEqual((mine["ok"], mine["same"], mine["count"], mine["account"]), (True, True, 24, old))
        code, _, r = call(PORT, "/api/account/restore", {"words": LEGAL})
        want = SigningKey(words.account_seed(words.split(LEGAL))).id
        self.assertEqual((r["ok"], r["same"], r["count"], r["account"]), (True, False, 12, want))
        self.assertEqual(self.k.account.id, old, "a preview changes nothing")
        self.assertEqual(self.restarts, [])
        code, _, r = call(PORT, "/api/account/restore", {"words": mine_words, "confirm": True})
        self.assertEqual((r["ok"], r["restored"]), (True, False), "the same account: nothing to do, no restart")
        self.assertEqual(self.restarts, [])
        code, _, r = call(PORT, "/api/account/restore", {"words": LEGAL, "confirm": True})
        self.assertEqual((code, r["ok"], r["restored"], r["account"]), (200, True, True, want))
        self.assertEqual(self.restarts, [self.k], "the node restarts once")
        keys, scheme = keystore.load_or_create(os.path.join(self.k.data_dir, "keys.json"), self.k.cfg)
        self.assertEqual(keys["account"].id, want, "keys.json carries the restored account")
        self.assertEqual(keys["node"].id, self.k.signing_key.id, "the device's own key stays")
        self.assertEqual(scheme, self.k.keys_at_rest)
        self.assertTrue(any(e["type"] == "account" for e in self.k.events))
        self.assertNotIn("legal winner", json.dumps(self.k.events))


if __name__ == "__main__":
    unittest.main()
