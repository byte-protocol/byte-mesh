"""Wallet keys of the app: the node lists the balance of an address and takes a receipt that the app signed itself.

python -m unittest tests.test_wallet -v
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.balance import create_genesis, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


class Wallets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.k = Node(make_config(cls.folder, "PC", 18695))
        cls.gen, cls.srch = SigningKey(), SigningKey()
        cls.g = create_genesis("wallet test", [[cls.gen.id, 100000]])
        cls.k.set_genesis(cls.g)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_flow(self):
        k = self.k
        self.assertEqual(k.wallet_info(self.gen.id), {"address": self.gen.id, "balance": 100000, "counter": 0})
        self.assertEqual(k.wallet_info(self.srch.id)["balance"], 0)
        q = sign_receipt(self.gen, self.g["network"], self.srch.id, 2500, 0)
        r = k.wallet_submit(q)
        self.assertTrue(r["accepted"], r)
        self.assertEqual(k.wallet_info(self.gen.id), {"address": self.gen.id, "balance": 97500, "counter": 1})
        self.assertEqual(k.wallet_info(self.srch.id)["balance"], 2500)
        self.assertFalse(k.wallet_submit(q)["accepted"], "same receipt twice counts once")
        self.assertEqual(k.wallet_info(self.srch.id)["balance"], 2500)
        self.assertFalse(k.wallet_submit(sign_receipt(self.gen, self.g["network"], self.srch.id, 500000, 1))["accepted"], "no overdraft")
        self.assertFalse(k.wallet_submit(sign_receipt(self.gen, "00" * 32, self.srch.id, 100, 1))["accepted"], "other network")
        bad = sign_receipt(self.gen, self.g["network"], self.srch.id, 100, 1)
        bad["amount"] = 200
        self.assertFalse(k.wallet_submit(bad)["accepted"], "forged amount")
        with self.assertRaises(ValueError):
            k.wallet_info("xyz")


if __name__ == "__main__":
    unittest.main()
