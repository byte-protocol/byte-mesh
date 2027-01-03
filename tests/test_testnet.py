"""Test network (developer option since 0.64, `"network": "testnet"`): the whole supply sits on the Genesis account, everyone
else starts with 0, sending works. The default is the main network (tests/test_mainnet_start.py)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import tpmchip, names, testnet  # noqa: E402
from mesh.balance import Ledger, Rejected, check_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402


def make_node(d, name):
    cfg = os.path.join(d, name + ".json")
    json.dump({"name": name, "data_dir": os.path.join(d, name), "join_key": "11" * 32, "token": "t", "app_port": 0,
               "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12.
               "network": "testnet"},   # the developer option: the default is the main network since 0.64
              open(cfg, "w"))
    return Node(cfg)


def spent_before_tpm() -> int:
    """The Genesis account is the PC's TPM purse (mesh/roots/tpm_purses.json): what it spent before the binding counts
    as spent everywhere, also where those receipts are not known (docs/TPM-PURSE.md)."""
    b = tpmchip.load_bindings(testnet.load()["network"]).get(names.GENESIS_ACCOUNT)
    return b["out_before"] if b else 0


class Testnet(unittest.TestCase):
    def test_block(self):
        g = testnet.load()
        check_genesis(g)
        self.assertEqual([(q["to"], q["amount"]) for q in g["allocation"]], [(names.GENESIS_ACCOUNT, testnet.SUPPLY)])
        self.assertEqual(testnet.SUPPLY, 10 ** 27)          # 10^25 BYTE in units of 0.01 (owner 14.12. 19:42)

    def test_tampered_block_refused(self):
        g = testnet.load()
        g["allocation"][0]["amount"] += 1
        with self.assertRaises(Rejected):
            check_genesis(g)

    def test_balances_and_send(self):
        g = testnet.load()
        genesis, other = SigningKey(), SigningKey()
        # the Genesis account key is not here: a stand-in ledger sees 0 on its own account and the full supply on Genesis
        a = Ledger(g, other)
        self.assertEqual(a.balance(), 0)
        self.assertEqual(a.balance(names.GENESIS_ACCOUNT), testnet.SUPPLY - spent_before_tpm())
        with self.assertRaises(Rejected):
            a.pay(genesis.id, 1)           # nothing to spend without coins

    def test_node_starts_from_bundled_block(self):
        with tempfile.TemporaryDirectory() as d:
            n = make_node(d, "A")
            self.assertEqual(n.ledger.network, testnet.load()["network"])
            self.assertEqual(n.ledger.balance(), 0)
            self.assertEqual(n.ledger.balance(names.GENESIS_ACCOUNT), testnet.SUPPLY - spent_before_tpm())

    def test_version_changes_link_key(self):
        k = bytes.fromhex("11" * 32)
        self.assertNotEqual(testnet.link_key(k), k)
        old = testnet.VERSION
        try:
            testnet.VERSION = old + 1
            self.assertNotEqual(testnet.link_key(k), make_key(old))
        finally:
            testnet.VERSION = old


def make_key(v):
    from mesh.crypto import sha
    return sha(b"BYTE-join", bytes.fromhex("11" * 32), str(v).encode())


if __name__ == "__main__":
    unittest.main()
