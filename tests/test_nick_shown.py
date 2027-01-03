"""Outwards only the @name (owner 1.1.2027 21:18): «hosted by @coral634469», never the automatic device name BYTE-<word><2 hex>.

python -X utf8 -m unittest tests.test_nick_shown -v"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import explorer  # noqa: E402
from mesh.node import Node  # noqa: E402


class FakeNames:
    def __init__(self, wallet=None, device=None):
        self.wallet, self.device = wallet or {}, device or {}

    def nick_of_wallet(self, acc):
        return self.wallet.get(acc, "")

    def nick_of_device(self, kid):
        return self.device.get(kid, "")

    def main_nicks(self, now=None):
        return dict(self.wallet)


def fake(names, topo, book=None):
    n = types.SimpleNamespace(names=names, topo=topo, links={}, contact_book=types.SimpleNamespace(items=book or {}),
                              signing_key=types.SimpleNamespace(id="me"))
    n.nick_shown = types.MethodType(Node.nick_shown, n)
    n.name_of = types.MethodType(Node.name_of, n)
    return n


class NickShown(unittest.TestCase):
    def test_host_is_called_by_its_at_name(self):
        n = fake(FakeNames(wallet={"acc1": "@coral634469"}), {"k1": {"name": "BYTE-Fern1A", "account": "acc1"}})
        self.assertEqual(n.name_of("k1"), "@coral634469")

    def test_device_handle_and_fallback(self):
        n = fake(FakeNames(device={"k2": "@lynx1"}), {"k2": {"name": "BYTE-Moss2B", "account": "acc2"}, "k3": {"name": "BYTE-Oak3C"}})
        self.assertEqual(n.name_of("k2"), "@lynx1")
        self.assertEqual(n.name_of("k3"), "BYTE-Oak3C")     # no handle known yet: the anonymous name, nothing worse

    def test_contact_book_wins(self):
        n = fake(FakeNames(wallet={"acc1": "@coral634469"}), {"k1": {"name": "BYTE-Fern1A", "account": "acc1"}}, {"k1": {"name": "Anna"}})
        self.assertEqual(n.name_of("k1"), "Anna")

    def test_explorer_names_overlay(self):
        ex = types.SimpleNamespace(known={}, lock=__import__("threading").Lock(), dirty=False,
                                   n=types.SimpleNamespace(topo={"k": {"account": "acc1", "name": "BYTE-Fern1A"}}, name="PC",
                                                           account=types.SimpleNamespace(id="acc0"),
                                                           names=FakeNames(wallet={"acc1": "@coral634469"})))
        out = explorer.Explorer._names(ex)
        self.assertEqual(out["acc1"], "@coral634469")


if __name__ == "__main__":
    unittest.main(verbosity=2)
