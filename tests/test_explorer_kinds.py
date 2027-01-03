"""Explorer kinds and exact amounts (task 27a7, owner 16.12.2026: «Relay pot → BYTE-Coral7E 20,000,…» looked like a
payment, and 2^53+ amounts lost digits in the app).

python -I -X utf8 -m unittest discover -s tests -p test_explorer_kinds.py
"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import reward  # noqa: E402
from mesh.explorer import Explorer  # noqa: E402


class KindTest(unittest.TestCase):
    def setUp(self):
        led = types.SimpleNamespace(g={"issuer": "ISSUER"})
        self.x = Explorer.__new__(Explorer)
        self.x.n = types.SimpleNamespace(ledger=led)

    def test_kinds(self):
        k = self.x._kind
        self.assertEqual(k({"from": reward.RULE_ACCOUNT, "to": "a", "reference": "reward:54"}), "reward")
        self.assertEqual(k({"from": "a", "to": reward.RULE_ACCOUNT, "reference": "route:56"}), "ticket")
        self.assertEqual(k({"from": "ISSUER", "to": "a", "reference": ""}), "genesis")
        self.assertEqual(k({"from": "a", "to": "b", "reference": ""}), "pay")
        self.assertEqual(k({"from": "a", "to": "b", "reference": "0" * 32}), "relay")


class RolesTest(unittest.TestCase):
    def test_paid_by_role_exact(self):
        from mesh.rounds import Rounds
        import threading
        big = 2 * 10 ** 21 + 9   # past 2^53: the text keeps every digit
        rd = {"1": {"from": reward.RULE_ACCOUNT, "to": "me", "amount": big, "chip": {"role": "relay"}},
              "2": {"from": reward.RULE_ACCOUNT, "to": "me", "amount": 7, "chip": {"role": "confirm"}},
              "3": {"from": reward.RULE_ACCOUNT, "to": "other", "amount": 5, "chip": {"role": "relay"}},
              "4": {"from": "x", "to": "me", "amount": 100, "reference": ""}}
        led = types.SimpleNamespace(redeemed=rd, lock=threading.RLock())
        r = Rounds.__new__(Rounds)
        r.k = types.SimpleNamespace(ledger=led, account=types.SimpleNamespace(id="me"))
        self.assertEqual(r.paid_by_role(), {"relay": str(big), "confirm": "7"})


if __name__ == "__main__":
    unittest.main()
