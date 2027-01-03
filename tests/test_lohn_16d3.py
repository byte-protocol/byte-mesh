"""Task 16d3 (25.12.2026): the staking share of every settled round apart from the place lot (rounds.last_paid[].roles),
and My devices says per device whether it holds a verified chip place (/api/own devices[].chip, shared_money false).
python -m unittest tests.test_lohn_16d3 -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import reward, rounds as roundsmod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


class PaidRoles(unittest.TestCase):
    """_paid_add books every rule receipt to me by round AND role; the status hands the last rounds out with roles."""

    def test_1_roles_per_round_and_taken_back(self):
        n = Node(make_config(tempfile.mkdtemp(), "Solo", 18760))
        try:
            R = n.rounds
            me = n.account.id
            r7 = max(0, R.now())   # a round of today: rounds.json keeps paid_out(_roles) of the last two days only
            q1 = {"from": reward.RULE_ACCOUNT, "to": me, "amount": 40, "reference": f"reward:{r7}", "chip": {"kind": reward.KIND, "round": r7, "role": "relay"}}
            q2 = {"from": reward.RULE_ACCOUNT, "to": me, "amount": 9, "reference": f"reward:{r7}", "chip": {"kind": reward.KIND, "round": r7, "role": "confirm"}}
            q3 = {"from": reward.RULE_ACCOUNT, "to": "somebody-else", "amount": 9, "reference": f"reward:{r7}", "chip": {"kind": reward.KIND, "round": r7, "role": "confirm"}}
            R._paid_add([q1, q2, q3])
            with R.lock:
                R.paid_out[r7] = 49
            self.assertEqual(R.paid_out_roles, {r7: {"relay": 40, "confirm": 9}})
            st = R.status()
            last = [x for x in st["last_paid"] if x["round"] == r7]
            self.assertEqual(last, [{"round": r7, "amount": 49, "roles": {"relay": "40", "confirm": "9"}, "fee_roles": {}}], "digit strings by role")
            R._paid_add([q2], sign=-1)   # a stronger certificate takes the staking part back
            self.assertEqual(R.paid_out_roles, {r7: {"relay": 40}})
            R._paid_add([q1], sign=-1)
            self.assertEqual(R.paid_out_roles, {}, "nothing left of the round: the entry goes")
            # survives a save / load
            R._paid_add([q1, q2])
            R.save()
            R2 = roundsmod.Rounds(n)
            self.assertEqual(R2.paid_out_roles, {r7: {"relay": 40, "confirm": 9}})
        finally:
            n.running = False


class OwnChip(unittest.TestCase):
    """/api/own names the chip of every device: this device from its own place, the others from the map."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        pc = make_config(o, "PC", 18770, connect=[{"host": "127.0.0.1", "port": 18771, "kind": "wifi"}])
        mac = make_config(o, "Ultrabook", 18772, listen=[{"host": "127.0.0.1", "port": 18771, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Ultrabook", mac))}
        for x in cls.k.values():
            x.start()
        assert wait(lambda: len(cls.k["Ultrabook"].links) == 1 and len(cls.k["PC"].links) == 1)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_chip_flag_and_no_shared_money(self):
        a, o = self.k["Ultrabook"], self.k["PC"]
        a.own_ask(o.signing_key.id)
        self.assertTrue(wait(lambda: o.own_status()["requests"]))
        o.own_accept(o.own_status()["requests"][0]["id"])
        self.assertTrue(wait(lambda: len(a.own_status()["devices"]) == 2 and len(o.own_status()["devices"]) == 2))
        st = o.own_status()
        self.assertIs(st["shared_money"], False, "the group shares trust, not money (audit eedf)")
        for d in st["devices"]:
            self.assertIn("chip", d)
            self.assertIn(d["chip"], (True, False, None))
        me = next(d for d in st["devices"] if d["self"])
        self.assertIs(me["chip"], False, "a lab node without a TPM binding or attestation holds no place")
        other = next(d for d in st["devices"] if not d["self"])
        self.assertIn(other["chip"], (False, None), "a neighbour without a proven chip account is no chip relay")
        json.dumps(st)   # serialisable for /api/own


if __name__ == "__main__":
    unittest.main()
