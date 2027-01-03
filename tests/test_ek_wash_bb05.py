"""Audit bb05 (28.12.2026): one chip = one place also when the enrollment list holds two AKs of one TPM, and the wash-traffic
numbers of the round reward with the real formulas (docs/REWARD.md §38).

python -I -X utf8 -m unittest discover -s tests -t . -p test_ek_wash_bb05.py
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import lottery, places, reward, tpmproof as tp  # noqa: E402
from tests.test_pay_traffic import B, R, derive, paid, places as chip_places, rec  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402


def binding(ak_public: bytes) -> dict:
    return {"ak_public": ak_public.hex()}


class OneChipOnePlace(unittest.TestCase):
    def setUp(self):
        self.aks = tp.trusted_aks()
        self.pc, self.surface = sorted(self.aks)

    def test_the_bundled_list_names_every_place_as_before(self):
        for name, e in self.aks.items():
            self.assertEqual(places.tpm_place(binding(bytes.fromhex(e["ak_public"])), self.aks), places.DEVICE + name)

    def test_a_second_ak_of_the_same_ek_is_the_same_place(self):
        second = copy.deepcopy(self.aks[self.pc])
        fake_pub = bytes.fromhex(self.aks[self.pc]["ak_public"])[:-1] + b"\x00"   # another AK name, same EK certificate
        second["ak_public"] = fake_pub.hex()
        name2 = tp.name_of(fake_pub).hex()
        aks = dict(self.aks, **{name2: second})
        want = places.DEVICE + min(self.pc, name2)
        self.assertEqual(places.tpm_place(binding(bytes.fromhex(self.aks[self.pc]["ak_public"])), aks), want)
        self.assertEqual(places.tpm_place(binding(fake_pub), aks), want)
        # the other chip stays its own place
        self.assertEqual(places.tpm_place(binding(bytes.fromhex(self.aks[self.surface]["ak_public"])), aks),
                         places.DEVICE + self.surface)


class WashTraffic(unittest.TestCase):
    """What the rule «pay:traffic» does with money that goes in a circle (the real lottery.derive, docs/REWARD.md §32/§38)."""

    def setUp(self):
        self.accs, self.pl = chip_places(6)
        self.honest, self.chipless = SigningKey().id, SigningKey().id
        self.base = [rec(self.honest, self.accs[i], 10 * B, i) for i in (2, 3, 4)]

    def share(self, extra, who):
        got = paid(derive(self.accs, self.pl, self.base + extra))
        return sum(got.get(a, 0) for a in who) / reward.reward(R)

    def test_one_chip_and_one_chipless_own_account_take_the_pot_for_free(self):
        a, x = self.accs[0], self.chipless
        loop = [rec(x, a, 1000 * B, 10), rec(a, x, 1000 * B, 11)]   # 1000 B out and 1000 B back: the money costs nothing
        self.assertEqual(self.share([], [a]), 0)
        self.assertGreater(self.share(loop, [a]), 0.97)

    def test_two_chips_of_one_owner(self):
        a, b = self.accs[:2]
        self.assertGreater(self.share([rec(a, b, 1000 * B, 10), rec(b, a, 1000 * B, 11)], [a, b]), 0.98)

    def test_without_pay_traffic_a_circle_adds_nothing(self):
        """The rule of «lot:place» alone (no «pay:traffic»): every chip place weighs the same lot, traffic weighs 0."""
        a, x = self.accs[0], self.chipless
        loop = [rec(x, a, 1000 * B, 10), rec(a, x, 1000 * B, 11)]
        for extra in ([], loop):
            tr = lottery.traffic_by_account(self.base + extra, R, self.pl)
            got = paid(lottery.derive("net-b4d1", R, b"\x01" * 32, self.accs, [], self.pl, {}, True, 0, True, True, tr, False))
            self.assertEqual(len(got), 6)
            self.assertLessEqual(max(got.values()) - min(got.values()), 1, "six equal shares (a unit of remainder), whatever moved in a circle")


if __name__ == "__main__":
    unittest.main()
