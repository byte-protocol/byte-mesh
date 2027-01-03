"""The stake share the node hands the app has four SIGNIFICANT digits (task 3527, owner 1.1.2027 14:26: the share exactly,
never «< 1 %»). Up to 1.1.2027 it was rounded to four decimal places: 0.000123 became 0.0001 («0.01 %» in the app instead of
«0.012 %») and every share below 0.00005 a made-up 1e-9 («0.0000001 %»)."""
import unittest
from types import SimpleNamespace

from mesh import balance


class SharePrecision(unittest.TestCase):
    def test_four_significant_digits(self):
        self.assertEqual(balance.share_of(1303, 10000), 0.1303)
        self.assertEqual(balance.share_of(123, 1_000_000), 0.000123)
        self.assertEqual(balance.share_of(1234567, 10 ** 10), 0.0001235)

    def test_tiny_share_is_real_not_made_up(self):
        w, t = 65 * 10 ** 6 * 10 ** 8, 437 * 10 ** 19 * 10 ** 8   # the laptop of task a256: 65 million BYTE against 4.37 ZB
        s = balance.share_of(w, t)
        self.assertGreater(s, 0.0)
        self.assertAlmostEqual(s / (w / t), 1.0, places=3)
        self.assertNotEqual(s, 1e-9)

    def test_zero_and_whole(self):
        self.assertEqual(balance.share_of(0, 100), 0.0)
        self.assertEqual(balance.share_of(5, 0), 0.0)
        self.assertEqual(balance.share_of(100, 100), 1.0)
        self.assertEqual(balance.share_of(1, 3), 0.3333)   # the value test_notary_nodes expects, unchanged

    def test_ledger_share_text_uses_it(self):
        fake = SimpleNamespace(k=SimpleNamespace(id="me"))
        c = SimpleNamespace(weights={"me": 123, "other": 999_877}, total=1_000_000)
        self.assertEqual(balance.Ledger._share_text(fake, c), 0.000123)
        c = SimpleNamespace(weights={"other": 5}, total=5)
        self.assertEqual(balance.Ledger._share_text(fake, c), 0.0)

    def test_huge_units_above_float_range_of_ints(self):
        # real amounts of the dress rehearsal: 22.8 EB locked of 175 EB, in units (10^8 a BYTE), far above 2^53
        self.assertEqual(balance.share_of(22807071278113271110521489239, 175085543104537091073668004440), 0.1303)


if __name__ == "__main__":
    unittest.main()
