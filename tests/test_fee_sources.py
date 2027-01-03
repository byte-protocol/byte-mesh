"""Where a round's fee pot comes from (owner 1.1.2027 15:54, task a9ed: «when somebody buys something, everybody else
earns with it, it is shared out to the whole network»): Names.pot_sources lists the name fees pot_fees counts, by the
same rule, and Rounds._fee_from turns them into the round event the Explorer shows."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import names as N, rounds  # noqa: E402
from tests.test_names import T0, World, price_of, sr  # noqa: E402
from tests.test_names_fee_older import payout_round  # noqa: E402


class PotSources(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.n = self.w.names()
        self.start = T0 - 7 * 600

    def test_sources_sum_to_the_pot_and_name_claims_and_renewals(self):
        a = self.w.keys[0]
        self.assertEqual(self.n.add(self.w.claim(0, "dauer")), "new")
        fee = self.w.ledgers[0].pay(N.FEE_TO, price_of("dauer"))
        self.assertEqual(self.n.add(sr(a, "renew", "dauer", fee=fee)), "new")
        free = N.free_names(self.w.keys[2].id)[0]
        self.assertEqual(self.n.add(sr(self.w.keys[2], "claim", free)), "new")   # a free name pays nothing: no source
        pr = payout_round(T0, self.start, 600)
        src = self.n.pot_sources(pr, self.start, older=True)
        self.assertEqual(sorted(f["op"] for f in src), ["claim", "renew"])
        self.assertEqual({f["name"] for f in src}, {"dauer"})
        self.assertEqual(sum(f["amount"] for f in src), self.n.pot_fees(pr, self.start, older=True))
        self.assertEqual([self.n.pot_sources(x, self.start, older=True) for x in range(0, 30) if x != pr], [[]] * 29)

    def test_without_the_tag_no_source_like_no_fee(self):
        self.assertEqual(self.n.add(self.w.claim(0, "wanderer")), "new")
        self.assertEqual(sum(len(self.n.pot_sources(r, self.start)) for r in range(0, 30)), 0)


class FeeFrom(unittest.TestCase):
    def _rounds(self, src):
        r = rounds.Rounds.__new__(rounds.Rounds)
        r.start, r.round_s = 0, 600
        r.k = types.SimpleNamespace(names=types.SimpleNamespace(pot_sources=lambda *a, **k: src))
        r._whole = lambda: True
        return r

    def test_the_event_names_claims_renewals_and_the_rest(self):
        src = [{"name": f"n{i}", "op": "claim" if i % 2 else "renew", "amount": 100 - i} for i in range(7)]
        out = self._rounds(src)._fee_from(5, sum(f["amount"] for f in src) + 40)
        self.assertEqual((out["claims"], out["renewals"]), (3, 4))
        self.assertEqual(len(out["names"]), 5)          # at most five names, largest first
        self.assertEqual(out["names"][0], {"name": "n0", "op": "renew", "amount": "100"})
        self.assertEqual(out["other"], "40")            # what the certified pot holds beyond the names this node knows

    def test_no_fees_no_field(self):
        self.assertEqual(self._rounds([{"name": "x", "op": "claim", "amount": 5}])._fee_from(5, 0), {})

    def test_a_broken_names_view_still_settles(self):
        r = self._rounds([])
        r.k = types.SimpleNamespace(names=types.SimpleNamespace(pot_sources=lambda *a, **k: 1 / 0))
        self.assertEqual(r._fee_from(5, 9), {"claims": 0, "renewals": 0, "names": [], "other": "9"})


if __name__ == "__main__":
    unittest.main()
