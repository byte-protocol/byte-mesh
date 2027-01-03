"""Tests: ranking protection (mesh/rank_guard.py) and the attack simulation (sim/ranking_sim.py). Offline.

python -m unittest tests.test_rank_guard -v
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sim"))
from mesh import rank_guard as rg  # noqa: E402
import ranking_sim as sim  # noqa: E402


class UnitTest(unittest.TestCase):
    def test_cluster_first_publisher_wins(self):
        files = {"orig": (0xFFFF0000FFFF0000, 1), "copy": (0xFFFF0000FFFF0000, 5), "similar": (0xFFFF0000FFFF0007, 6),
                 "other": (0x0123456789ABCDEF, 2)}
        c = rg.cluster_files(files)
        self.assertEqual(c["copy"], "orig")
        self.assertEqual(c["similar"], "similar")      # similar is NOT merged (no false alarms), later step
        self.assertEqual(c["other"], "other")

    def test_unconnected_nodes_have_no_trust(self):
        edges = {("s", "a"): 3, ("a", "b"): 2, ("x", "y"): 9, ("y", "z"): 9, ("z", "x"): 9}
        t = rg.trust(edges, ["s"])
        self.assertGreater(t["b"], 0)
        self.assertEqual(t.get("x", 0), 0)

    def test_repeat_and_clickaway_count_nothing(self):
        files = {"f": (1, 0)}
        rec = [{"file": "f", "sender": "s", "receiver": "r", "day": 5, "dwell": 1.0, "group": "g"}] * 10
        one = rg.Guard().scores(rec, files, {"r": 1.0, "s": 1.0}, 5)["f"]
        self.assertAlmostEqual(one, 1.0)                       # log2(1 + 1)
        rec2 = [dict(rec[0], dwell=0.0)]
        self.assertNotIn("f", rg.Guard().scores(rec2, files, {"r": 1.0, "s": 1.0}, 5))

    def test_untrusted_receiver_counts_zero(self):
        files = {"f": (1, 0)}
        rec = [{"file": "f", "sender": "s", "receiver": "r%d" % i, "day": 5, "dwell": 1.0, "group": "g%d" % i}
               for i in range(100)]
        self.assertEqual(rg.Guard().scores(rec, files, {}, 5), {})

    def test_self_delivery_ignored(self):
        files = {"f": (1, 0)}
        rec = [{"file": "f", "sender": "a", "receiver": "a", "day": 5, "dwell": 1.0}]
        self.assertEqual(rg.Guard().scores(rec, files, {"a": 1.0}, 5), {})

    def test_decay(self):
        files = {"f": (1, 0)}
        rec = [{"file": "f", "sender": "s", "receiver": "r%d" % i, "day": 0, "dwell": 1.0, "group": "g%d" % i}
               for i in range(20)]
        w = {"r%d" % i: 1.0 for i in range(20)}
        w["s"] = 1.0
        new = rg.Guard().scores(rec, files, w, 0)["f"]
        old = rg.Guard().scores(rec, files, w, 28)["f"]
        self.assertLess(old, new)


def flow(pairs, trust=1.0, day=5):
    """pairs: (sender, receiver); every node weighs `trust`. Score of the one file."""
    files = {"f": (1, 0)}
    rec = [{"file": "f", "sender": a, "receiver": b, "day": day, "dwell": 1.0, "group": b} for a, b in pairs]
    nodes = {n: trust for p in pairs for n in p}
    return rg.Guard().scores(rec, files, nodes, day).get("f", 0.0)


class NetFlowTest(unittest.TestCase):
    def test_chain_and_ring_are_worth_almost_nothing(self):
        n = ["n%d" % i for i in range(60)]
        chain = flow(list(zip(n, n[1:])))
        ring = flow(list(zip(n, n[1:])) + [(n[-1], n[0])])
        spread = flow([(n[i // 3], n[i]) for i in range(1, 60)])
        self.assertLess(chain, 1.5)
        self.assertEqual(ring, 0.0)
        self.assertGreater(spread, chain * 3)

    def test_one_hub_gets_only_log_credit(self):
        hub = flow([("h", "r%d" % i) for i in range(100)])
        tree = flow([("n%d" % (i // 4), "n%d" % i) for i in range(1, 101)])
        self.assertLess(hub, tree)

    def test_star_of_fresh_fakes_is_weighted_away(self):
        self.assertLess(flow([("fk", "f%d" % i) for i in range(1500)], trust=0.0), 0.01)
        self.assertEqual(rg.Guard(("netflow", "trust")).scores(
            [{"file": "f", "sender": "fk", "receiver": "f%d" % i, "day": 5} for i in range(1500)], {"f": (1, 0)}, {"fk": 1.0}, 5), {})


class SimulationTest(unittest.TestCase):
    OPEN = {"rented", "rented_hub", "variants", "burst"}     # rented REAL nodes that imitate organic spreading: known limit

    def test_protected_beats_every_attack(self):
        for seed in (7, 11, 23):
            for attacks in [[a] for a in sim.ATTACKS if a not in self.OPEN]:
                w = sim.build(attacks, seed)
                p = sim.evaluate(w, rg.ALL)
                self.assertGreaterEqual(p["p10"], 0.9, (seed, attacks, p))
                self.assertLessEqual(p["spam_top10"], 1, (seed, attacks, p))
                self.assertFalse(p["stolen_over_original"], (seed, attacks))

    def test_open_attacks_do_not_steal_the_original(self):
        for a in self.OPEN:
            self.assertFalse(sim.evaluate(sim.build([a]), rg.ALL)["stolen_over_original"], a)

    def test_naive_is_broken_by_the_combined_attack(self):
        w = sim.build(sim.ATTACKS)
        self.assertLessEqual(sim.evaluate(w, ())["p10"], 0.2)

    def test_clean_world_unchanged(self):
        w = sim.build([])
        self.assertGreaterEqual(sim.evaluate(w, rg.ALL)["p10"], 0.9)


if __name__ == "__main__":
    unittest.main()
