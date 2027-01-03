"""Tests (audit 11.12.2026): route search cannot be hijacked by a negative price and cannot explode on a dense or
forged map. Pure functions, no network.
    python -m pytest tests/test_route_guard.py"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import route_selection as rs  # noqa: E402


def topo_from(edge_list, prices):
    t = {k: {"name": k, "price": p, "links": []} for k, p in prices.items()}
    for a, b, kind, kbit in edge_list:
        t[a]["links"].append({"to": b, "kind": kind, "kbit": kbit, "rtt_ms": 20})
        t[b]["links"].append({"to": a, "kind": kind, "kbit": kbit, "rtt_ms": 20})
    return t


class RouteGuard(unittest.TestCase):
    def test_negative_price_relay_is_never_chosen(self):
        # S - Good - Z costs 1:1; S - Evil - Z announces -1000 to pull all traffic through itself
        t = topo_from([("S", "Good", "wifi", 50000), ("Good", "Z", "wifi", 50000),
                       ("S", "Evil", "wifi", 50000), ("Evil", "Z", "wifi", 50000)],
                      {"S": 0, "Good": 100, "Evil": -1000, "Z": 0})
        ways = rs.routes(t, "S", "Z")
        self.assertEqual(ways, [["Good", "Z"]])
        for bad in ("5", 1.5, True, None, -1):
            t["Evil"]["price"] = bad
            self.assertEqual(rs.routes(t, "S", "Z"), [["Good", "Z"]], repr(bad))
        for ok in (0, 1, 50, 99):   # free, and since 0.76 a wage below 1:1 (owner 12.12. 10:57)
            t["Evil"]["price"] = ok
            self.assertEqual(sorted(rs.routes(t, "S", "Z")), [["Evil", "Z"], ["Good", "Z"]], repr(ok))

    def test_negative_destination_price_is_clamped(self):
        t = topo_from([("S", "Z", "wifi", 50000)], {"S": 0, "Z": 0})
        self.assertEqual(rs.evaluate(t, "S", ["Z"], -50, 1000)["price_per_byte"], 0)

    def test_dense_map_is_bounded(self):
        # 60 nodes, every one linked to every other: about 60^4 loop-free routes of up to 5 hops without a limit
        names = [f"N{i}" for i in range(60)]
        edges = [(a, b, "wifi", 50000) for i, a in enumerate(names) for b in names[i + 1:]]
        t = topo_from(edges, {n: 0 for n in names})
        t0 = time.time()
        ways = rs.routes(t, "N0", "N59")
        self.assertLess(time.time() - t0, 5)
        self.assertLessEqual(len(ways), rs.MAX_ROUTES)
        self.assertIn(["N59"], ways)                      # the direct route is always found first (breadth first)
        self.assertTrue(all(len(w) <= rs.MAX_HOPS and len(set(w)) == len(w) and "N0" not in w for w in ways))


if __name__ == "__main__":
    unittest.main()
