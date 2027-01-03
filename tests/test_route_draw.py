"""The lot decides who may forward (owner 26.12.2026 17:56-17:59, task b4d1, docs/REWARD.md §32): route_selection.draw_route.

- Deterministic: same candidates, seed and key give the same route; another key can give another.
- The sender can not rank its own relays: the lot picks among the routes of the price window.
- Speed class is a wish: the lot draws only among routes that reach it; with none (the village: Bluetooth, ESP32) it falls
  back to ALL routes, so a slow relay is never excluded from the network.
- Every relay keeps its own price: a route over a relay that asks far more is outside the window and is not drawn.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import route_selection as rs  # noqa: E402


def route(name, rate, kbit, hops=2):
    return {"hops": [name, "dest"][:hops], "rate": rate, "bottleneck_kbit": kbit, "duration_ms": 100, "separate": True}


class Draw(unittest.TestCase):
    def test_deterministic_and_key_dependent(self):
        cs = [route(f"r{i}", 100, 5000) for i in range(8)]
        a = rs.draw_route(cs, b"seed", "k1")["chosen"]
        self.assertEqual(a, rs.draw_route(cs, b"seed", "k1")["chosen"])
        picked = {rs.draw_route(cs, b"seed", f"k{i}")["chosen"]["hops"][0] for i in range(200)}
        self.assertEqual(len(picked), 8, "every relay of the pool is drawn in the long run")

    def test_class_is_a_wish_and_the_draw_stays_inside_it(self):
        fast = [route(f"f{i}", 100, 5000) for i in range(3)]
        slow = [route(f"s{i}", 100, 30) for i in range(3)]
        for i in range(100):
            d = rs.draw_route(fast + slow, b"s", f"k{i}", "video")
            self.assertFalse(d["fallback"])
            self.assertTrue(d["chosen"]["hops"][0].startswith("f"), "a slow relay is never drawn for a path that needs video")
        self.assertEqual(rs.route_class(slow[0]), "text")
        self.assertEqual(rs.route_class(fast[0]), "video")

    def test_village_falls_back_to_all_slow_relays(self):
        slow = [route(f"s{i}", 100, 30) for i in range(4)]   # Bluetooth / ESP32 only
        d = rs.draw_route(slow, b"s", "k", "video")
        self.assertTrue(d["fallback"])
        self.assertIsNotNone(d["chosen"])
        self.assertEqual({rs.draw_route(slow, b"s", f"k{i}", "video")["chosen"]["hops"][0] for i in range(100)}, {"s0", "s1", "s2", "s3"})
        self.assertIsNone(rs.draw_route([], b"s", "k")["chosen"])

    def test_every_relay_keeps_its_own_price(self):
        cheap = [route(f"c{i}", 100, 5000) for i in range(3)]
        dear = [route("dear", 1100, 5000)]
        for i in range(100):
            self.assertNotEqual(rs.draw_route(cheap + dear, b"s", f"k{i}")["chosen"]["hops"][0], "dear")

    def test_choose_with_lot_ignores_the_senders_ranking(self):
        cs = [route(f"r{i}", 100, 5000) for i in range(6)]
        firsts = {rs.choose(cs, "cheapest", lot=(b"s", f"k{i}", "text"))["chosen"]["hops"][0] for i in range(100)}
        self.assertGreater(len(firsts), 1, "the sender's ranking would always give the same route")
        self.assertTrue(rs.choose(cs, lot=(b"s", "k"))["lot"])


if __name__ == "__main__":
    unittest.main()
