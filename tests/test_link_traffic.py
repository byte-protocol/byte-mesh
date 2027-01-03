"""Traffic profile of a link: bytes per message type (release watch run 4, checklist rows R27/R28).

A phone on mobile data pays for every frame with battery and data volume. The eco beat (0.135) bundles the signs of life,
but the measured drain of phone A stayed at 9-16 %/h with 0.137, so the next step needs to know WHAT a link carries.
Every Link counts whole frames per message type in both directions; `Link.traffic()` folds the table for the status API.
"""
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.link import Link  # noqa: E402


def pair():
    """Two Links over a socketpair with mirrored keys, as after a handshake (no network, no node)."""
    a, b = socket.socketpair()
    k1, k2 = os.urandom(32), os.urandom(32)
    la = Link(a, "internet", {"id": "b" * 64, "name": "B"}, k1, k2, "pair")
    lb = Link(b, "internet", {"id": "a" * 64, "name": "A"}, k2, k1, "pair")
    return la, lb


class LinkTraffic(unittest.TestCase):
    def test_counts_per_type_both_directions_and_sums_match(self):
        la, lb = pair()
        try:
            la.send({"type": "offers", "n": 1}, b"x" * 1000)
            la.send({"type": "offers", "n": 2}, b"x" * 500)
            la.send({"type": "hb"})
            la.send({"n": 3})   # no type: booked under "?"
            got = [lb.receive() for _ in range(4)]
            self.assertEqual([h.get("type") for h, _ in got], ["offers", "offers", "hb", None])
            self.assertEqual(set(la.types_out), {"offers", "hb", "?"})
            self.assertEqual(la.types_out, lb.types_in)   # the receiver books the same frame sizes
            self.assertEqual(sum(la.types_out.values()), la.bytes_out)
            self.assertEqual(sum(lb.types_in.values()), lb.bytes_in)
            self.assertGreater(la.types_out["offers"], 1500)
            self.assertLess(la.types_out["hb"], 200)
            self.assertEqual(lb.types_out, {})
            self.assertEqual(la.types_in, {})
            lb.send({"type": "pong"})
            la.receive()
            self.assertEqual(set(la.types_in), {"pong"})
        finally:
            la.close()
            lb.close()

    def test_traffic_folds_to_top_entries_and_other(self):
        la, lb = pair()
        try:
            for i in range(12):
                la.send({"type": f"t{i:02d}"}, b"y" * (10 * (i + 1)))
            for _ in range(12):
                lb.receive()
            prof = la.traffic(top=3)
            self.assertEqual(list(prof["out"])[:3], ["t11", "t10", "t09"])
            self.assertIn("other", prof["out"])
            self.assertEqual(sum(prof["out"].values()), la.bytes_out)
            self.assertEqual(prof["in"], {})
            self.assertEqual(sum(lb.traffic()["in"].values()), lb.bytes_in)
            self.assertNotIn("other", la.traffic(top=12)["out"])
        finally:
            la.close()
            lb.close()

    def test_status_api_lists_traffic(self):
        """The node's status answer names bytes_out, bytes_in and the profile for every open link (node.py)."""
        import inspect
        from mesh import node as nodemod
        src = inspect.getsource(nodemod.Node.status)
        for key in ('"bytes_out": l.bytes_out', '"bytes_in": l.bytes_in', '"traffic": l.traffic()'):
            self.assertIn(key, src)


if __name__ == "__main__":
    unittest.main()
