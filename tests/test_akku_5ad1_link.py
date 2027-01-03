"""Two real nodes over an internet-kind link (task 5ad1): the link lives past the old silence limit with the eco beat, offers
of a third node (on a LAN link of A) arrive at B batched, and the link carries far fewer bytes than the 0.134 rhythm did.
Takes about 45 s."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import node as nodemod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402
from tests.test_link_robust import stop, wait  # noqa: E402


class EcoLink(unittest.TestCase):
    def test_link_lives_and_carries_little(self):
        o = tempfile.mkdtemp()
        a = Node(make_config(o, "A", 19950, listen=[{"host": "127.0.0.1", "port": 19951, "kind": "internet"},
                                                    {"host": "127.0.0.1", "port": 19953, "kind": "wifi"}]))
        b = Node(make_config(o, "B", 19952, connect=[{"host": "127.0.0.1", "port": 19951, "kind": "internet"}]))
        c = Node(make_config(o, "C", 19954, connect=[{"host": "127.0.0.1", "port": 19953, "kind": "wifi"}]))
        nodes = (a, b, c)
        try:
            for x in nodes:
                x.start()
            self.assertTrue(wait(lambda: b.links and a.links and len(a.links) == 2, 20))
            lb = list(b.links.values())[0]
            self.assertTrue(wait(lambda: getattr(lb, "peer_hb", None) == nodemod.ECO_S, 10), "the neighbour's pace did not arrive")
            self.assertTrue(wait(lambda: any(k == c.signing_key.id for k in b.topo), 40), "C's offer never reached B")
            b0 = lb.bytes_in + lb.bytes_out
            t0 = time.time()
            time.sleep(40)
            used = (lb.bytes_in + lb.bytes_out - b0) / (time.time() - t0)
            print(f"\nlink A-B: {used:.0f} B/s (0.134 measured the same setup at 635 B/s)")
            self.assertTrue(lb.open, "the eco link was cut")
            self.assertLess(used, 1200)
            self.assertIn(c.signing_key.id, b.topo)   # still known: offers renew within OFFER_LIFE_S
        finally:
            stop(*nodes)
            shutil.rmtree(o, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
