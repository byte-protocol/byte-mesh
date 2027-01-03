"""Network map: cells only for sharing nodes, totals for all, small groups hidden, offers carry only a rough cell."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


class MapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        a = make_config(cls.dir, "A", 18591, connect=[{"host": "127.0.0.1", "port": 18571, "kind": "wifi"}])
        b = make_config(cls.dir, "B", 18592, listen=[{"host": "127.0.0.1", "port": 18571, "kind": "wifi"}])
        c = make_config(cls.dir, "C", 18593, connect=[{"host": "127.0.0.1", "port": 18571, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("A", a), ("B", b), ("C", c))}
        g = create_genesis("map-test", [[x.account.id, 1000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            x.start()
        t0 = time.time()
        while time.time() - t0 < 30 and not all(len(x.topo) == 3 for x in cls.k.values()):
            time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.stop() if hasattr(x, "stop") else None
        shutil.rmtree(cls.dir, ignore_errors=True)

    def settle(self, n, pred):
        t0 = time.time()
        while time.time() - t0 < 15:
            if pred(self.k[n].map_data()):
                return
            time.sleep(0.3)

    def test_map(self):
        a, b, c = self.k["A"], self.k["B"], self.k["C"]
        d = a.map_data()
        self.assertEqual((d["node"], d["cells"]), (3, []))           # totals yes, cells no without own opt-in
        self.assertEqual(a.status()["network_id"], a.ledger.network)
        with self.assertRaises(ValueError):
            a.map_share([46.5, 8.1])                                     # exact-looking coordinates are refused
        a.map_share([46, 8])
        self.settle("A", lambda m: m["regions"] >= 1)
        d = a.map_data()
        self.assertEqual(d["cells"], [[46, 8, 1]])                      # own cell always, others hidden: B and C do not share
        self.assertEqual(b.map_data()["cells"], [])                     # B did not opt in: sees no cells
        b.map_share([46, 8]); c.map_share([46, 8])
        self.settle("A", lambda m: m["cells"] and m["cells"][0][2] == 3)
        self.assertEqual(a.map_data()["cells"], [[46, 8, 3]])
        self.assertEqual(a.map_data()["regions"], 1)
        self.assertNotIn("ip", str(a.topo[a.signing_key.id]).lower().replace("kind", ""))
        a.map_share(None)
        self.assertEqual(a.map_data()["cells"], [])


if __name__ == "__main__":
    unittest.main()
