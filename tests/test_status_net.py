"""The Home «Devices» sheet reads `net` from /api/status (app 0.106, task f4c1): devices, relays, exits the node knows."""
import json, os, tempfile, unittest


class StatusNet(unittest.TestCase):
    def test_alone_node_counts_itself(self):
        from mesh.node import Node
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "A.json")
            json.dump({"name": "A", "data_dir": os.path.join(d, "A"), "join_key": "11" * 32, "token": "t", "app_port": 0,
                       "privacy": {"relays": 0}, "network": "testnet"}, open(cfg, "w"))
            n = Node(cfg)
            st = n.status()
            self.assertEqual(st["net"], {"nodes": 1, "relays": 0, "exits": 0})
            # two offers heard: one relay with links and an exit, one paused relay
            n.topo["b" * 64] = {"id": "b" * 64, "name": "B", "links": [{"to": "c"}], "exit": {"price": 0}, "time": 0}
            n.topo["c" * 64] = {"id": "c" * 64, "name": "C", "links": [{"to": "b"}], "relay_paused": True, "time": 0}
            self.assertEqual(n.status()["net"], {"nodes": 3, "relays": 1, "exits": 1})
            self.assertNotIn("B", json.dumps(st["net"]))   # counts only, never a name


if __name__ == "__main__":
    unittest.main()
