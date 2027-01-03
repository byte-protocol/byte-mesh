"""Classic Bluetooth way inside the node (mesh/bt_rfcomm.py): addresses, learning over a link, link kind "bluetooth".

The radio itself is tested on the real devices (PC <-> Ultrabook, docs/NEARBY.md); here a socket pair stands in for RFCOMM.
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import bt_rfcomm, nearby  # noqa: E402
from mesh.node import Node  # noqa: E402

ALL_WAYS = list(nearby.WAYS)


def wait(cond, secs=15, step=0.1):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Pieces(unittest.TestCase):
    def test_norm(self):
        self.assertEqual(bt_rfcomm.norm("aa-bb-cc-00-00-01"), "AA:BB:CC:00:00:01")
        self.assertEqual(bt_rfcomm.norm("aabbcc000001"), "AA:BB:CC:00:00:01")
        self.assertEqual(bt_rfcomm.norm("00:00:00:00:00:00"), "")
        self.assertEqual(bt_rfcomm.norm("hello"), "")

    def test_chunks(self):
        sent = []

        class S:
            def sendall(self, d):
                sent.append(len(d))
        bt_rfcomm.ChunkSock(S()).sendall(b"x" * 10000)
        self.assertEqual(sent, [4096, 4096, 1808])


class InNode(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-bt-")
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def node(self, name, mac):
        c = {"name": name, "data_dir": os.path.join(self.folder, name), "join_key": "44" * 32, "token": "t",
             "app_port": free_port(), "price": 0, "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": ALL_WAYS},
             "contacts_only": False, "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
             }
        p = os.path.join(self.folder, name + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(c, f)
        n = Node(p)
        n.nearby.drivers = {w: nearby.ExternalDriver(w) for w in ALL_WAYS}
        n.nearby.rfcomm = bt_rfcomm.Rfcomm(n)   # no radio in tests: own address set by hand, sync() never starts it
        n.nearby.rfcomm.own = mac
        self.nodes.append(n)
        return n

    def test_learn_over_wifi_then_link_over_bluetooth(self):
        a = self.node("PC", "AA:BB:CC:00:00:03")
        b = self.node("Ultrabook", "AA:BB:CC:00:00:01")
        port = free_port()
        b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        for n in self.nodes:
            n.start()
        # 1) over Wi-Fi each side learns the other's Bluetooth address, with id and name, and keeps it on disk
        self.assertTrue(wait(lambda: "AA:BB:CC:00:00:01" in a.nearby.rfcomm.peers and "AA:BB:CC:00:00:03" in b.nearby.rfcomm.peers))
        e = a.nearby.rfcomm.peers["AA:BB:CC:00:00:01"]
        self.assertEqual(e["id"], b.signing_key.id)
        self.assertEqual(e["name"], "Ultrabook")
        with open(os.path.join(a.data_dir, "bt-peers.json"), encoding="utf-8") as f:
            self.assertIn("AA:BB:CC:00:00:01", json.load(f))
        # 2) Wi-Fi gone (the owner switched it off): the same two devices link over the "RFCOMM" stream, kind bluetooth
        a.cfg["connect"].clear()
        for n in self.nodes:
            n.nearby.set_allowed(["bluetooth"])
        self.assertTrue(wait(lambda: not any(l.open for l in a.links.values())))
        x, y = socket.socketpair()
        b.attach_stream(bt_rfcomm.ChunkSock(y), False, "bluetooth", "bt AA:BB:CC:00:00:03")
        a.attach_stream(bt_rfcomm.ChunkSock(x), True, "bluetooth", "bt AA:BB:CC:00:00:01")
        self.assertTrue(wait(lambda: (a.links.get(b.signing_key.id) and a.links[b.signing_key.id].open)))
        st = a.status()
        self.assertEqual([(l["name"], l["kind"]) for l in st["links"]], [("Ultrabook", "bluetooth")])
        a.nearby.rfcomm.want = a.nearby.rfcomm.running = True
        s = a.nearby.rfcomm.state()
        self.assertEqual(s["line_state"], "on")
        self.assertIn("Ultrabook", s["line"])
        self.assertTrue(s["known"][0]["linked"])
        # 3) chat over the Bluetooth link
        self.assertTrue(wait(lambda: b.signing_key.id in a.topo, 10))
        a.send_chat(b.signing_key.id, "hallo \u00fcber Bluetooth")
        self.assertTrue(wait(lambda: any("Bluetooth" in str(m.get("text", "")) for m in b.chat), 15))

    def test_tie_break_higher_address_waits(self):
        a = self.node("PC", "AA:BB:CC:00:00:03")
        rf = a.nearby.rfcomm
        rf.learn("AA:BB:CC:00:00:01", "ab" * 32, "Ultrabook")
        started = []
        rf._dial = lambda mac, e: started.append(mac)
        import threading
        orig = threading.Thread

        class T:   # run the dial at once instead of in a thread
            def __init__(self, target, args, daemon):
                self.f, self.a = target, args

            def start(self):
                self.f(*self.a)
        bt_rfcomm.threading.Thread = T
        try:
            rf._round()
            self.assertEqual(started, [])            # my address is higher: wait for the other side first
            rf.peers["AA:BB:CC:00:00:01"]["missing"] = time.time() - 25
            rf._round()
            self.assertEqual(started, ["AA:BB:CC:00:00:01"])
        finally:
            bt_rfcomm.threading.Thread = orig

    def test_add_by_address(self):
        a = self.node("PC", "AA:BB:CC:00:00:03")
        self.assertFalse(a.nearby.rfcomm.learn("nonsense"))
        self.assertFalse(a.nearby.rfcomm.learn("AA:BB:CC:00:00:03"))   # never the own adapter
        self.assertTrue(a.nearby.rfcomm.learn("AA-BB-CC-00-00-01", name="Ultrabook", src="owner"))
        self.assertEqual(a.nearby.rfcomm.state()["known"][0]["address"], "AA:BB:CC:00:00:01")


if __name__ == "__main__":
    unittest.main()
