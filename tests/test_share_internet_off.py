"""«Share internet» (the gateway) off means really no internet traffic for others (owner 12.12.2026):
- on: a neighbour loads a real page through the gateway (example.com), the gateway fetches it;
- off: the offer carries no exit any more, the neighbour sees no gateway, a request sent anyway is refused and the gateway
  does not touch the internet (fetch counter unchanged), open streams of «Whole device over BYTE» end at once (the target
  sees its connection closed) and new ones are refused;
- the own BYTE hotspot never passes the system's internet to joiners while sharing is off (Windows Mobile Hotspot, Linux
  NetworkManager shared mode): it does not open, and an open one closes when sharing goes off.

python -m unittest tests.test_share_internet_off -v      (needs internet: example.com)
"""
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import hotspot as hs, internet_exit  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_hotspot import E2F1, FakeDriver, fake_node  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


class Gateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        g = make_config(o, "Gateway", 18930, exit={"active": True, "markup": 1, "free": False},
                        listen=[{"host": "127.0.0.1", "port": 18931, "kind": "wifi"}],
                        nearby={"on": False, "allowed": ["wifi", "lan"]})
        u = make_config(o, "Phone", 18932, connect=[{"host": "127.0.0.1", "port": 18931, "kind": "wifi"}],
                        nearby={"on": False, "allowed": ["wifi", "lan"]})
        cls.g, cls.u = Node(g), Node(u)
        gen = create_genesis("BYTE-share-off-test", [[x.account.id, 1_000_000_000] for x in (cls.g, cls.u)])
        for x in (cls.g, cls.u):
            x.set_genesis(gen)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        cls.fetches = []
        real = internet_exit.Fetcher.fetch

        def counting(self, url, *a, **k):
            if not url.startswith("http://byte.internal/"):
                cls.fetches.append(url)   # every real internet fetch of the gateway
            return real(self, url, *a, **k)
        internet_exit.Fetcher.fetch = counting
        cls.real_fetch = real
        t0 = time.time()
        while time.time() - t0 < 30 and not (cls.g.signing_key.id in cls.u.topo and cls.u.topo[cls.g.signing_key.id].get("exit")):
            time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        internet_exit.Fetcher.fetch = cls.real_fetch
        for x in (cls.g, cls.u):
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def exits_seen(self):
        return [e for e in self.u.targets()["exits"] if e["node"] == self.g.signing_key.id]

    def test_1_on_then_off(self):
        self.g.set_exit(True)
        t0 = time.time()
        while time.time() - t0 < 10 and not self.exits_seen():
            time.sleep(0.2)
        self.assertTrue(self.exits_seen(), "the phone sees the gateway while sharing is on")
        r = self.u.browse({"type": "web", "max_response": 200000}, "https://example.com/", "reader_mode")
        self.assertIn("Example Domain", r["html"])
        self.assertEqual(r["stat"]["route"], ["Phone", "Gateway"])
        on_fetches = len(self.fetches)
        self.assertGreaterEqual(on_fetches, 1)

        # a whole-device stream of the phone is open at the gateway (target: a local test server standing in for the web)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        closed = threading.Event()

        def target():
            c, _ = srv.accept()
            c.settimeout(10)
            try:
                while c.recv(100):
                    pass
            except OSError:
                pass
            closed.set()
        threading.Thread(target=target, daemon=True).start()
        self.g.streams.connect = lambda host, port: socket.create_connection(srv.getsockname(), timeout=5)
        lid = self.u.signing_key.id
        head, _ = self.g.streams.handle({"op": "open", "host": "example.com", "port": 443}, lid)
        self.assertEqual(self.g.streams.state()["open"], 1)

        s = self.g.set_exit(False)
        self.assertFalse(s["exit"]["active"])
        self.assertIsNone(self.g.offer()["exit"], "the offer carries no exit any more")
        self.assertTrue(closed.wait(5), "the open stream to the internet ended at once")
        self.assertEqual(self.g.streams.state()["open"], 0)
        t0 = time.time()
        while time.time() - t0 < 10 and self.exits_seen():
            time.sleep(0.2)
        self.assertFalse(self.exits_seen(), "the phone no longer sees a gateway")
        with self.assertRaises(Exception) as e:   # the phone has no exit to pick: refused before anything is sent
            self.u.browse({"type": "web", "max_response": 200000}, "https://example.com/", "reader_mode")
        self.assertTrue(str(e.exception))
        # a request that reaches the gateway anyway (old topology, a crafted onion): refused there, nothing fetched
        with self.assertRaises(Exception) as e2:
            self.g.streams.handle({"op": "io", "sid": head["sid"]}, lid)
        self.assertIn("unknown or closed", str(e2.exception))
        with self.assertRaises(Exception):
            self.u.browse({"type": "web", "node": self.g.signing_key.id, "max_response": 200000}, "https://example.com/",
                          "reader_mode", hops=[self.g.signing_key.id])
        self.assertEqual(len(self.fetches), on_fetches, "while sharing is off the gateway did not touch the internet")
        self.assertIn("Sharing my internet off", " ".join(e["text"] for e in self.g.events[-10:]))


class HotspotGuard(unittest.TestCase):
    """The own hotspot must not hand out the system's internet while «Share internet» is off."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.t = [1000.0]

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self, os_internet, exit_on):
        n = fake_node(self.folder, E2F1)
        n.cfg = {"exit": {"active": exit_on}}
        d = FakeDriver({})
        d.os_internet = os_internet
        h = hs.Hotspot(n, d)
        h.clock = lambda: self.t[0]
        return h, d, n

    def ticks(self, h, k=10):
        for _ in range(k):
            h.tick()
            self.t[0] += hs.TICK

    def test_no_hotspot_that_shares_the_system_internet(self):
        h, d, _ = self.make(os_internet=True, exit_on=False)
        self.ticks(h)
        self.assertFalse(h.state()["hosting"])
        self.assertNotIn("host_start", [c[0] for c in d.calls])
        self.assertIn(hs.LEAK_REASON, h.last[2])

    def test_hotspot_without_system_internet_still_opens(self):
        h, d, _ = self.make(os_internet=False, exit_on=False)
        self.ticks(h)
        self.assertTrue(h.state()["hosting"], "a hotspot without NAT (BYTE only) still opens")

    def test_sharing_on_never_hosts_either(self):
        """HART (owner 21.12.2026 18:39): guests never get the host's internet directly, only through BYTE: a hotspot
        that is the system's NAT (Windows ICS, NetworkManager shared) never opens, whatever Share internet says."""
        h, d, n = self.make(os_internet=True, exit_on=True)
        self.ticks(h)
        self.assertFalse(h.state()["hosting"])
        self.assertNotIn("host_start", [c[0] for c in d.calls])
        self.assertIn(hs.LEAK_REASON, h.last[2])

    def test_leaking_hotspot_left_open_is_closed(self):
        h, d, n = self.make(os_internet=True, exit_on=True)
        d.hosted = h.own_ssid; d.air[h.own_ssid] = {"pw": None, "dbm": -40}   # left open from an older version
        self.ticks(h, 1)
        self.assertFalse(h.state()["hosting"])
        self.assertIn("host_stop", [c[0] for c in d.calls])

    def test_guard_off_in_config(self):
        h, d, n = self.make(os_internet=True, exit_on=True)
        n.cfg["hotspot_internet_guard"] = False
        self.ticks(h)
        self.assertTrue(h.state()["hosting"])

    def test_drivers_say_what_they_do(self):
        self.assertTrue(hs.WindowsDriver.os_internet, "the Windows Mobile Hotspot shares the internet profile (ICS)")
        self.assertFalse(hs.Driver.os_internet)


if __name__ == "__main__":
    unittest.main()
