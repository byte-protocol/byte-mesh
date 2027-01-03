"""Internet as a transport (owner 11.12. 21:42/21:46) and "Share my internet" (21:26):
- off: no route over an edge of kind "internet" (any profile, any checkbox), no link over the internet (kind "internet"
  or a public peer address) is dialed or accepted, open internet links close at the switch, no seed is touched;
- the own exit is never the owner's own way out; GET /api/status carries internet_transport, internet, gateway, exit;
  POST /api/exit and POST /api/settings {"internet_transport"} work over the real app interface.

python -m unittest tests.test_internet_transport -v
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import types
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby, pricing, route_selection as rs  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.05)
    return False


def stop(*nodes):
    for x in nodes:
        x.running = False
        for l in list(x.links.values()):
            l.close()


def offer(nid, links, exit_=None):
    return {"id": nid, "name": nid, "price": 0, "exit": exit_, "links": [{"to": t, "kind": k} for t, k in links]}


class Routes(unittest.TestCase):
    """A route whose only way is an internet edge is never chosen while internet_transport is off."""
    TOPO = {"A": offer("A", [("G", "internet")]), "G": offer("G", [("A", "internet")], {"price": 0})}

    def test_internet_only_route_not_chosen(self):
        for profile in ("cheapest", "fast"):
            on = rs.allowed_kinds(profile, {"internet": True}, True)
            off = rs.allowed_kinds(profile, {"internet": True}, False)   # checkbox on, setting off: the setting wins
            self.assertIn("internet", on)
            self.assertNotIn("internet", off)
            self.assertEqual(rs.routes(self.TOPO, "A", "G", on), [["G"]])
            self.assertEqual(rs.routes(self.TOPO, "A", "G", off), [])
            self.assertIsNone(rs.choose([], profile)["chosen"])

    def test_far_internet_edge_also_blocked(self):
        """A -wifi- B -internet- G: the internet leg is two hops away, still no route."""
        topo = {"A": offer("A", [("B", "wifi")]), "B": offer("B", [("A", "wifi"), ("G", "internet")]),
                "G": offer("G", [("B", "internet")], {"price": 0})}
        self.assertEqual(rs.routes(topo, "A", "G", rs.allowed_kinds("cheapest", None, True)), [["B", "G"]])
        self.assertEqual(rs.routes(topo, "A", "G", rs.allowed_kinds("cheapest", None, False)), [])


class Links(unittest.TestCase):
    """A listens over "internet" and over Wi-Fi (both on 127.0.0.1, like a seed/tunnel and a local link)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        cls.a = Node(make_config(o, "A", 19881, listen=[{"host": "127.0.0.1", "port": 19871, "kind": "internet"},
                                                         {"host": "127.0.0.1", "port": 19872, "kind": "wifi"}],
                                 exit={"active": True, "price": 0}))
        cls.b = Node(make_config(o, "B", 19882, connect=[{"host": "127.0.0.1", "port": 19871, "kind": "internet"}]))
        cls.c = Node(make_config(o, "C", 19883, connect=[{"host": "127.0.0.1", "port": 19872, "kind": "wifi"}]))
        for x in (cls.a, cls.b, cls.c):
            x.start()
        assert wait(lambda: cls.b.signing_key.id in cls.a.links and cls.c.signing_key.id in cls.a.links, 20)

    @classmethod
    def tearDownClass(cls):
        stop(cls.a, cls.b, cls.c)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def open_kinds(self, x):
        return sorted(l.kind for l in x.links.values() if l.open)

    def test_1_switch_off_closes_and_refuses(self):
        a, b, c = self.a, self.b, self.c
        self.assertEqual(self.open_kinds(a), ["internet", "wifi"])
        # the exit A is reachable for B over the internet edge while it is a transport
        assert wait(lambda: a.signing_key.id in b.topo and b.signing_key.id in a.topo, 10)
        assert wait(lambda: b.gateway_state()["reachable"], 10)
        self.assertEqual(b.gateway_state(), {"reachable": True, "name": "A", "via": "internet", "usable": True, "note": None})
        b.settings({"internet_transport": False})
        self.assertFalse(b.internet_transport)
        with open(b.config_path, encoding="utf-8") as f:
            self.assertIs(json.load(f)["internet_transport"], False)   # persistent
        self.assertTrue(wait(lambda: a.signing_key.id not in b.links or not b.links[a.signing_key.id].open, 5))
        self.assertFalse(b.gateway_state()["reachable"])                # no route over the internet edge any more
        self.assertEqual(b.routes_for("browse", {"type": "web"}, 3000)["chosen"], None)
        time.sleep(5)                                                   # B's _connect loop does not dial again
        self.assertFalse(any(l.open for l in b.links.values()))
        self.assertTrue(any(e["type"] == "settings" and "Internet as a transport off" in e["text"] for e in b.events))
        # C over Wi-Fi is untouched by A's setting; A switched off refuses the incoming internet link of B
        a.settings({"internet_transport": False})
        b.settings({"internet_transport": True})
        time.sleep(6)
        self.assertEqual(self.open_kinds(a), ["wifi"])
        self.assertTrue(any(e["type"] == "refused" and "Internet as a transport is off" in e["text"] for e in a.events))
        a.settings({"internet_transport": True})
        self.assertTrue(wait(lambda: self.open_kinds(a) == ["internet", "wifi"], 15))

    def test_2_new_link_refused_directly(self):
        """The guard sits in _new_link: every path (listen, connect, surroundings scan, own devices) goes through it."""
        x = self.c
        x.cfg["internet_transport"] = False
        try:
            s1, s2 = socket.socketpair()
            x._new_link(s1, True, "internet", "seed:1")
            self.assertEqual(s1.fileno(), -1)                         # closed, no handshake started
            s2.close()
            fake = types.SimpleNamespace(getpeername=lambda: ("8.8.8.8", 8477))
            self.assertTrue(x._over_internet("wifi", fake))           # public peer address = over the internet
            self.assertFalse(x._over_internet("wifi", types.SimpleNamespace(getpeername=lambda: ("192.168.1.5", 1))))
            self.assertFalse(x._over_internet("bluetooth", types.SimpleNamespace(getpeername=lambda: ("127.0.0.1", 1))))
            boot = nearby.BootstrapDriver(x, seeds=[{"host": "127.0.0.1", "port": 1}])
            self.assertFalse(boot.present())
            self.assertEqual(boot.scan(), [])
            self.assertFalse(x.nearby.allows_kind("internet"))
        finally:
            x.cfg["internet_transport"] = True

    def test_2b_user_picks_the_gateway(self):
        """target.node names the gateway the user chose in the app: only that exit is a destination (12.12. 13:45: the
        phone asked for the PC as gateway and the node still took the cheaper everyday phone)."""
        a, b, c = self.a, self.b, self.c
        c.set_exit(True, price=0)
        try:
            assert wait(lambda: bool(b.topo.get(c.signing_key.id, {}).get("exit")), 15)
            r = b.routes_for("browse", {"type": "web", "node": c.signing_key.id}, 3000)
            self.assertTrue(r["chosen"], r.get("note"))
            self.assertEqual(r["chosen"]["hops"][-1], c.signing_key.id)
            self.assertTrue(all(w["hops"][-1] == c.signing_key.id for w in r["list"]))
            r = b.routes_for("browse", {"type": "web", "node": a.signing_key.id}, 3000)
            self.assertEqual(r["chosen"]["hops"], [a.signing_key.id])
            r = b.routes_for("browse", {"type": "web"}, 3000)   # no choice: every exit stays a candidate
            self.assertEqual(sorted({w["hops"][-1] for w in r["list"]}), sorted([a.signing_key.id, c.signing_key.id]))
            self.assertIn("usable", b.gateway_state())
        finally:
            c.set_exit(False)

    def test_3_own_exit_never_used_by_owner(self):
        a = self.a
        self.assertTrue(a.exit_state()["active"])
        r = a.routes_for("browse", {"type": "web"}, 3000)
        self.assertTrue(all(c["hops"][-1] != a.signing_key.id for c in r["list"]))
        self.assertFalse(a.gateway_state()["reachable"])   # B and C share nothing: only A's own exit exists


class Api(unittest.TestCase):
    """Over the real app interface (token header), no neighbours."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        cls.k = Node(make_config(o, "Solo", 19884, exit=None))   # exit=None: a device that never chose (factory default)
        cls.srv = app_server(cls.k)
        import threading
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        stop(cls.k)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def call(self, path, body=None):
        rq = urllib.request.Request(f"http://127.0.0.1:19884{path}", data=None if body is None else json.dumps(body).encode(),
                                    headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(rq, timeout=10).read())

    def test_status_and_switches(self):
        s = self.call("/api/status")
        self.assertIs(s["internet_transport"], True)
        self.assertEqual(set(s["internet"]), {"up", "via"})
        self.assertEqual(s["gateway"], {"reachable": False, "name": None, "via": None, "usable": False, "note": None})
        # a node that never chose: the gateway is ON from the factory (owner 21.12.2026 17:36, pricing.GATEWAY_DEFAULT_ON) and
        # works as soon as relaying is on (this test config relays: pause_relay False)
        self.assertIs(s["exit"]["active"], True)
        self.assertIs(s["exit"]["on"], True)
        s = self.call("/api/exit", {"on": True})
        self.assertEqual((s["exit"]["active"], s["exit"]["free"], s["exit"]["price"]), (True, False, 101 * pricing.RATE_BASE // 100))   # gateway: 1:1 + 1 % on top (owner 23:17)
        s = self.call("/api/exit", {"on": True, "markup": 7})                    # 1:1 + 7 % (docs/PRICING.md)
        self.assertEqual((s["exit"]["markup"], s["exit"]["free"], s["exit"]["price"]), (7, False, 107 * pricing.RATE_BASE // 100))
        self.assertEqual(self.k.offer()["exit"]["price"], 107 * pricing.RATE_BASE // 100)
        s = self.call("/api/exit", {"on": True, "price": 7})                     # an older app: price = percent
        self.assertEqual(s["exit"]["price"], 107 * pricing.RATE_BASE // 100)
        s = self.call("/api/exit", {"on": False})
        self.assertIs(s["exit"]["active"], False)
        self.assertIsNone(self.k.offer()["exit"])
        s = self.call("/api/settings", {"internet_transport": False})
        self.assertIs(s["internet_transport"], False)
        self.k.cfg["update_url"] = "http://127.0.0.1:9/"   # never fetched while the setting is off
        self.k.update_check()
        self.assertIn("Internet as a transport is off", self.k.updates.error)
        del self.k.cfg["update_url"]
        s = self.call("/api/settings", {"internet_transport": True})
        self.assertIs(s["internet_transport"], True)

    def test_own_internet_display(self):
        self.k.online = False
        self.assertEqual(self.k.own_internet(), {"up": False, "via": None})
        self.k.online = True
        self.assertIn(self.k.own_internet()["via"], ("wifi", "cable", "mobile", None))
        self.k.online = False


if __name__ == "__main__":
    unittest.main()
