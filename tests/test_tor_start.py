"""The way to the start nodes through Tor (mesh/tor.py, 0.171, task a03b, 31.12.2026).

Why: a new device on the internet needs a published meeting place that shows nobody's address. The start list
(mesh/start_peers.json) names onion services; the node dials them through a SOCKS5 proxy (tor daemon, Orbot, Tor
Browser or its own tor). No network is touched here: a fake SOCKS5 proxy in the process stands in for Tor, and the
node's dialer is driven with mocks.
"""
import json
import os
import socket
import struct
import tempfile
import threading
import types
import unittest
from unittest import mock

from mesh import tor


class FakeSocks(threading.Thread):
    """A SOCKS5 proxy that accepts the no-auth greeting, records the requested name:port and bridges to `target`
    (host, port) or answers `reply` (a failure code)."""

    def __init__(self, target=None, reply=0):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(4)
        self.addr = self.s.getsockname()
        self.target, self.reply = target, reply
        self.asked = []
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            hdr = c.recv(2)
            n = c.recv(hdr[1])
            assert hdr[0] == 5 and 0 in n
            c.sendall(b"\x05\x00")
            req = c.recv(4)
            assert req[:2] == b"\x05\x01" and req[3] == 3   # connect, domain name
            ln = c.recv(1)[0]
            name = c.recv(ln).decode()
            port = struct.unpack(">H", c.recv(2))[0]
            self.asked.append((name, port))
            if self.reply:
                c.sendall(bytes([5, self.reply, 0, 1]) + b"\0\0\0\0\0\0")
                c.close()
                return
            c.sendall(b"\x05\x00\x00\x01" + b"\0\0\0\0" + b"\0\0")
            if self.target:
                t = socket.create_connection(self.target)
                for a, b in ((c, t), (t, c)):
                    threading.Thread(target=self._pump, args=(a, b), daemon=True).start()
        except Exception:
            c.close()

    @staticmethod
    def _pump(a, b):
        try:
            while True:
                d = a.recv(4096)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.close()
                except OSError:
                    pass

    def close(self):
        self.s.close()


class Echo(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(2)
        self.addr = self.s.getsockname()
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            d = c.recv(100)
            c.sendall(b"echo:" + d)
            c.close()


class FakeNode:
    def __init__(self, cfg=None, data_dir=None):
        self.cfg = cfg or {}
        self.data_dir = data_dir or tempfile.mkdtemp()
        self.events = []

    def event(self, t, text, **kw):
        self.events.append((t, text))


class TestSocks(unittest.TestCase):
    def test_onion_name_goes_to_the_proxy_and_the_stream_is_bridged(self):
        echo = Echo()
        px = FakeSocks(target=echo.addr)
        try:
            s = tor.socks5_connect(px.addr, "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion", 8481, timeout=5)
            s.sendall(b"hi")
            self.assertEqual(s.recv(100), b"echo:hi")
            s.close()
            self.assertEqual(px.asked, [("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion", 8481)])
        finally:
            px.close()
            echo.s.close()

    def test_a_socks_failure_is_an_oserror_with_the_reason(self):
        px = FakeSocks(reply=4)
        try:
            with self.assertRaises(OSError) as cm:
                tor.socks5_connect(px.addr, "x.onion", 8481, timeout=5)
            self.assertIn("host unreachable", str(cm.exception))
        finally:
            px.close()

    def test_probe_tells_a_socks5_proxy_from_nothing(self):
        px = FakeSocks()
        try:
            self.assertTrue(tor.probe(px.addr))
        finally:
            px.close()
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        p = dead.getsockname()[1]
        dead.close()
        self.assertFalse(tor.probe(("127.0.0.1", p)))

    def test_is_onion_and_parse_addr(self):
        self.assertTrue(tor.is_onion("ABC.onion"))
        self.assertTrue(tor.is_onion("abc.onion."))
        self.assertFalse(tor.is_onion("10.88.0.1"))
        self.assertFalse(tor.is_onion("onion.example.org"))
        self.assertEqual(tor.parse_addr("9050"), ("127.0.0.1", 9050))
        self.assertEqual(tor.parse_addr("10.0.0.5:9150"), ("10.0.0.5", 9150))
        self.assertIsNone(tor.parse_addr(""))
        self.assertIsNone(tor.parse_addr("nonsense"))


class TestTorObject(unittest.TestCase):
    def test_a_fixed_proxy_is_used_and_the_state_names_it(self):
        px = FakeSocks(reply=5)
        try:
            t = tor.Tor(FakeNode({"tor": {"socks": f"127.0.0.1:{px.addr[1]}"}}))
            self.assertTrue(t.available())
            st = t.state()
            self.assertEqual(st["socks"], f"127.0.0.1:{px.addr[1]}")
            self.assertTrue(st["available"])
            self.assertFalse(st["own"])
            self.assertIsNone(st["onion"])
            with self.assertRaises(OSError):
                t.connect("x.onion", 8481)
            self.assertIn("connection refused", t.error)
        finally:
            px.close()

    def test_without_any_proxy_connect_fails_and_the_state_says_why(self):
        t = tor.Tor(FakeNode({}))
        with mock.patch.object(tor, "SOCKS_CANDIDATES", ()):
            self.assertFalse(t.available())
            with self.assertRaises(OSError):
                t.connect("x.onion", 8481)
            self.assertIn("no Tor found", t.state()["error"])

    def test_the_proxy_candidates_are_probed_and_cached(self):
        px = FakeSocks()
        try:
            t = tor.Tor(FakeNode({}))
            with mock.patch.object(tor, "SOCKS_CANDIDATES", (("127.0.0.1", px.addr[1]),)):
                self.assertEqual(t.socks(), ("127.0.0.1", px.addr[1]))
                px.close()
                self.assertEqual(t.socks(), ("127.0.0.1", px.addr[1]), "cached for PROBE_EVERY_S")
        finally:
            px.close()

    def test_wanted_only_with_run_or_onion(self):
        self.assertFalse(tor.Tor(FakeNode({})).wanted())
        self.assertTrue(tor.Tor(FakeNode({"tor": {"run": True}})).wanted())
        self.assertTrue(tor.Tor(FakeNode({"tor": {"onion": True}})).wanted())

    def test_start_without_a_tor_program_says_so_and_does_not_crash(self):
        n = FakeNode({"tor": {"run": True, "path": "/nowhere/tor"}})
        t = tor.Tor(n)
        with mock.patch.object(tor.shutil, "which", return_value=None), mock.patch.dict(os.environ, {"BYTE_TOR": ""}):
            with mock.patch.object(tor.os.path, "isfile", return_value=False):
                self.assertFalse(t.start())
        self.assertIn("tor program not found", t.error)
        self.assertTrue(any(e[0] == "error" for e in n.events))

    def test_the_onion_target_is_the_internet_listener_first(self):
        n = FakeNode({"listen": [{"host": "0.0.0.0", "port": 8481, "kind": "wifi"}, {"host": "127.0.0.1", "port": 8489, "kind": "bluetooth"},
                                 {"host": "127.0.0.1", "port": 8482, "kind": "internet"}]})
        self.assertEqual(tor.Tor(n)._listen_target(), "127.0.0.1:8482")
        n2 = FakeNode({"listen": [{"host": "0.0.0.0", "port": 8481, "kind": "wifi"}]})
        self.assertEqual(tor.Tor(n2)._listen_target(), "127.0.0.1:8481")
        self.assertEqual(tor.Tor(FakeNode({}))._listen_target(), "127.0.0.1:8481")


class TestStartList(unittest.TestCase):
    def test_the_shipped_list_names_onion_start_nodes(self):
        items = tor.start_peers({})
        self.assertTrue(items, "the build ships at least one start node")
        for e in items:
            self.assertTrue(tor.is_onion(e["host"]), e)
            self.assertEqual(e["kind"], "internet")
            self.assertEqual(e["port"], 8481)
            self.assertTrue(e["start"])
            self.assertEqual(len(e["host"]), 56 + 6, "a v3 onion address: 56 characters + .onion")

    def test_config_false_means_no_start_nodes_and_a_list_replaces_the_file(self):
        self.assertEqual(tor.start_peers({"start_peers": False}), [])
        own = tor.start_peers({"start_peers": [{"host": "ABC.onion", "port": "8481"}, {"host": "", "port": 1}, "junk", {"host": "x", "port": "p"}]})
        self.assertEqual(own, [{"host": "abc.onion", "port": 8481, "kind": "internet", "label": "", "start": True}])

    def test_a_broken_file_gives_an_empty_list(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as f:
                f.write("{not json")
            self.assertEqual(tor.start_peers({}, path=p), [])
            with open(p, "w") as f:
                json.dump({"a": 1}, f)
            self.assertEqual(tor.start_peers({}, path=p), [])


class TestNodeDialsStartNodes(unittest.TestCase):
    """node.start_peers() and node._connect() with a mocked Tor: the onion address goes through tor.connect, a plain
    address through socket.create_connection, a fixed «connect» entry is not dialed twice."""

    def _node(self, cfg):
        from mesh import node as nodemod
        n = nodemod.Node.__new__(nodemod.Node)
        n.cfg = cfg
        n.data_dir = tempfile.mkdtemp()
        n.running = True
        n.update_blocked = False
        n.links = {}
        n._dialed_peer = {}
        n.dial_state = {}
        n._dialing = set()
        n._tor_missing_said = False
        n._self_addresses = set()
        n.nearby = None
        n.events = []
        n.event = lambda t, text, **kw: n.events.append((t, text))
        n.tor = tor.Tor(n)
        return n

    def test_start_peers_leave_out_what_the_owner_dials_anyway(self):
        n = self._node({"connect": [{"host": "abc.onion", "port": 8481, "kind": "internet"}],
                        "start_peers": [{"host": "abc.onion", "port": 8481}, {"host": "def.onion", "port": 8481}]})
        self.assertEqual([v["host"] for v in n.start_peers()], ["def.onion"])

    def test_an_onion_address_is_dialed_through_tor(self):
        from mesh import node as nodemod
        n = self._node({"start_peers": [{"host": "def.onion", "port": 8481}]})
        with mock.patch.object(nodemod.Node, "internet_transport", new_callable=mock.PropertyMock, return_value=True):
            seen = {}

            def fake_connect(host, port, timeout=None):
                seen["via_tor"] = (host, port)
                return socket.socket()

            def fake_new_link(c, initiator, kind, adr, quiet=False):
                seen["link"] = (initiator, kind, adr)
                n.running = False   # one round is enough
                return True
            with mock.patch.object(n.tor, "available", return_value=True), mock.patch.object(n.tor, "connect", side_effect=fake_connect), \
                    mock.patch.object(n, "_new_link", side_effect=fake_new_link), \
                    mock.patch.object(nodemod.socket, "create_connection", side_effect=AssertionError("must not resolve an .onion locally")):
                n._connect(n.start_peers()[0])
        self.assertEqual(seen["via_tor"], ("def.onion", 8481))
        self.assertEqual(seen["link"], (True, "internet", "def.onion:8481"))

    def test_without_tor_the_node_says_it_once_and_waits(self):
        from mesh import node as nodemod
        n = self._node({"start_peers": [{"host": "def.onion", "port": 8481}]})
        rounds = {"n": 0}

        def fake_sleep(_s):
            rounds["n"] += 1
            if rounds["n"] >= 3:
                n.running = False
        with mock.patch.object(nodemod.Node, "internet_transport", new_callable=mock.PropertyMock, return_value=True), \
                mock.patch.object(n.tor, "available", return_value=False), mock.patch.object(nodemod.time, "sleep", side_effect=fake_sleep), \
                mock.patch.object(nodemod.socket, "create_connection", side_effect=AssertionError("no plain dial")):
            n.tor.error = "no Tor found (tor daemon, Tor Browser or Orbot)"
            n._connect(n.start_peers()[0])
        said = [e for e in n.events if e[0] == "tor"]
        self.assertEqual(len(said), 1, said)
        self.assertIn("needs Tor", said[0][1])
        self.assertIn("Orbot", said[0][1])

    def test_a_start_node_that_is_this_node_is_dialed_once_only(self):
        """A start node's own build carries its own onion address: the handshake says «connection to myself», then the
        dialer stops instead of opening a Tor circuit to itself every minute."""
        from mesh import node as nodemod
        n = self._node({"start_peers": [{"host": "def.onion", "port": 8481}]})
        tries = {"n": 0}

        def fake_new_link(c, initiator, kind, adr, quiet=False):
            tries["n"] += 1
            n._self_addresses.add(adr)   # what _new_link does on CryptoError("connection to myself")
            return False
        with mock.patch.object(nodemod.Node, "internet_transport", new_callable=mock.PropertyMock, return_value=True),                 mock.patch.object(n.tor, "available", return_value=True), mock.patch.object(n.tor, "connect", return_value=socket.socket()),                 mock.patch.object(n, "_new_link", side_effect=fake_new_link), mock.patch.object(nodemod.time, "sleep"):
            n._connect(n.start_peers()[0])   # returns by itself: no endless loop
        self.assertEqual(tries["n"], 1)
        self.assertTrue(any("is this node" in e[1] for e in n.events), n.events)
        self.assertNotIn("def.onion:8481", n.dial_state)

    def test_new_link_remembers_a_connection_to_myself(self):
        from mesh import node as nodemod
        n = self._node({})
        n.join_key = b"k" * 32
        n.updates = types.SimpleNamespace(versions={})
        with mock.patch.object(nodemod.Node, "internet_transport", new_callable=mock.PropertyMock, return_value=True),                 mock.patch.object(nodemod, "handshake", side_effect=nodemod.CryptoError("connection to myself")):
            ok = n._new_link(socket.socket(), True, "internet", "def.onion:8481")
        self.assertFalse(ok)
        self.assertIn("def.onion:8481", n._self_addresses)


if __name__ == "__main__":
    unittest.main()
