"""Tests: «Whole device over BYTE» (docs/WHOLE-DEVICE.md). Two nodes over 127.0.0.1: «Ultrabook» switches its whole device
over BYTE, «Gateway» shares its internet. The privileged helper is replaced by a fake spool (no adapter, no routes here:
the real adapter test is tools/whole_device/realtest_windows.ps1). Targets are a local echo and HTTP server; the gateway's
public-address guard is tested on its own.

python -m unittest tests.test_whole_device -v
"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import internet_exit, whole_device  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402

# Never the real helper: every node here builds its own WholeDevice with the default Helper, whose ticker keeps running
# beside the FakeHelper one and reads the same config. Without this, «Automatic» in test 7 wrote on.json into the real
# spool of a PC with the helper installed and started the real adapter for 3 s (Windows, 11.12. 23:34 and 23:36).
whole_device.spool_dir = lambda: os.path.join(tempfile.mkdtemp(), "no-real-spool")


def socks_connect(port, host, tport):
    c = socket.create_connection(("127.0.0.1", port), timeout=20)
    c.sendall(b"\x05\x01\x00")
    assert c.recv(2) == b"\x05\x00"
    h = host.encode()
    c.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", tport))
    r = c.recv(10)
    return c, r[1]


class FakeHelper(whole_device.Helper):
    """Spool like the real helper; «starting» it only marks the state as up."""

    def __init__(self, folder):
        os.makedirs(os.path.join(folder, "req"), exist_ok=True)
        super().__init__(folder, start=self._up)
        self.ons = []

    def _up(self):
        with open(os.path.join(self.folder, "req", "on.json")) as f:
            self.ons.append(json.load(f))
        self._state({"phase": "on", "adapter": "fake"})

    def _state(self, s):
        with open(os.path.join(self.folder, "state.json"), "w") as f:
            json.dump(dict(s, t=time.time()), f)

    def off(self):
        super().off()
        self._state({"phase": "off", "reason": "switched off"})


class WholeDeviceRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        gw = make_config(o, "Gateway", 28590, listen=[{"host": "127.0.0.1", "port": 28571, "kind": "wifi"}],
                         exit={"active": True, "price": 0, "direct_only": True})
        lap = make_config(o, "Ultrabook", 28591, connect=[{"host": "127.0.0.1", "port": 28571, "kind": "wifi"}])
        cls.gw, cls.lap = Node(gw), Node(lap)
        g = create_genesis("BYTE-network-test", [[x.account.id, 10_000_000] for x in (cls.gw, cls.lap)])
        for x in (cls.gw, cls.lap):
            x.set_genesis(g)
            x.online = True
            x.start()
        t0 = time.time()
        while time.time() - t0 < 30 and not (cls.lap.targets()["exits"] and all(l.kbit for l in cls.lap.links.values())):
            time.sleep(0.3)
        # local targets: the gateway's guard only lets public addresses through, here it may reach 127.0.0.1
        cls.gw.streams.connect = lambda host, port: socket.create_connection((host, port), timeout=10)
        cls.echo = socket.socket()
        cls.echo.bind(("127.0.0.1", 0))
        cls.echo.listen(16)
        threading.Thread(target=cls._echo_loop, daemon=True).start()
        cls.helper = FakeHelper(os.path.join(o, "spool"))
        cls.lap.whole = whole_device.WholeDevice(cls.lap, cls.helper)

    @classmethod
    def _echo_loop(cls):
        while True:
            c, _ = cls.echo.accept()

            def serve(c=c):
                while True:
                    d = c.recv(65536)
                    if not d:
                        c.close()
                        return
                    c.sendall(d)
            threading.Thread(target=serve, daemon=True).start()

    def test_1_off_by_default(self):
        s = self.lap.whole.state()
        self.assertFalse(s["on"])
        self.assertEqual(s["phase"], "off")

    def test_2_on_echo_bulk_and_off(self):
        w = self.lap.whole
        s = w.set(True)
        self.assertTrue(s["on"])
        self.assertEqual(s["gateway"], "Gateway")
        self.assertEqual(s["price_per_byte"], 0)
        self.assertEqual(s["confirm_left_s"], whole_device.CONFIRM_S)
        on = self.helper.ons[-1]
        self.assertEqual(on["port"], w.socks.port)
        self.assertEqual(on["confirm_s"], 60)
        port = w.socks.port
        c, rep = socks_connect(port, "127.0.0.1", self.echo.getsockname()[1])
        self.assertEqual(rep, 0)
        c.sendall(b"hello BYTE")
        self.assertEqual(c.recv(100), b"hello BYTE")
        blob = os.urandom(3 * 1024 * 1024)       # 3 MB both ways, order must hold across parallel requests
        got = bytearray()
        t0 = time.time()
        threading.Thread(target=c.sendall, args=(blob,), daemon=True).start()
        while len(got) < len(blob):
            d = c.recv(1 << 20)
            self.assertTrue(d)
            got += d
        dt = time.time() - t0
        self.assertEqual(bytes(got), blob)
        print(f"\n  echo 3 MB up+down over BYTE in {dt:.2f} s ({len(blob) * 8 / dt / 1e6:.1f} Mbit/s each way)")
        c.close()
        st = w.state()
        self.assertGreaterEqual(st["bytes_down"], len(blob))
        self.assertGreaterEqual(st["bytes_up"], len(blob))
        self.assertEqual(st["cost"], 0)
        s = w.confirm()
        self.assertIsNone(s["confirm_left_s"])
        s = w.set(False)
        self.assertFalse(s["on"])
        self.assertTrue(os.path.exists(os.path.join(self.helper.folder, "req", "off.json")))
        with self.assertRaises(OSError):            # the SOCKS entry is gone
            socket.create_connection(("127.0.0.1", port), timeout=2).recv(1)

    def test_3_udp_and_bind_refused(self):
        w = self.lap.whole
        w.set(True)
        try:
            c = socket.create_connection(("127.0.0.1", w.socks.port), timeout=10)
            c.sendall(b"\x05\x01\x00")
            c.recv(2)
            c.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)   # UDP ASSOCIATE
            self.assertEqual(c.recv(10)[1], 7)            # command not supported
        finally:
            w.set(False)

    def test_4_gateway_off_means_no_stream(self):
        w = self.lap.whole
        w.set(True)
        try:
            self.gw.cfg["exit"]["active"] = False
            c, rep = socks_connect(w.socks.port, "127.0.0.1", self.echo.getsockname()[1])
            self.assertEqual(rep, 4)                      # host unreachable: nothing goes out another way
            self.assertGreaterEqual(w.state()["failed"], 1)
        finally:
            self.gw.cfg["exit"]["active"] = True
            self.gw._send_offer()
            w.set(False)
            time.sleep(0.5)

    def test_5_helper_switching_back_is_seen(self):
        w = self.lap.whole
        w.set(True)
        w.since -= 20                                  # pretend it has been on for a while
        self.helper._state({"phase": "off", "reason": "not confirmed within 60 s"})
        t0 = time.time()
        while w.on and time.time() - t0 < 10:
            time.sleep(0.2)
        self.assertFalse(w.on)
        self.assertEqual(w.state()["reason"], "not confirmed within 60 s")
        self.assertEqual(w.state()["mode"], "app")          # not confirmed = back to «Internet only in BYTE»
        self.assertEqual(w.state()["effective"], "app")


    def test_6_master_switch_off(self):
        w = self.lap.whole
        s = w.set_pref(use=False)
        try:
            self.assertEqual(s["effective"], "none")
            with self.assertRaises(ValueError):          # the BYTE browser gets no internet either
                self.lap.browse({"type": "web"}, "https://example.com/", "size")
            s = w.set_pref(mode="whole")                  # the slider is kept, but nothing goes over BYTE
            self.assertFalse(w.on)
            self.assertEqual(s["effective"], "none")
            self.assertIn("switched off", s["why"])
        finally:
            w.set_pref(use=True, mode="app")
        self.assertEqual(w.state()["effective"], "app")

    def test_7_automatic_follows_the_way(self):
        w = self.lap.whole
        fast, why = w.judge()                           # loopback "wifi" measures far above 2 Mbit/s
        self.assertTrue(fast, why)
        self.assertIn("fast way to Gateway", why)
        route = dict(w._choose(), kinds=["bluetooth"], kbit=700)
        self.assertFalse(w.judge(route)[0])
        self.assertIn("0.7 Mbit/s", w.judge(route)[1])
        self.assertFalse(w.judge(dict(route, kinds=["nearby"], kbit=50000))[0])   # sound: slow whatever it measures
        w.set_pref(mode="auto")
        try:
            t0 = time.time()
            while not w.on and time.time() - t0 < 20:
                time.sleep(0.3)
            self.assertTrue(w.on)                        # fast way: whole device, no confirm window
            self.assertIsNone(w.state()["confirm_left_s"])
            self.assertTrue(w.state()["why"].startswith("Automatic: fast way"))
        finally:
            w.set_pref(mode="app")
        self.assertFalse(w.on)


class AndroidBridge(unittest.TestCase):
    def test_wish_report_lease(self):
        h = whole_device.AppHelper()
        h.on(1080, ["198.51.100.4"], 60)
        self.assertEqual(h.wish["port"], 1080)
        self.assertEqual(h.state()["phase"], "off")
        h.report({"phase": "on", "adapter": "VpnService"})
        self.assertEqual(h.state()["phase"], "on")
        h.reported_t -= whole_device.LEASE_S + 1        # the app went quiet: counted as gone
        self.assertEqual(h.state()["phase"], "off")
        h.confirm()
        self.assertEqual(h.wish["confirm_s"], 0)
        h.off()
        self.assertFalse(h.wish["on"])


class GatewayGuard(unittest.TestCase):
    def test_inner_addresses_blocked(self):
        ex = whole_device.StreamExit()
        for host in ("127.0.0.1", "192.168.1.1", "10.0.0.1", "169.254.169.254", "localhost"):
            with self.assertRaises(Exception):
                ex.handle({"op": "open", "host": host, "port": 80}, "x")
        with self.assertRaises(whole_device.StreamError):
            ex.handle({"op": "open", "host": "example.com", "port": 25}, "x")

    def test_foreign_stream_refused(self):
        ex = whole_device.StreamExit(connect=lambda h, p: socket.create_connection((h, p)))
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        head, _ = ex.handle({"op": "open", "host": "127.0.0.1", "port": srv.getsockname()[1]}, "owner")
        with self.assertRaises(whole_device.StreamError):
            ex.handle({"op": "io", "sid": head["sid"]}, "someone else")
        ex.handle({"op": "close", "sid": head["sid"]}, "owner")
        self.assertIsInstance(internet_exit.public_ip("8.8.8.8"), bool)


class ChooseUnits(unittest.TestCase):
    """The promise to the gateway is in units, like the browser (task 0f63): rate minus the relays' rates. Before, the price
    in BYTE (a float near 1) minus unit prices, about 100 times too low for every gateway that is not free."""

    def test_dest_price_is_rate_minus_relay_rates(self):
        from unittest import mock
        from mesh import route_selection

        class FakeNode:
            topo = {"relay": {"price": 100}, "gw": {}}
            known_offers = {}
            signing_key = type("K", (), {"id": "me"})()
            name_of = staticmethod(lambda h: h)

            def routes_for(self, *a, **k):
                return {"chosen": {"hops": ["relay", "gw"], "rate": 10_200, "price_per_byte": 1.02}}

        w = whole_device.WholeDevice.__new__(whole_device.WholeDevice)
        w.node = FakeNode()
        w.pref = lambda: {"use": True}
        with mock.patch.object(route_selection, "relay_rates", return_value=[100]) as rr:
            r = w._choose()
        self.assertEqual(r["dest_price"], 10_100)
        self.assertEqual(rr.call_args[0][1:], ("me", ["relay", "gw"]))
        self.assertEqual(r["price_per_byte"], 1.02)              # the display value stays


if __name__ == "__main__":
    unittest.main()
