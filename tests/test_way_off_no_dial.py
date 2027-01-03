"""A fixed address whose way the owner switched off is not dialed at all (release watch run 23, 1.1.2027).

Measured at the PC (0.183/0.184): Cable (LAN) off on the PC closed the link to the phone C on USB tethering at once, but the
PC's dialer kept connecting to the phone C's fixed address every 10 s and closed the socket only after the TCP connect; the
phone C logged «handshake over wifi from 192.168.71.95 rejected: connection closed» every 10 s for the whole pause.
Here the target is a bare listening socket that counts the TCP connects; the route to it is declared «cable» by patching
nearby.route_local_ip / nearby.way_of_ip (both 127.0.0.1 in the test).

python -m unittest tests.test_way_off_no_dial -v
"""
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402

CABLE_IP = "192.0.2.77"   # documentation address: the «own cable address» the route would use
PORT = 19731


class Counter:
    def __init__(self):
        self.n = 0
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", PORT))
        self.s.listen(16)
        self.s.settimeout(0.2)
        self.run = True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while self.run:
            try:
                c, _ = self.s.accept()
            except OSError:
                continue
            self.n += 1
            c.close()

    def close(self):
        self.run = False
        self.s.close()


def wait(cond, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.05)
    return False


class WayOffNoDial(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.target = Counter()
        real_way = nearby.way_of_ip
        self.p1 = mock.patch.object(nearby, "route_local_ip", lambda host, port: CABLE_IP)
        self.p2 = mock.patch.object(nearby, "way_of_ip", lambda ip: "lan" if ip == CABLE_IP else real_way(ip))
        self.p1.start()
        self.p2.start()
        self.n = Node(make_config(self.folder, "PC", 19732, connect=[{"host": "127.0.0.1", "port": PORT, "kind": "wifi"}]))

    def tearDown(self):
        self.n.running = False
        for l in list(self.n.links.values()):
            l.close()
        self.p1.stop()
        self.p2.stop()
        self.target.close()
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_cable_off_sends_no_connect_and_on_dials_again(self):
        self.n.nearby.set_allowed(["internet", "wifi"])   # the owner: cable off, Wi-Fi on (the PC on 1.1.2027 02:10:47)
        self.n.start()
        time.sleep(4.5)
        self.assertEqual(self.target.n, 0, "the switched-off cable way still dialed its fixed address")
        st = self.n.dial_state.get(f"127.0.0.1:{PORT}") or {}
        self.assertTrue(st.get("way_off"), st)
        self.n.nearby.set_allowed(["internet", "lan", "wifi"])   # cable on again (02:15:45)
        self.assertTrue(wait(lambda: self.target.n >= 1, 6), "cable on again: no dial within 6 s")

    def test_wifi_way_on_still_dials(self):
        # the same address over Wi-Fi (route not the cable): the cable switch does not hold it back
        self.p2.stop()
        real = nearby.way_of_ip.__wrapped__ if hasattr(nearby.way_of_ip, "__wrapped__") else nearby.way_of_ip
        self.p2 = mock.patch.object(nearby, "way_of_ip", lambda ip: "wifi" if ip == CABLE_IP else real(ip))
        self.p2.start()
        self.n.nearby.set_allowed(["internet", "wifi"])
        self.n.start()
        self.assertTrue(wait(lambda: self.target.n >= 1, 6), "Wi-Fi on: the address was not dialed")

    def test_owner_never_switched_dials_as_before(self):
        self.assertFalse(self.n.nearby.owner_set)
        self.assertTrue(self.n.nearby.allows_route("127.0.0.1", PORT, "wifi"))

    def test_route_local_ip_sends_nothing_and_knows_loopback(self):
        self.p1.stop()
        try:
            self.assertEqual(nearby.route_local_ip("127.0.0.1", PORT), "127.0.0.1")
            self.assertIsNone(nearby.route_local_ip("no such host.invalid", PORT))
            time.sleep(0.3)
            self.assertEqual(self.target.n, 0)   # a UDP «connect» is no TCP connect
        finally:
            self.p1.start()


if __name__ == "__main__":
    unittest.main()
