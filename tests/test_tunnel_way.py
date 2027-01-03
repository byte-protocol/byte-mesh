"""A link over a VPN / tunnel interface is the way «internet», not cable (task 75c8, 21.12.2026).

Real case: phone on mobile data with the owner's WireGuard device net (tun0 10.20.0.4), laptop dials its listener over the
hub. Before 0.86 the phone classed its tunnel address as cable, had no cable switch and reset the link at once. No network
is touched here: the interface table is replaced by a fixed one.
"""
import types
import unittest
from unittest import mock

from mesh import nearby
from mesh.node import Node

IFACES = {"10.20.0.4": "tun0", "192.168.1.5": "wlan0", "10.0.0.5": "eth0", "100.64.0.9": "wg-assistant",
          "172.16.0.2": "utun3", "192.168.43.1": "ap0"}


class FakeSock:
    def __init__(self, local, peer="10.20.0.1"):
        self.local, self.peer = local, peer

    def getsockname(self):
        return (self.local, 8481)

    def getpeername(self):
        return (self.peer, 40000)


def nb_with(allowed, internet=True, transport=True):
    nb = nearby.Nearby.__new__(nearby.Nearby)
    nb.allowed = set(allowed)
    nb.internet = internet
    nb.node = types.SimpleNamespace(internet_transport=transport)
    return nb


class TunnelWay(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(nearby, "_iface_addresses", return_value=IFACES)
        self.p.start()
        self.q = mock.patch("os.path.isdir", return_value=False)   # no /sys/class/net/<name>/wireless lookup
        self.q.start()

    def tearDown(self):
        self.p.stop()
        self.q.stop()

    def test_1_way_of_ip_names_the_tunnel_as_internet(self):
        self.assertEqual(nearby.way_of_ip("10.20.0.4"), "internet")
        self.assertEqual(nearby.way_of_ip("100.64.0.9"), "internet")
        self.assertEqual(nearby.way_of_ip("172.16.0.2"), "internet")
        self.assertEqual(nearby.way_of_ip("192.168.1.5"), "wifi")
        self.assertEqual(nearby.way_of_ip("192.168.43.1"), "wifi")   # a phone's own hotspot interface
        self.assertEqual(nearby.way_of_ip("10.0.0.5"), "lan")
        self.assertIsNone(nearby.way_of_ip("127.0.0.1"))
        self.assertIsNone(nearby.way_of_ip("9.9.9.9"))   # unknown address: nobody's interface

    def test_2_phone_without_cable_switch_accepts_the_tunnel_link(self):
        nb = nb_with({"wifi", "bluetooth", "mobile"})   # a phone: no «lan»
        self.assertTrue(nb.allows_way_of_ip("10.20.0.4"), "tunnel link must not be refused as cable")
        self.assertTrue(nb.allows_sock(FakeSock("10.20.0.4"), "wifi"))
        self.assertFalse(nb.allows_way_of_ip("10.0.0.5"), "a real cable address still follows the cable switch")
        self.assertTrue(nb.allows_way_of_ip("192.168.1.5"))

    def test_3_internet_switch_and_fully_offline_govern_the_tunnel(self):
        self.assertFalse(nb_with({"wifi"}, internet=False).allows_way_of_ip("10.20.0.4"), "Internet switch off: no tunnel link")
        self.assertFalse(nb_with({"wifi"}, internet=True, transport=False).allows_way_of_ip("10.20.0.4"), "Fully offline: no tunnel link")
        self.assertTrue(nb_with({"wifi"}, internet=True).allows_way_of_ip("10.20.0.4"))

    def test_4_open_link_over_the_tunnel_follows_the_internet_switch(self):
        nb = nb_with({"wifi", "mobile"})
        l = types.SimpleNamespace(kind="wifi", sock=FakeSock("10.20.0.4"))
        self.assertTrue(nb.allows_link(l))
        self.assertEqual(l.way, "internet")   # fixed for the life of the link
        nb.internet = False
        self.assertTrue(nb.allows_link(l), "Mobile data allowed = internet links allowed (allows_kind)")
        nb.allowed = {"wifi"}   # neither the Internet switch nor Mobile data: the tunnel link ends
        self.assertFalse(nb.allows_link(l))
        cable = types.SimpleNamespace(kind="wifi", sock=FakeSock("10.0.0.5"))
        self.assertFalse(nb.allows_link(cable))   # no «lan» in allowed: cable stays refused as before

    def test_5_node_counts_a_tunnel_link_as_internet_link(self):
        self.assertTrue(Node._over_internet("wifi", FakeSock("10.20.0.4", "10.20.0.1")))
        self.assertFalse(Node._over_internet("wifi", FakeSock("192.168.1.5", "192.168.1.9")))
        self.assertTrue(Node._over_internet("internet", FakeSock("192.168.1.5", "192.168.1.9")))

    def test_6_link_way_reports_internet_for_the_app(self):
        node = types.SimpleNamespace(HOTSPOT_NETS=("192.168.43.", "192.168.137."))
        l = types.SimpleNamespace(kind="wifi", sock=FakeSock("10.20.0.4", "10.20.0.1"))
        self.assertEqual(Node.link_way(node, l), "internet")
        w = types.SimpleNamespace(kind="wifi", sock=FakeSock("192.168.1.5", "192.168.1.9"))
        self.assertEqual(Node.link_way(node, w), "wifi")

    def test_7_mobile_data_is_allowed_from_the_start(self):
        node = types.SimpleNamespace(cfg={}, data_dir=None, internet_transport=True)
        nb = nearby.Nearby.__new__(nearby.Nearby)
        # only the default line of __init__ is of interest: read it the way __init__ does
        st, cfg = {}, node.cfg.get("nearby", {})
        allowed = set(st.get("allowed", cfg.get("allowed", ["wifi", "lan", "mobile"])))
        self.assertIn("mobile", allowed)
        src = open(nearby.__file__, encoding="utf-8").read()
        self.assertIn('cfg.get("allowed", ["wifi", "lan", "mobile"])', src, "the node's default must allow mobile data")
        del nb


if __name__ == "__main__":
    unittest.main()
