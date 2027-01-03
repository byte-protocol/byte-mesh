"""The own Wi-Fi Direct group / soft-AP interface is Wi-Fi, never cable: a host links with its guests (0.167, release watch
run 19, 31.12.2026).

Real case: the phone B (Android 10, no root, mobile data only) opened its BYTE hotspot as the Wi-Fi Direct group
`DIRECT-By-Password:88383825` (interface p2p0, 192.168.49.1), phone B joined with the digits from the name and got
192.168.49.196; both scanners found each other, and for 7 minutes every handshake ended «rejected: connection closed» on
phone B (16:11:56-16:18:19): the phone B's listener (`node._listen`) and its scanner dial (`nearby._dial`) closed every
socket without a word, because `way_of_ip("192.168.49.1")` named the interface p2p0 «lan», `/sys/class/net/p2p0/wireless`
is not readable by an Android app, the phone has no cable switch on, and `allows_way_of_ip` said no. No network is
touched here: the interface table is replaced by a fixed one.
"""
import types
import unittest
from unittest import mock

from mesh import hotspot, nearby

IFACES = {"192.168.49.1": "p2p0", "192.168.49.2": "p2p-wlan0-0", "192.168.43.1": "ap0", "192.168.44.1": "swlan0",
          "192.168.45.1": "softap0", "192.168.1.5": "wlan0", "10.0.0.5": "eth0", "192.168.71.181": "rndis0",
          "10.88.0.4": "tun0", "10.9.9.9": "weird0"}


class FakeSock:
    def __init__(self, local, peer="192.168.49.196"):
        self.local, self.peer = local, peer

    def getsockname(self):
        return (self.local, 8481)

    def getpeername(self):
        return (self.peer, 40000)


class FakeLink:
    def __init__(self, local, kind="wifi"):
        self.kind, self.sock, self.open = kind, FakeSock(local), True


def nb_with(allowed, own_addr=None):
    nb = nearby.Nearby.__new__(nearby.Nearby)
    nb.allowed = set(allowed)
    nb.internet = True
    h = types.SimpleNamespace(own_addr=lambda: own_addr)
    nb.node = types.SimpleNamespace(internet_transport=True, hotspot=h)
    return nb


class GuestWay(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(nearby, "_iface_addresses", return_value=IFACES)
        self.p.start()
        self.q = mock.patch("os.path.isdir", return_value=False)   # Android: no /sys/class/net/<name>/wireless for an app
        self.q.start()

    def tearDown(self):
        self.p.stop()
        self.q.stop()

    def test_1_group_and_soft_ap_interfaces_are_wifi(self):
        for ip in ("192.168.49.1", "192.168.49.2", "192.168.43.1", "192.168.44.1", "192.168.45.1", "192.168.1.5"):
            self.assertEqual(nearby.way_of_ip(ip), "wifi", IFACES[ip])
        self.assertEqual(nearby.way_of_ip("10.0.0.5"), "lan")
        self.assertEqual(nearby.way_of_ip("192.168.71.181"), "lan")      # USB tethering stays cable (phone B at the PC)
        self.assertEqual(nearby.way_of_ip("10.88.0.4"), "internet")
        self.assertEqual(nearby.way_of_ip("10.9.9.9"), "lan")            # an unknown name is still cable

    def test_2_the_host_with_wifi_on_lets_its_guests_in(self):
        nb = nb_with({"wifi"})
        self.assertTrue(nb.allows_way_of_ip("192.168.49.1"))
        self.assertTrue(nb.allows_sock(FakeSock("192.168.49.1"), "wifi"))      # the listener (node._listen)
        self.assertTrue(nb.allows_link(FakeLink("192.168.49.1")))             # the link once it runs (_enforce)
        self.assertFalse(nb.allows_sock(FakeSock("10.0.0.5"), "wifi"))        # cable off: a cable link is still refused

    def test_3_the_own_hotspot_address_is_allowed_whatever_the_switches_say(self):
        nb = nb_with(set(), own_addr="10.9.9.9")                               # every way off, but the hotspot is open
        self.assertTrue(nb.allows_way_of_ip("10.9.9.9"))
        self.assertTrue(nb.allows_sock(FakeSock("10.9.9.9"), "wifi"))
        self.assertTrue(nb.allows_link(FakeLink("10.9.9.9")))
        self.assertFalse(nb.allows_way_of_ip("10.0.0.5"))
        self.assertFalse(nb.allows_sock(FakeSock("192.168.1.5"), "wifi"))     # Wi-Fi off: a station link is refused

    def test_4_without_a_hotspot_module_nothing_changes(self):
        nb = nb_with({"lan"})
        nb.node = types.SimpleNamespace(internet_transport=True)              # an old node object without .hotspot
        self.assertIsNone(nb.own_hotspot_ip())
        self.assertFalse(nb.allows_way_of_ip("192.168.49.1"))                 # p2p0 is Wi-Fi, and Wi-Fi is off here
        self.assertTrue(nb.allows_way_of_ip("10.0.0.5"))

    def test_5_hotspot_own_addr_from_the_app_or_the_driver(self):
        h = hotspot.Hotspot.__new__(hotspot.Hotspot)
        h.app_host, h.is_hosting, h._driver = None, False, types.SimpleNamespace(ADDR="192.168.72.1")
        self.assertIsNone(h.own_addr())
        h.app_host = {"ssid": "DIRECT-By-Password:88383825", "addr": "192.168.49.1", "open": False, "passphrase": "88383825"}
        self.assertEqual(h.own_addr(), "192.168.49.1")
        h.app_host, h.is_hosting = None, True
        self.assertEqual(h.own_addr(), "192.168.72.1")


if __name__ == "__main__":
    unittest.main()
