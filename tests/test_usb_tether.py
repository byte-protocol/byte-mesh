"""A phone alone on USB tethering finds its own PC (release watch run 7, task 77c5, 29.12.2026).

Real case: phone B shares its mobile data with the PC over the USB cable (rndis0 192.168.71.181/24 on the phone, the PC
at 192.168.71.130 on the same cable, ping below 1 ms) and ran as an island for a whole day: it certified rounds with
itself as the only relay and minted 32 EB per round for itself while PC, laptop and entry-point server certified the
same rounds together. Two causes, both measured on the devices:

1. the phone's only route is the tethering subnet (no default route), so `nearby.local_ips()` found no own address
   (host-name lookup and the default-route trick both come back empty), `LanDriver.present()` was False, the scanner
   never started: no UDP socket on 8477 on the phone (`/proc/net/udp`), while its TCP listener 8481 was up;
2. the PC classes its side of the cable as «lan» (cable) and had the cable switch off (the desktop default while the
   device has Wi-Fi), so the PC never probed 192.168.71.255 and would have refused its own link over that adapter.

No network is touched here: the interface table and the host-name lookup are replaced by fixed ones.
"""
import socket
import types
import unittest
from unittest import mock

from mesh import nearby

USB = "192.168.71.181"
IFACES = {USB: "rndis0", "10.20.0.4": "tun0"}


def nb_with(allowed, internet=True):
    nb = nearby.Nearby.__new__(nearby.Nearby)
    nb.allowed = set(allowed)
    nb.internet = internet
    nb.node = types.SimpleNamespace(internet_transport=True)
    return nb


def node_with(nb):
    return types.SimpleNamespace(nearby=nb, cfg={"listen": [{"host": "0.0.0.0", "kind": "wifi", "port": 8481}]},
                                 join_key=b"k" * 32)


class UsbTether(unittest.TestCase):
    def setUp(self):
        self.patches = [mock.patch.object(nearby, "_iface_addresses", return_value=IFACES),
                        mock.patch.object(nearby, "host_addresses", return_value=[]),
                        mock.patch("os.path.isdir", return_value=False)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _no_default_route(self):
        """The phone: connect() to a far address fails, there is no default route."""
        real = socket.socket

        class NoRoute(real):
            def connect(self, *a, **k):
                raise OSError(101, "Network is unreachable")

        return mock.patch.object(nearby.socket, "socket", NoRoute)

    def test_1_usb_address_is_an_own_address_without_a_default_route(self):
        with self._no_default_route():
            ips = nearby.local_ips()
        self.assertIn(USB, ips, "the tethering address must count as an own address")
        self.assertIn("10.20.0.4", ips)
        self.assertNotIn("127.0.0.1", ips)

    def test_2_scanner_is_present_on_the_phone(self):
        d = nearby.LanDriver(node_with(nb_with({"wifi", "lan", "mobile"})))
        with self._no_default_route():
            self.assertTrue(d.present(), "the Wi-Fi/cable scanner must start on a device whose only network is the cable")

    def test_3_phone_probes_the_cable_subnet_but_never_the_tunnel(self):
        nb = nb_with({"wifi", "lan", "mobile"})   # a phone: the app allows cable from the start (USB tethering counts as cable)
        d = nearby.LanDriver(node_with(nb))
        with self._no_default_route():
            targets = d._targets()
        self.assertIn(("192.168.71.255", nearby.PORT), targets)
        self.assertIn(("255.255.255.255", nearby.PORT), targets)
        self.assertNotIn(("10.20.0.255", nearby.PORT), targets, "a tunnel subnet is no LAN: no beacon over the hub")

    def test_4_pc_with_cable_switch_off_does_not_probe_the_cable(self):
        """Documents the PC side of the island: the desktop app has cable off while the device has Wi-Fi."""
        nb = nb_with({"wifi"})
        d = nearby.LanDriver(node_with(nb))
        self.assertEqual(nearby.way_of_ip(USB), "lan")
        self.assertFalse(nb.allows_way_of_ip(USB))
        self.assertNotIn(("192.168.71.255", nearby.PORT), d._targets())
        nb.allowed.add("lan")
        self.assertTrue(nb.allows_way_of_ip(USB))
        self.assertIn(("192.168.71.255", nearby.PORT), d._targets())


if __name__ == "__main__":
    unittest.main()
