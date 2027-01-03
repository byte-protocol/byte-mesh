"""A phone on Android 11+ finds its own addresses and starts the Wi-Fi scanner (Moto g77, Android 16, task 8d59, 31.12.2026).

Real case, measured on the device: the Moto g77 sat on the PC's own hotspot (192.168.137.248, TCP 8481 open both ways),
but never opened the beacon socket (no UDP 8477 in /proc/net/udp while the PC had it), never dialed and was never
dialed: an island that certified rounds alone and froze itself with a one-confirmer checkpoint. Two causes:

1. `ip -o -4 addr show` prints nothing in an app on Android 11 and newer: SELinux denies the netlink bind the tool
   needs (`avc: denied { bind } ... tclass=netlink_route`, comm=ip, every 10 s in the audit log), so
   `nearby._iface_addresses()` was empty and no interface name was known;
2. the route trick in `nearby.local_ips()` pointed a UDP socket at 10.255.255.255, and the phone's mobile interface
   carried 10.44.53.106/8: that address is the mobile link's own broadcast address, connect() without SO_BROADCAST fails
   with EACCES (`nc -u 10.255.255.255 1` on the phone: «Permission denied»).

Both empty, the host-name lookup gives only loopback: `local_ips()` = [], `LanDriver.present()` False, the scanner
never started. The fix: SO_BROADCAST and several route probes, an ioctl fallback for the interface names, no second
spawn of a dead `ip`, and a cellular interface counts as the internet way (no beacons over the data plan).
No network is touched here: sockets, the host-name lookup and the `ip` call are replaced.
"""
import socket
import types
import unittest
from unittest import mock

from mesh import nearby

WIFI = "192.168.137.248"
CELL = "10.44.53.106"


def nb_with(allowed):
    nb = nearby.Nearby.__new__(nearby.Nearby)
    nb.allowed = set(allowed)
    nb.internet = True
    nb.node = types.SimpleNamespace(internet_transport=True)
    return nb


def node_with(nb):
    return types.SimpleNamespace(nearby=nb, cfg={"listen": [{"host": "0.0.0.0", "kind": "wifi", "port": 8481}]},
                                 join_key=b"k" * 32)


def android16_sockets():
    """UDP sockets as the Moto's kernel treats them: 10.255.255.255 is the mobile link's broadcast address (EACCES without
    SO_BROADCAST, source 10.44.53.106 with it); every other target leaves over Wi-Fi (source 192.168.137.248)."""
    real = socket.socket

    class Moto(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._bc = False
            self._src = None

        def setsockopt(self, level, opt, val):
            if level == socket.SOL_SOCKET and opt == socket.SO_BROADCAST:
                self._bc = bool(val)
                return
            return super().setsockopt(level, opt, val)

        def connect(self, addr):
            if addr[0] == "10.255.255.255":
                if not self._bc:
                    raise OSError(13, "Permission denied")
                self._src = CELL
            else:
                self._src = WIFI

        def getsockname(self):
            return (self._src, 40000)

    return mock.patch.object(nearby.socket, "socket", Moto)


class Android16Lan(unittest.TestCase):
    def setUp(self):
        nearby._IFACES.update(t=0, map={}, ip_dead=False)
        self.patches = [mock.patch.object(nearby, "host_addresses", return_value=[]),
                        mock.patch("os.path.isdir", return_value=False)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        nearby._IFACES.update(t=0, map={}, ip_dead=False)

    def test_1_own_wifi_address_found_although_ip_is_denied_and_the_old_probe_was_a_broadcast(self):
        with mock.patch.object(nearby, "_iface_addresses", return_value={}), android16_sockets():
            ips = nearby.local_ips()
        self.assertIn(WIFI, ips, "the Wi-Fi address must be an own address without `ip` and with the /8 mobile link")
        self.assertIn(CELL, ips, "with SO_BROADCAST the old probe target answers too")

    def test_2_scanner_is_present_on_the_phone(self):
        d = nearby.LanDriver(node_with(nb_with({"wifi", "lan", "mobile"})))
        with mock.patch.object(nearby, "_iface_addresses", return_value={}), android16_sockets():
            self.assertTrue(d.present(), "the Wi-Fi scanner must start on an Android 16 phone on a hotspot")

    def test_3_ioctl_fallback_names_the_interfaces_when_ip_is_denied(self):
        denied = types.SimpleNamespace(returncode=1, stdout="")
        with mock.patch("subprocess.run", return_value=denied) as run, \
                mock.patch.object(nearby, "_ioctl_addresses", return_value={WIFI: "wlan0", CELL: "ccmni1"}) as io, \
                mock.patch.dict("sys.modules", {"psutil": None}), mock.patch.object(nearby.os, "name", "posix"):
            m = nearby._iface_addresses()
            self.assertEqual(m, {WIFI: "wlan0", CELL: "ccmni1"})
            self.assertEqual(run.call_count, 1)
            self.assertEqual(io.call_count, 1)
            nearby._IFACES["t"] = 0   # cache over: `ip` failed once, it is not spawned again
            nearby._iface_addresses()
            self.assertEqual(run.call_count, 1, "a dead `ip` is not started every 10 s")
            self.assertEqual(io.call_count, 2)

    def test_4_cellular_interface_is_the_internet_way_and_no_beacon_target(self):
        nb = nb_with({"wifi", "lan", "mobile"})
        d = nearby.LanDriver(node_with(nb))
        with mock.patch.object(nearby, "_iface_addresses", return_value={WIFI: "wlan0", CELL: "ccmni1"}), android16_sockets():
            self.assertEqual(nearby.way_of_ip(WIFI), "wifi")
            self.assertEqual(nearby.way_of_ip(CELL), "internet")
            targets = d._targets()
        self.assertIn(("192.168.137.255", nearby.PORT), targets, "the hotspot subnet is probed")
        self.assertNotIn(("10.255.255.255", nearby.PORT), targets, "no beacons over the mobile link")
        self.assertIn(("255.255.255.255", nearby.PORT), targets)

    def test_5_ioctl_fallback_reads_the_kernel_answer(self):
        """The ioctl answer (struct ifreq) carries the address at bytes 20..24; the helper decodes it and skips interfaces
        without an address."""
        import struct

        def fake_ioctl(fd, req, arg):
            name = arg.split(b"\0", 1)[0].decode()
            if name == "wlan0":
                return name.encode().ljust(16, b"\0") + struct.pack("!HH4s", socket.AF_INET, 0, socket.inet_aton(WIFI)) + b"\0" * 8
            raise OSError(99, "Cannot assign requested address")

        fake_fcntl = types.SimpleNamespace(ioctl=fake_ioctl)
        with mock.patch.dict("sys.modules", {"fcntl": fake_fcntl}), \
                mock.patch.object(nearby.socket, "if_nameindex", create=True, return_value=[(1, "lo"), (2, "wlan0"), (3, "dummy0")]):
            self.assertEqual(nearby._ioctl_addresses(), {WIFI: "wlan0"})


if __name__ == "__main__":
    unittest.main()
