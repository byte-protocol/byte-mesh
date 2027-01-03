"""BYTE hotspot: naming vectors, every branch of the rule, two hosts converge, Windows never touches a busy Mobile Hotspot,
Linux capabilities from `iw list`, the HTTP interface. Only fake drivers: nothing here touches the real Wi-Fi.

python -m unittest tests.test_hotspot -v
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import hotspot as hs  # noqa: E402
from mesh.hotspot import FakeDriver, Hotspot, decide  # noqa: E402

E2F1 = "e2f1ecae6301"


def st(**kw):
    s = {"enabled": True, "connected": None, "peers": 0, "seen": [], "host_class": "fixed_exclusive",
         "own_ssid": hs.ssid_for(E2F1), "node_id": E2F1, "search_s": 0, "hosting": False, "can_join": True}
    s.update(kw)
    return s


def fake_node(folder, node_id):
    d = os.path.join(folder, node_id)
    os.makedirs(d, exist_ok=True)
    return types.SimpleNamespace(data_dir=d, signing_key=types.SimpleNamespace(id=node_id), running=True, links={},
                                 nearby=types.SimpleNamespace(drivers={}), event=lambda *a, **k: None)


class OwnersHotspotPortal(unittest.TestCase):
    """The portal on the owner's own hotspot (Windows Mobile Hotspot «Hotspot-24», the owner's decision of 31.12.2026 22:04):
    off until switched on, kept in hotspot.json, and what hotspot.py tells the welcome page: on BYTE's own hotspot the
    captive DNS always (open or «Password:…»), on the owner's hotspot only with the switch, with the known-device test."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self, foreign=None, hosting=False, host_open=False):
        n = fake_node(self.folder, E2F1)
        d = FakeDriver({}, host_class="fixed_parallel")
        d.foreign = lambda: foreign
        h = Hotspot(n, d)
        calls = []
        h.welcome = types.SimpleNamespace(sync=lambda *a, **k: calls.append((a, k)), state=lambda: {"on": False})
        h.caps_ = d.caps()
        h.foreign = foreign
        h.is_hosting = hosting
        h.host_open = host_open
        h.started = True
        return h, calls

    def test_off_by_default_and_kept(self):
        h, calls = self.make(foreign="Hotspot-24")
        self.assertFalse(h.captive_foreign)
        h._sync_welcome()
        a, k = calls[-1]
        self.assertEqual(a, (True,)); self.assertFalse(k["captive"]); self.assertTrue(callable(k["forward"]))
        st = h.set_captive_foreign(True)
        self.assertTrue(st["own"]["captive_foreign"]); self.assertEqual(st["own"]["ssid"], "Hotspot-24"); self.assertFalse(st["own"]["byte"])
        a, k = calls[-1]
        self.assertTrue(k["captive"]); self.assertTrue(callable(k["forward"]))
        h2 = Hotspot(fake_node(self.folder, E2F1), FakeDriver({}))
        self.assertTrue(h2.captive_foreign)      # read back from hotspot.json
        h.set_captive_foreign(False)
        self.assertFalse(Hotspot(fake_node(self.folder, E2F1), FakeDriver({})).captive_foreign)

    def test_byte_hotspot_always_carries_the_portal_even_with_a_password(self):
        h, calls = self.make(hosting=True, host_open=False)   # «Password:dddddddd»: a password, still BYTE's own hotspot
        h._sync_welcome()
        a, k = calls[-1]
        self.assertEqual(a, (True,)); self.assertTrue(k["captive"]); self.assertIsNone(k["forward"])   # nobody is forwarded there
        h, calls = self.make()
        h._sync_welcome()
        a, k = calls[-1]
        self.assertEqual(a, (False,)); self.assertFalse(k["captive"])

    def test_known_device_is_a_link_here_for_a_while(self):
        h, _ = self.make(foreign="Hotspot-24")
        t = [1000.0]
        h.clock = lambda: t[0]
        self.assertFalse(h.known_device("192.168.137.53"))
        sock = types.SimpleNamespace(getpeername=lambda: ("192.168.137.53", 40000))
        h.node.links["a"] = types.SimpleNamespace(open=True, sock=sock)
        self.assertTrue(h.known_device("192.168.137.53"))
        self.assertFalse(h.known_device("192.168.137.54"))
        h.node.links.clear()                     # the link closed (busy limit): still known for KNOWN_FOR
        t[0] += hs.KNOWN_FOR - 1
        self.assertTrue(h.known_device("192.168.137.53"))
        t[0] += 2
        self.assertFalse(h.known_device("192.168.137.53"))


class Naming(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(hs.ssid_for(E2F1), "BYTE-Mesh-E2F1")
        self.assertEqual(hs.passphrase_for("BYTE-Mesh-E2F1"), "bytemesh-d8fc843ea4d9d471")
        self.assertEqual(hs.ssid_for("0000aaaa"), "BYTE-Mesh-0000")
        self.assertEqual(hs.passphrase_for("BYTE-Mesh-0000"), "bytemesh-53b6bf222e9efa67")

    def test_delay(self):
        self.assertEqual([hs.host_delay(c, E2F1) for c in ("fixed_parallel", "fixed_exclusive", "random")], [7, 22, 37])
        self.assertEqual(hs.host_delay("fixed_parallel", "0000aaaa"), 0)


class Rule(unittest.TestCase):
    def test_disabled(self):
        self.assertEqual(decide(st(enabled=False))[0], "idle")
        self.assertEqual(decide(st(enabled=False, hosting=True))[0], "stop_host")
        self.assertEqual(decide(st(enabled=False, seen=[("BYTE-Mesh-0000", -40)]))[0], "idle")

    def test_wifi_with_peers_stays(self):
        a = decide(st(connected="Home", peers=2, seen=[("BYTE-Mesh-0000", -40)], search_s=999))
        self.assertEqual(a[:2], ("stay", "Home"))

    def test_joined_byte_net_stays(self):
        self.assertEqual(decide(st(connected="BYTE-Mesh-0000"))[:2], ("stay", "BYTE-Mesh-0000"))

    def test_join_strongest_tie_lowest(self):
        self.assertEqual(decide(st(seen=[("BYTE-Mesh-AAAA", -70), ("BYTE-Mesh-BBBB", -40)]))[:2], ("join", "BYTE-Mesh-BBBB"))
        self.assertEqual(decide(st(seen=[("BYTE-Mesh-CCCC", -50), ("BYTE-Mesh-BBBB", -50)]))[:2], ("join", "BYTE-Mesh-BBBB"))

    def test_never_leaves_a_wifi_to_join(self):
        a = decide(st(connected="Home", seen=[("BYTE-Mesh-0000", -40)], search_s=999))
        self.assertNotEqual(a[0], "join")
        a = decide(st(connected="Home", seen=[("BYTE-Mesh-0000", -40)], hosting=True, host_class="fixed_parallel"))
        self.assertEqual(a[0], "stop_host")

    def test_cannot_join_does_not_host_against_a_smaller_one(self):
        a = decide(st(host_class="fixed_parallel", can_join=False, seen=[("BYTE-Mesh-0000", -40)], search_s=999))
        self.assertEqual(a[0], "wait")
        a = decide(st(host_class="fixed_parallel", can_join=False, seen=[("BYTE-Mesh-FFFF", -40)], search_s=999))
        self.assertEqual(a[0], "host")          # mine is smaller: the other one gives way

    def test_collision_smaller_wins(self):
        seen = [("BYTE-Mesh-0000", -60)]
        self.assertEqual(decide(st(hosting=True, seen=seen))[:2], ("join", "BYTE-Mesh-0000"))
        self.assertEqual(decide(st(hosting=True, seen=seen, can_join=False))[0], "stop_host")
        self.assertEqual(decide(st(hosting=True, seen=[("BYTE-Mesh-FFFF", -30)]))[0], "host")
        self.assertEqual(decide(st(hosting=True, seen=seen, host_class="random"))[0], "host")   # random names do not collide

    def test_wait_then_host_per_rank(self):
        for hc, d in (("fixed_parallel", 7), ("fixed_exclusive", 22), ("random", 37)):
            a = decide(st(host_class=hc, search_s=d - 1))
            self.assertEqual(a[0], "wait", hc)
            self.assertIn("1 s", a[2])
            self.assertEqual(decide(st(host_class=hc, search_s=d))[0], "host", hc)

    def test_none_never_hosts(self):
        self.assertEqual(decide(st(host_class="none", search_s=10 ** 6))[0], "wait")

    def test_exclusive_hosts_only_without_wifi(self):
        self.assertEqual(decide(st(connected="Home", search_s=10 ** 6))[0], "wait")
        self.assertEqual(decide(st(host_class="fixed_parallel", connected="Home", search_s=10 ** 6))[0], "host")


class Automatic(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.t = [1000.0]

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self, node_id, driver):
        h = Hotspot(fake_node(self.folder, node_id), driver)
        h.clock = lambda: self.t[0]
        return h

    def run_ticks(self, hots, n):
        for _ in range(n):
            for h in hots:
                h.tick()
            self.t[0] += hs.TICK

    def check_converged(self, a, b):
        hosts = [h for h in (a, b) if h.state()["role"] == "hosting"]
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].own_ssid, "BYTE-Mesh-0000")
        o = b if hosts[0] is a else a
        self.assertEqual(o.state()["role"], "joined")
        self.assertEqual(o.state()["ssid"], "BYTE-Mesh-0000")

    def test_two_hosts_converge(self):
        """Both open a hotspot out of range of each other, then meet: the smaller name stays, the other one joins it."""
        da, db = FakeDriver({}), FakeDriver({})
        a, b = self.make("0000aaaa", da), self.make(E2F1, db)
        self.run_ticks([a, b], 8)
        self.assertTrue(a.state()["hosting"] and b.state()["hosting"])
        air = {**da.air, **db.air}
        da.air = db.air = air
        self.run_ticks([a, b], 3)
        self.check_converged(a, b)
        self.assertNotIn("BYTE-Mesh-E2F1", air)

    def test_two_start_together(self):
        air = {}
        a, b = self.make(E2F1, FakeDriver(air)), self.make("0000aaaa", FakeDriver(air))
        self.run_ticks([a, b], 10)
        self.check_converged(a, b)

    def test_host_leaves_joiner_searches_again(self):
        air = {}
        a, b = self.make("0000aaaa", FakeDriver(air)), self.make(E2F1, FakeDriver(air))
        self.run_ticks([a, b], 10)
        a.set_enabled(False)
        self.assertEqual(a.state()["role"], "off")
        self.run_ticks([b], 1)
        self.assertIn(b.state()["role"], ("waiting", "searching"))
        self.run_ticks([b], 8)
        self.assertEqual(b.state()["role"], "hosting")

    def test_enabled_saved(self):
        a = self.make(E2F1, FakeDriver({}))
        self.assertTrue(a.enabled)
        a.set_enabled(False)
        self.assertFalse(self.make(E2F1, FakeDriver({})).enabled)

    def test_lock_says_why_and_never_moves(self):
        """owner 15.12.2026: on the PC (Hotspot-24 for the Laptop) and the Laptop the hotspot stays as the owner fixed it
        (hotspot.json enabled:false + "lock"); the switch must not stay silent: every change answers with the reason,
        the state carries it, and BYTE opens no hotspot there, also when the automatic rule would."""
        n = fake_node(self.folder, E2F1)
        with open(os.path.join(n.data_dir, "hotspot.json"), "w", encoding="utf-8") as f:
            json.dump({"enabled": False, "offers": [], "lock": "the Laptop must never join a BYTE network"}, f)
        d = FakeDriver({"BYTE-Mesh-0001": {"pw": hs.passphrase_for("BYTE-Mesh-0001"), "dbm": -40}})
        h = Hotspot(n, d)
        h.clock = lambda: self.t[0]
        for call in (lambda: h.set_enabled(True), lambda: h.set_share(True), lambda: h.set_name("BYTE-Mine")):
            with self.assertRaises(hs.Locked) as e:
                call()
            self.assertIn("the Laptop must never join", str(e.exception))
        self.run_ticks([h], 12)
        s = h.state()
        self.assertEqual((s["enabled"], s["hosting"], s["ssid"]), (False, False, None))
        self.assertEqual(s["locked"], "the Laptop must never join a BYTE network")
        self.assertFalse(s["own"]["can"])
        self.assertIn("Locked on this device", s["own"]["line"])
        with open(os.path.join(n.data_dir, "hotspot.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["lock"], "the Laptop must never join a BYTE network")   # stays on disk
        # enabled:true + lock (the PC): stays on its own Wi-Fi, never opens its own hotspot, even alone for a long time
        n2 = fake_node(self.folder + "2", "0000aaaa")
        with open(os.path.join(n2.data_dir, "hotspot.json"), "w", encoding="utf-8") as f:
            json.dump({"enabled": True, "lock": "Hotspot-24 is the PC's own hotspot"}, f)
        h2 = Hotspot(n2, FakeDriver({}, host_class="fixed_parallel"))
        h2.clock = lambda: self.t[0]
        self.run_ticks([h2], 20)
        self.assertFalse(h2.state()["hosting"])

    def test_offer_is_joined(self):
        """An Android phone runs a LocalOnlyHotspot with a random name; its node got the credentials."""
        air = {"DIRECT-xy-Phone": {"pw": "r4nd0mpass", "dbm": -45}}
        a = self.make(E2F1, FakeDriver(air))
        self.assertEqual(a.state()["role"], "searching")
        with self.assertRaises(ValueError):
            a.offer("x", "short")
        s = a.offer("DIRECT-xy-Phone", "r4nd0mpass", "phone")
        self.assertEqual(s["offers"], [{"ssid": "DIRECT-xy-Phone", "passphrase": "r4nd0mpass", "from": "phone"}])
        a.tick()
        s = a.state()
        self.assertEqual((s["role"], s["ssid"]), ("joined", "DIRECT-xy-Phone"))

    def test_peers_on_wifi_stay(self):
        n = fake_node(self.folder, E2F1)
        n.nearby.drivers["wifi"] = types.SimpleNamespace(found=lambda: [{"id": "x"}])
        h = Hotspot(n, FakeDriver({}, host_class="fixed_parallel", connected="Home"))
        h.tick()
        s = h.state()
        self.assertEqual((s["role"], s["ssid"], s["hosting"]), ("staying", "Home", False))

    def test_waiting_shows_seconds(self):
        a = self.make(E2F1, FakeDriver({}))
        a.tick()
        s = a.state()
        self.assertEqual((s["role"], s["wait_s"]), ("waiting", 22))

    def test_driver_error_never_raises(self):
        d = FakeDriver({})
        d.scan = lambda: 1 / 0
        a = self.make(E2F1, d)
        a.tick()
        self.assertIn("error", a.state()["reason"])

    def test_termux_and_unavailable(self):
        with mock.patch.dict(os.environ, {"PREFIX": "/data/data/com.termux/files/usr"}):
            d = hs.pick_driver()
        self.assertIsInstance(d, hs.TermuxDriver)
        a = self.make(E2F1, d)
        a.tick()
        s = a.state()
        self.assertEqual((s["present"], s["role"]), (False, "unavailable"))
        self.assertIn("BYTE app", s["reason"])


class FakeWin(hs.WindowsDriver):
    def __init__(self, state, path=None):
        super().__init__(path)
        self.st = dict(state)
        self.cmds = []

    def helper(self, cmd="status", ssid="", pw="", timeout=15):
        self.cmds.append(cmd)
        out = dict(self.st, ok=True)
        if cmd in ("start", "configure"):
            out.update(prev_ssid=self.st["ssid"], prev_pass=self.st.get("pass"))
            self.st.update(ssid=ssid, **{"pass": pw})
        if cmd == "start":
            self.st["state"] = "On"
            out.update(result="Success", state="On", ssid=ssid)
        if cmd == "stop":
            self.st["state"] = "Off"
            out.update(result="Success", state="Off")
        out.pop("pass", None)
        return out


NETSH = """
Interface name : WLAN
There are 3 networks currently visible.

SSID 1 : BYTE-Mesh-0000
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 60%
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 90%
SSID 2 : Home
    BSSID 1                 : aa:bb:cc:dd:ee:03
         Signal             : 40%
"""


class Windows(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.path = os.path.join(self.folder, "owner.json")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_busy_hotspot_is_never_touched(self):
        d = FakeWin({"state": "On", "ssid": "Hotspot-24", "pass": "secret123"}, self.path)
        c = d.caps()
        self.assertEqual((c["host_class"], c["can_join"]), ("none", False))
        self.assertEqual(c["reason"], "Mobile hotspot busy (Hotspot-24).")
        self.assertFalse(d.host_start("BYTE-Mesh-E2F1", "x" * 12))
        self.assertTrue(d.host_stop())
        self.assertFalse(d.join("BYTE-Mesh-0000", "x"))
        self.assertEqual(set(d.cmds), {"status"})
        self.assertEqual(d.st["ssid"], "Hotspot-24")

    def test_windows_capability_says_why(self):
        """Windows' own TetheringCapability for the current connection: anything but Enabled -> no hotspot, one line why."""
        d = FakeWin({"state": "Off", "ssid": "x", "cap": "DisabledByHardwareLimitation"}, self.path)
        c = d.caps()
        self.assertEqual((c["host_class"], c["parallel"]), ("none", False))
        self.assertIn("so BYTE keeps your Wi-Fi", c["reason"])
        self.assertIn("(Weird)", FakeWin({"state": "Off", "ssid": "x", "cap": "Weird"}, self.path).caps()["reason"])
        c = FakeWin({"state": "Off", "ssid": "x", "cap": "Enabled"}, self.path).caps()
        self.assertEqual((c["host_class"], c["parallel"]), ("fixed_parallel", True))

    def test_off_is_used_and_owner_settings_come_back(self):
        d = FakeWin({"state": "Off", "ssid": "Hotspot-24", "pass": "secret123"}, self.path)
        self.assertEqual(d.caps()["host_class"], "fixed_parallel")
        self.assertTrue(d.host_start("BYTE-Mesh-E2F1", "bytemesh-d8fc843ea4d9d471"))
        self.assertTrue(d.hosting())
        self.assertEqual(d.caps()["host_class"], "fixed_parallel")   # ours: still usable
        self.assertTrue(d.host_stop())
        self.assertEqual((d.st["state"], d.st["ssid"], d.st["pass"]), ("Off", "Hotspot-24", "secret123"))
        self.assertFalse(os.path.exists(self.path))

    def test_automatic_on_busy_pc(self):
        h = Hotspot(fake_node(self.folder, E2F1), FakeWin({"state": "On", "ssid": "Hotspot-24"}))
        h.driver.scan = lambda: []
        h.driver.connected = lambda: "Home"
        h.clock = lambda: 10 ** 6
        h.search_t0 = 1
        h.tick()
        s = h.state()
        self.assertEqual((s["role"], s["host_class"], s["hosting"]), ("searching", "none", False))
        self.assertEqual(s["reason"], "Mobile hotspot busy (Hotspot-24).")
        self.assertNotIn("start", h.driver.cmds)

    def test_parse_netsh(self):
        self.assertEqual(sorted(hs.parse_netsh_networks(NETSH)), [("BYTE-Mesh-0000", -55), ("Home", -80)])
        self.assertEqual(hs.parse_netsh_interfaces("    Name : WLAN\n    SSID                   : Home\n    BSSID   : aa"), "Home")
        self.assertIsNone(hs.parse_netsh_interfaces("    Name : WLAN\n    State : disconnected\n"))


IW_AP_MANAGED = """Wiphy phy0
	max # scan SSIDs: 4
	Supported interface modes:
		 * IBSS
		 * managed
		 * AP
		 * AP/VLAN
		 * monitor
		 * P2P-client
		 * P2P-GO
	Band 1:
		Capabilities: 0x1862
	software interface modes (can always be added):
		 * AP/VLAN
		 * monitor
	valid interface combinations:
		 * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
		   total <= 3, #channels <= 2
	HT Capability overrides:
"""

IW_BROADCOM = """Wiphy phy0
	max # scan SSIDs: 10
	Supported interface modes:
		 * IBSS
		 * managed
	Band 1:
		Capabilities: 0x1062
	Supported commands:
		 * new_interface
"""

# the real Laptop (laptop, Broadcom BCM4360 14e4:43a0, driver wl, kernel 7.0.0-48), `iw list` 15.12.2026 13:57,
# shortened (all of it: assistant reports/byte-hotspot-concurrency/laptop-iw-20261215.txt)
IW_LAPTOP_WL = """Wiphy phy0
	wiphy index: 0
	max # scan SSIDs: 1
	Supported interface modes:
		 * IBSS
		 * managed
	Band 1:
		Frequencies:
			* 2412.0 MHz [1] (20.0 dBm)
			* 2462.0 MHz [11] (20.0 dBm)
			* 2467.0 MHz [12] (20.0 dBm) (no IR)
			* 2472.0 MHz [13] (20.0 dBm) (no IR)
			* 2484.0 MHz [14] (20.0 dBm) (no IR)
	Band 2:
		Frequencies:
			* 5745.0 MHz [149] (30.0 dBm)
	Supported commands:
		 * set_interface
		 * new_key
		 * connect
		 * disconnect
	software interface modes (can always be added):
	interface combinations are not supported
	Device supports scan flush.
"""

IW_ONE_CHANNEL = """Wiphy phy0
	Supported interface modes:
		 * managed
		 * AP
		 * monitor
	Band 2:
		Frequencies:
			* 5180.0 MHz [36] (22.0 dBm)
			* 5260.0 MHz [52] (22.0 dBm) (radar detection)
			* 5745.0 MHz [149] (22.0 dBm)
	valid interface combinations:
		 * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
		   total <= 3, #channels <= 1
"""

IW_LINK_149 = """Connected to aa:bb:cc:00:00:04 (on wlp3s0)
	SSID: Hotspot-24
	freq: 5745.0
	signal: -48 dBm
"""

IW_AP_ONLY = """Wiphy phy0
	Supported interface modes:
		 * managed
		 * AP
	valid interface combinations:
		 * #{ managed, AP } <= 1,
		   total <= 1, #channels <= 1
"""


class Linux(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(hs.parse_iw_list(IW_AP_MANAGED), {"ap": True, "ap_with_managed": True, "channels": 2, "no_ap_mhz": []})
        self.assertEqual(hs.parse_iw_list(IW_BROADCOM), {"ap": False, "ap_with_managed": False, "channels": 0, "no_ap_mhz": []})
        self.assertEqual(hs.parse_iw_list(IW_AP_ONLY), {"ap": True, "ap_with_managed": False, "channels": 0, "no_ap_mhz": []})
        c = hs.parse_iw_list(IW_LAPTOP_WL)    # the real Laptop (Broadcom BCM4360, driver wl), 15.12.2026
        self.assertEqual((c["ap"], c["ap_with_managed"], c["channels"]), (False, False, 0))
        self.assertEqual(c["no_ap_mhz"], [2467, 2472, 2484])
        c = hs.parse_iw_list(IW_ONE_CHANNEL)   # client + AP, but on one channel (most laptop chips)
        self.assertEqual((c["ap"], c["ap_with_managed"], c["channels"]), (True, True, 1))
        self.assertEqual(c["no_ap_mhz"], [5260])

    def test_channels(self):
        self.assertEqual([hs.channel_of(f) for f in (2412, 2437, 2484, 5180, 5745.0, 5955, None)], [1, 6, 14, 36, 149, 0, 0])
        self.assertEqual(hs.parse_iw_link(IW_LINK_149), {"ssid": "Hotspot-24", "mhz": 5745})
        self.assertEqual(hs.parse_iw_link("Not connected.\n"), {})
        self.assertEqual(hs.parallel_block(5745), "")
        self.assertEqual(hs.parallel_block(2437), "")
        self.assertIn("radar channel", hs.parallel_block(5500))              # DFS: no access point may start there
        self.assertIn("channel 6", hs.parallel_block(2437, [2437]))          # no IR on this chip
        self.assertEqual(hs.parallel_block(5955), hs.NO_PARALLEL_CHANNEL)    # 6 GHz: not handled, keep the Wi-Fi

    def caps(self, iw, nm=0):
        def run(cmd, timeout=15, env=None):
            return (0, iw) if cmd[0] == "iw" else (nm, "nmcli tool, version 1.46")
        with mock.patch.object(hs, "_run", run):
            return hs.LinuxDriver().caps()

    def test_caps(self):
        self.assertEqual(self.caps(IW_AP_MANAGED)["host_class"], "fixed_parallel")
        self.assertEqual(self.caps(IW_AP_ONLY)["host_class"], "fixed_exclusive")
        c = self.caps(IW_BROADCOM)   # Laptop (Broadcom wl): joins only
        self.assertEqual((c["host_class"], c["can_join"], c["present"]), ("none", True, True))
        c = self.caps(IW_LAPTOP_WL)
        self.assertEqual((c["host_class"], c["parallel"], c["reason"]), ("none", False, hs.NO_AP))
        c = self.caps(IW_AP_ONLY)    # AP, but not next to a client: hosts only without Wi-Fi, says so
        self.assertEqual((c["host_class"], c["reason"]), ("fixed_exclusive", hs.NO_PARALLEL))
        c = self.caps(IW_ONE_CHANNEL)
        self.assertEqual((c["host_class"], c["parallel"], c["same_channel"], c["reason"]), ("fixed_parallel", True, True, ""))

    def nm(self, link=None, connected="Home"):
        """A NetworkManager laptop next to its Wi-Fi `connected` (iw link `link`); returns (run, calls)."""
        calls = []

        def run(cmd, timeout=15, env=None):
            calls.append(cmd)
            if cmd[:2] == ["iw", "list"]:
                return 0, IW_ONE_CHANNEL
            if cmd[:2] == ["nmcli", "-v"]:
                return 0, "nmcli tool, version 1.46"
            if cmd[0] == "iw" and cmd[-1] == "link":
                return 0, link or IW_LINK_149
            if "DEVICE,TYPE" in cmd:
                return 0, "wlp3s0:wifi\nlo:loopback\n"
            if "ACTIVE,SSID" in cmd:
                return 0, f"yes:{connected}\n" if connected else "no:Other\n"
            if "NAME,DEVICE" in cmd:
                return 0, "Home Wi-Fi:wlp3s0\nlo:lo\n"
            if cmd[0] in ("dnsmasq", "udhcpd"):
                return -1, ""
            return 0, ""
        return run, calls

    def test_parallel_hotspot_takes_the_wifi_channel(self):
        """Next to the Wi-Fi on channel 149 the hotspot opens on a second interface on channel 149 (one radio)."""
        run, calls = self.nm()
        with mock.patch.object(hs, "_run", run):
            d = hs.LinuxDriver()
            d.caps()
            self.assertTrue(d.host_start("BYTE-Mesh-E2F1", None))
            self.assertIn(["iw", "dev", "wlp3s0", "interface", "add", "bytemesh0", "type", "__ap"], calls)
            add = next(c for c in calls if c[:3] == ["nmcli", "con", "add"])
            self.assertEqual(add[add.index("ifname") + 1], "bytemesh0")
            self.assertEqual(add[add.index("802-11-wireless.band") + 1], "a")
            self.assertEqual(add[add.index("802-11-wireless.channel") + 1], "149")
            self.assertTrue(d.restore("Home"))
            self.assertIn(["nmcli", "con", "up", "id", "Home Wi-Fi"], calls)   # the uplink's own connection
            calls.clear()
            self.assertTrue(d.host_start("BYTE-Mesh-E2F1", "x" * 12))         # with password: nmcli hotspot, same channel
            hot = next(c for c in calls if c[:4] == ["nmcli", "dev", "wifi", "hotspot"])
            self.assertEqual(hot[hot.index("channel") + 1], "149")
            self.assertEqual(hot[hot.index("ifname") + 1], "bytemesh0")

    def test_radar_channel_keeps_the_wifi(self):
        run, calls = self.nm(link=IW_LINK_149.replace("5745.0", "5500.0"))
        with mock.patch.object(hs, "_run", run):
            d = hs.LinuxDriver()
            d.caps()
            self.assertFalse(d.host_start("BYTE-Mesh-E2F1", None))
            self.assertIn("radar channel", d.last_error)
            self.assertFalse(any(c[:2] == ["iw", "dev"] and "add" in c for c in calls))   # nothing touched
            self.assertFalse(any(c[:3] == ["nmcli", "con", "add"] for c in calls))

    def test_tools_answer_in_english(self):
        """laptop 15.12.2026: German nmcli printed "ja:Hotspot-24", so connected() said no Wi-Fi."""
        seen = {}

        def fake(cmd, **kw):
            seen.update(kw)
            return types.SimpleNamespace(returncode=0, stdout=b"yes:Hotspot-24\n")
        with mock.patch.object(hs.os, "name", "posix"), mock.patch.object(hs.subprocess, "run", fake):
            self.assertEqual(hs._run(["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"]), (0, "yes:Hotspot-24\n"))
        self.assertEqual((seen["env"]["LC_ALL"], seen["env"]["LANG"]), ("C", "C"))

    def test_mac_says_why(self):
        with mock.patch.object(hs.sys, "platform", "darwin"), mock.patch.object(hs.os, "name", "posix"), \
                mock.patch.dict(os.environ, {"PREFIX": "", "BYTE_HOST": ""}):
            d = hs.pick_driver()
        self.assertIsInstance(d, hs.NoDriver)
        self.assertEqual(d.caps()["reason"], hs.MAC_REASON)
        self.assertFalse(self.caps(IW_AP_MANAGED, nm=-1)["present"])   # no NetworkManager (Phone B)

    def test_scan_and_connected(self):
        def run(cmd, timeout=15, env=None):
            if "SSID,SIGNAL,SECURITY,ACTIVE" in cmd:
                return 0, "BYTE-Mesh-0000:80::no\nBYTE-Mesh-0000:40::no\nweird\\:name:50:WPA2:no\n:30:WPA2:no\n"
            return 0, "no:Other\nyes:Home\n"
        with mock.patch.object(hs, "_run", run):
            d = hs.LinuxDriver()
            self.assertEqual(sorted(d.scan()), [("BYTE-Mesh-0000", -60), ("weird:name", -75)])
            self.assertEqual(d.connected(), "Home")
            self.assertIs(d.secure("BYTE-Mesh-0000"), False)   # open BYTE hotspot: joined without a password
            self.assertIs(d.secure("weird:name"), True)


WPA_SCAN = ("bssid / frequency / signal level / flags / ssid\n"
            "aa:bb:cc:00:00:01\t2437\t-48\t[WPA2-PSK-CCMP][ESS]\tBYTE-Mesh-C937\n"
            "aa:bb:cc:00:00:02\t2437\t-70\t[WPA2-PSK-CCMP][ESS]\tBYTE-Mesh-C937\n"
            "aa:bb:cc:00:00:03\t2412\t-60\t[ESS]\tHotspot-24\n"
            "aa:bb:cc:00:00:04\t2412\t-80\t[ESS]\t\n")
WPA_STATUS = "bssid=aa:bb:cc:00:00:03\nfreq=2412\nssid=Hotspot-24\nwpa_state=COMPLETED\nip_address=192.168.137.77\n"


class Wpa(unittest.TestCase):
    """Linux without NetworkManager (Ambio OS on the Phone B): wpa_cli + iw + hostapd."""

    def caps(self, iw=IW_AP_MANAGED, wpa=0, hostapd=1, mtk=False, env=None, ap0=True, mtk_ap=False):
        """mtk: /dev/wmtWifi exists; ap0: the driver answers the "A" with the interface ap0 (Phone B 12.12.2026)."""
        written = []

        def run(cmd, timeout=15, env=None):
            if cmd[0] == "iw":
                return (0, iw) if iw is not None else (-1, "")
            if cmd[0] == "hostapd":
                return hostapd, "hostapd v2.11"
            return wpa, WPA_STATUS

        def isdir(path):
            return path == "/sys/class/net/ap0" and ap0 and bool(written)

        class Wmt:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def write(self, t): written.append(t)

        with mock.patch.object(hs, "_run", run), mock.patch.object(hs.os.path, "exists", lambda p: mtk),                 mock.patch.object(hs.os.path, "isdir", isdir), mock.patch.object(hs.time, "sleep", lambda s: None),                 mock.patch("builtins.open", lambda *a, **k: Wmt()), mock.patch.dict(hs.os.environ, env or {}):
            c = hs.WpaDriver(dev="wlan0", run_dir=tempfile.mkdtemp(), mtk_ap=mtk_ap).caps()
        c["wmt"] = "".join(written)
        return c

    def test_caps(self):
        self.assertEqual(self.caps()["host_class"], "fixed_parallel")
        c = self.caps(iw=IW_AP_ONLY)      # AP only: wpa_supplicant keeps the interface, so it joins instead
        self.assertEqual((c["host_class"], c["can_join"], c["present"]), ("none", True, True))
        self.assertIn("joins BYTE hotspots instead", c["reason"])
        c = self.caps(mtk=True)                    # MediaTek wmt (Phone B) by default: no hosting, nothing written to the driver
        self.assertEqual((c["host_class"], c["wmt"]), ("none", ""))
        self.assertIn("MediaTek", c["reason"])
        on = {"BYTE_HOTSPOT_MTK_AP": "1"}
        c = self.caps(mtk=True, iw=IW_AP_ONLY, env=on)   # opt-in: "A" -> ap0 from the driver, hosting next to the station
        self.assertEqual((c["host_class"], c["wmt"]), ("fixed_parallel", "A"))
        c = self.caps(mtk=True, iw=IW_AP_ONLY, mtk_ap=True)   # the same by node config hotspot_mtk_ap (phone B, 21.12.2026)
        self.assertEqual((c["host_class"], c["wmt"]), ("fixed_parallel", "A"))
        c = self.caps(mtk=True, ap0=False, env=on)       # the driver gives no ap0: joins instead
        self.assertEqual(c["host_class"], "none")
        self.assertIn("MediaTek", c["reason"])
        self.assertEqual(self.caps(mtk=True, hostapd=-1, env=on)["host_class"], "none")
        self.assertEqual(self.caps(hostapd=-1)["host_class"], "none")
        c = self.caps(iw=None)
        self.assertFalse(c["present"])
        self.assertIn("iw", c["reason"])
        self.assertFalse(self.caps(wpa=-1)["present"])

    def test_scan_connected_join(self):
        calls = []

        def run(cmd, timeout=15, env=None):
            calls.append(cmd[3:])
            a = cmd[3]
            if a == "scan_results":
                return 0, WPA_SCAN
            if a == "status":
                return 0, ("ssid=BYTE-Mesh-C937\nwpa_state=COMPLETED\n" if any(c[:1] == ["enable_network"] for c in calls)
                           else WPA_STATUS)
            if a == "add_network":
                return 0, "3\n"
            return 0, "OK\n"
        with mock.patch.object(hs, "_run", run):
            d = hs.WpaDriver(dev="wlan0", run_dir=tempfile.mkdtemp())
            self.assertEqual(sorted(d.scan()), [("BYTE-Mesh-C937", -48), ("Hotspot-24", -60)])
            self.assertEqual(d.connected(), "Hotspot-24")
            self.assertTrue(d.join("BYTE-Mesh-C937", "secretpass"))
            self.assertIn(["set_network", "3", "psk", '"secretpass"'], calls)
            self.assertNotIn(["save_config"], calls)     # never saved: the own Wi-Fi config stays as it is
            self.assertFalse(d.hosting())

    def test_parse(self):
        self.assertEqual(hs.parse_wpa_status("wpa_state=SCANNING\n")["wpa_state"], "SCANNING")
        self.assertEqual(hs.parse_wpa_scan("garbage\n"), [])

def api(port, path, body=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else json.dumps(body).encode(),
                               headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(r, timeout=5).read())


class Api(unittest.TestCase):
    def test_endpoints(self):
        from mesh.node import Node, app_server
        from tests.test_address import make_config
        folder = tempfile.mkdtemp()
        try:
            k = Node(make_config(folder, "H", 19641, nearby={"interval": 60}))
            k.hotspot = Hotspot(k, FakeDriver({"BYTE-Mesh-0001": {"pw": hs.passphrase_for("BYTE-Mesh-0001"), "dbm": -50}}))
            s = app_server(k)
            threading.Thread(target=s.serve_forever, daemon=True).start()
            try:
                g = api(19641, "/api/hotspot")
                self.assertEqual(set(g), {"enabled", "present", "role", "ssid", "host_ssid", "hosting", "host_class", "parallel",
                                          "can_join", "reason", "seen", "offers", "wait_s", "own", "welcome"})
                self.assertEqual(g["host_ssid"], hs.ssid_for(k.signing_key.id))
                r = api(19641, "/api/hotspot/search", {})
                self.assertEqual((r["role"], r["ssid"]), ("joined", "BYTE-Mesh-0001"))
                self.assertEqual(r["seen"], [{"ssid": "BYTE-Mesh-0001", "signal": -50}])
                self.assertFalse(api(19641, "/api/hotspot", {"enabled": False})["enabled"])
                k.hotspot.locked = "kept as the owner set it"      # locked: 409 with the state and the reason
                with self.assertRaises(urllib.error.HTTPError) as e:
                    api(19641, "/api/hotspot", {"share": True})
                self.assertEqual(e.exception.code, 409)
                b = json.loads(e.exception.read())
                self.assertIn("kept as the owner set it", b["error"])
                self.assertEqual(b["locked"], "kept as the owner set it")
                k.hotspot.locked = ""
                o = api(19641, "/api/hotspot/offer", {"ssid": "DIRECT-ab", "passphrase": "12345678", "from": "phone"})
                self.assertEqual(o["offers"][0]["ssid"], "DIRECT-ab")
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(f"http://127.0.0.1:19641/api/hotspot", timeout=5)
                self.assertEqual(e.exception.code, 403)
            finally:
                s.shutdown()
                s.server_close()
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class DropsWifi(FakeDriver):
    """A chip that claims client + AP but loses the client when the AP opens (or keeps it: drops=False)."""

    def __init__(self, drops=True, **kw):
        super().__init__({}, host_class="fixed_parallel", connected="Home", **kw)
        self.drops, self.restored = drops, []

    def host_start(self, ssid, pw):
        ok = super().host_start(ssid, pw)
        if ok and self.drops:
            self.conn = None
        return ok

    def restore(self, ssid):
        self.restored.append(ssid)
        self.conn = ssid
        return True


class UplinkGuard(unittest.TestCase):
    """owner 15.12.2026: the own hotspot never costs the Wi-Fi the device is on; if a chip loses it anyway, the hotspot
    closes at once, the Wi-Fi comes back, and the device never tries both again (it says why in one line)."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.events = []

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self, d):
        n = fake_node(self.folder, E2F1)
        n.event = lambda kind, text: self.events.append(text)
        h = Hotspot(n, d)
        h.sleep = lambda s: None
        return h, n

    def test_wifi_lost_closes_the_hotspot_and_brings_the_wifi_back(self):
        d = DropsWifi()
        h, n = self.make(d)
        h.set_share(True)
        s = h.state()
        self.assertEqual((s["hosting"], s["ssid"], d.restored, d.conn), (False, "Home", ["Home"], "Home"))
        self.assertIn(("host_stop",), d.calls)
        self.assertEqual((s["host_class"], s["parallel"], s["reason"]), ("fixed_exclusive", False, hs.NO_PARALLEL))
        self.assertIn("took the Wi-Fi Home away", self.events[-1])
        with open(os.path.join(n.data_dir, "hotspot.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["no_parallel"], hs.NO_PARALLEL)   # learned for good, also after a restart
        for _ in range(5):
            h.tick()
        self.assertEqual(sum(1 for c in d.calls if c[0] == "host_start"), 1)   # never again next to the Wi-Fi
        d2 = DropsWifi()
        h2 = Hotspot(n, d2)
        h2.sleep = lambda s: None
        h2.tick()
        self.assertEqual((h2.state()["host_class"], h2.state()["hosting"]), ("fixed_exclusive", False))
        self.assertFalse(any(c[0] == "host_start" for c in d2.calls))
        d3 = DropsWifi()
        d3.conn = None                    # without Wi-Fi it still opens its hotspot
        h3 = Hotspot(n, d3)
        h3.sleep = lambda s: None
        h3.tick()
        self.assertTrue(h3.state()["hosting"])

    def test_wifi_kept_logs_it(self):
        d = DropsWifi(drops=False)
        h, _ = self.make(d)
        h.set_share(True)
        s = h.state()
        self.assertEqual((s["hosting"], s["ssid"], s["parallel"], d.restored), (True, "Home", True, []))
        self.assertIn("next to the Wi-Fi Home (Wi-Fi kept)", self.events[-1])

    def test_driver_reason_is_shown_and_not_retried_every_tick(self):
        class Radar(FakeDriver):
            last_error = ""

            def host_start(self, ssid, pw):
                self.calls.append(("host_start", ssid))
                self.last_error = "Your Wi-Fi runs on channel 100, a radar channel where no hotspot may open; BYTE keeps your Wi-Fi."
                return False
        d = Radar({}, host_class="fixed_parallel", connected="Home")
        h, _ = self.make(d)
        h.set_share(True)
        self.assertIn("radar channel", h.state()["reason"])
        for _ in range(5):
            h.tick()
        self.assertEqual(sum(1 for c in d.calls if c[0] == "host_start"), 1)
        self.assertEqual(h.state()["ssid"], "Home")

    def test_exclusive_chip_never_leaves_the_wifi(self):
        d = FakeDriver({"BYTE-Mesh-0001": {"pw": hs.passphrase_for("BYTE-Mesh-0001"), "dbm": -40}},
                       host_class="fixed_exclusive", connected="Home")
        h, _ = self.make(d)
        h.set_share(True)
        for _ in range(5):
            h.tick()
        s = h.state()
        self.assertEqual((s["ssid"], s["hosting"], s["reason"]), ("Home", False, hs.NO_PARALLEL))
        self.assertFalse(any(c[0] in ("host_start", "join") for c in d.calls))
        self.assertEqual((s["own"]["blocked"], s["own"]["line"]), (True, hs.NO_PARALLEL))   # the switch says why

    def test_locked_laptop_line_says_what_the_chip_can(self):
        n = fake_node(self.folder, E2F1)
        with open(os.path.join(n.data_dir, "hotspot.json"), "w", encoding="utf-8") as f:
            json.dump({"enabled": False, "lock": "the Laptop must never join a BYTE network"}, f)

        class Wl(FakeDriver):
            def caps(self):
                return {"host_class": "none", "can_join": True, "present": True, "reason": hs.NO_AP}
        h = Hotspot(n, Wl({}, connected="Hotspot-24"))
        h.tick()
        line = h.state()["own"]["line"]
        self.assertIn("Locked on this device: the Laptop must never join", line)
        self.assertIn("cannot open a hotspot", line)


class PasswordInName(unittest.TestCase):
    """owner 21.12.2026 18:38: where no open hotspot is possible, the name carries the password: "PW:48213977" (30.12.2026 19:09)."""

    def test_naming(self):
        self.assertEqual(hs.digits_for(E2F1), "75822990")
        self.assertEqual(hs.pw_name_for(E2F1), "Password:75822990")        # owner 30.12.2026 21:07: «Password:» spelled out + the digits
        self.assertEqual(hs.pw_in_name("Password:48213977"), "48213977"); self.assertEqual(hs.pw_in_name("DIRECT-By-Password: 48213977"), "48213977")
        self.assertEqual(len("DIRECT-By-Password:48213977".encode()), 27); self.assertEqual(hs.wifi_qr("Password:48213977", "48213977"), "WIFI:T:WPA;S:Password\\:48213977;P:48213977;;")
        self.assertIsNone(hs.pw_in_name("Password 48213977"))   # the English word without the colon was never a BYTE name
        self.assertEqual(hs.digits_for("0000aaaa"), "70141128")
        self.assertTrue(all(len(hs.digits_for(f"{i:08x}")) == 8 and hs.digits_for(f"{i:08x}").isdigit() for i in range(50)))
        self.assertEqual(hs.pw_in_name("PW:48213977"), "48213977")
        self.assertEqual(hs.pw_in_name("Passwort 48213977"), "48213977")   # 0.144's name is still read
        # owner 30.12.2026: «PW oder Passwort, Doppelpunkt und dann das Passwort»: both forms are read
        for n in ("Passwort:48213977", "Passwort: 48213977", "PW: 48213977", "DIRECT-By-Passwort:48213977"):
            self.assertEqual(hs.pw_in_name(n), "48213977", n); self.assertTrue(hs.is_byte(n), n)
        self.assertLessEqual(len("DIRECT-By-Passwort:48213977".encode()), 32)
        self.assertEqual(hs.pw_in_name("BYTE pw 48213977"), "48213977")    # the oldest name too
        for i in range(200):                                                # never over the 32 bytes of an SSID
            self.assertLessEqual(len(("DIRECT-xy-" + hs.pw_name_for(f"{i:08x}")).encode()), 32)
        self.assertEqual(len("DIRECT-By-PW:48213977".encode()), 21)
        self.assertIsNone(hs.pw_in_name("PW:4821397")); self.assertIsNone(hs.pw_in_name("PW 48213977"))
        self.assertIsNone(hs.pw_in_name("Passwort 4821397")); self.assertIsNone(hs.pw_in_name("BYTE-pw-48213977"))
        # a phone without root: Wi-Fi Direct group, the password anywhere in the name (0.118, task 5b74)
        self.assertEqual(hs.pw_in_name("DIRECT-By-PW:48213977"), "48213977"); self.assertTrue(hs.is_byte("DIRECT-By-PW:48213977"))
        self.assertEqual(hs.pw_in_name("DIRECT-By-Passwort 48213977"), "48213977"); self.assertTrue(hs.is_byte("DIRECT-By-Passwort 48213977"))
        self.assertIsNone(hs.pw_in_name("DIRECT-By-PW:482139771"))
        self.assertTrue(hs.is_byte("PW:48213977")); self.assertTrue(hs.is_byte("BYTE-Mesh-0000")); self.assertFalse(hs.is_byte("Home"))
        # the colon is escaped in the Wi-Fi QR text (ZXing WIFI: format), so a camera reads the name whole
        self.assertEqual(hs.wifi_qr("PW:48213977", "48213977"), "WIFI:T:WPA;S:PW\\:48213977;P:48213977;;")

    def test_colon_survives_every_scan_reader(self):
        """The colon of «PW:» in the readers of each platform's scan output (nmcli -t splits fields at colons)."""
        self.assertEqual([e["ssid"] for e in hs.parse_nmcli_list("PW\\:48213977:80:WPA2:no\n")], ["PW:48213977"])
        self.assertEqual(hs.parse_netsh_networks("SSID 1 : PW:48213977\n    Signal             : 80%\n")[0][0], "PW:48213977")
        self.assertEqual(hs.parse_wpa_scan("aa:bb:cc:dd:ee:ff\t2437\t-40\t[WPA2-PSK-CCMP][ESS]\tDIRECT-By-PW:48213977\n")[0][0],
                         "DIRECT-By-PW:48213977")
        self.assertIn("<hex>50573A3438323133393737</hex>", hs.windows_profile_xml("PW:48213977", "48213977"))
        self.assertIn("<name>PW:48213977</name>", hs.windows_profile_xml("PW:48213977", "48213977"))

    def test_password_platform_hosts_under_the_pw_name_and_joiners_read_it(self):
        folder = tempfile.mkdtemp()
        try:
            air = {}
            host = Hotspot(fake_node(folder, E2F1), FakeDriver(air, host_class="fixed_parallel", opens_open=False))
            s = host.set_share(True)
            self.assertEqual((s["own"]["ssid"], s["own"]["open"], s["own"]["passphrase"]), ("Password:75822990", False, "75822990"))
            self.assertEqual(s["own"]["qr"], "WIFI:T:WPA;S:Password\\:75822990;P:75822990;;")
            self.assertEqual(air["Password:75822990"]["pw"], "75822990")  # really hosted with the digits
            jd = FakeDriver(air, host_class="none")
            j = Hotspot(fake_node(folder, "0000aaaa"), jd)
            j.tick()
            self.assertEqual(jd.conn, "Password:75822990")               # joined with the password from the name
            # an open platform keeps BYTE-Mesh-XXXX; an owner's own name keeps the computed passphrase
            o = Hotspot(fake_node(folder, "0000bbbb"), FakeDriver({}, host_class="fixed_parallel"))
            o.tick(); self.assertEqual(o.own_ssid, "BYTE-Mesh-0000")
            n = Hotspot(fake_node(folder, "0000cccc"), FakeDriver({}, host_class="fixed_parallel", opens_open=False))
            n.set_share(True); n.set_name("Cafe")
            self.assertEqual((n.own_ssid, n.host_pw()), ("BYTE-Cafe", hs.passphrase_for("BYTE-Cafe")))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class NameForm(unittest.TestCase):
    """owner 30.12.2026: «PW oder Passwort, Doppelpunkt und dann das Passwort»: both forms exist, the owner picks one."""

    def test_both_forms_are_offered_and_read(self):
        self.assertEqual(hs.PW_FORMS, ("Password:", "PW:", "Passwort:"))   # 21:07: Password: spelled out is the default
        self.assertEqual(hs.pw_names_for(E2F1), [{"form": "Password:", "ssid": "Password:75822990"}, {"form": "PW:", "ssid": "PW:75822990"},
                                                 {"form": "Passwort:", "ssid": "Passwort:75822990"}])
        self.assertEqual([o["ssid"] for o in hs.pw_names_for(E2F1, "DIRECT-By-")],
                         ["DIRECT-By-Password:75822990", "DIRECT-By-PW:75822990", "DIRECT-By-Passwort:75822990"])
        for o in hs.pw_names_for(E2F1, "DIRECT-By-"):
            self.assertLessEqual(len(o["ssid"].encode()), 32); self.assertEqual(hs.pw_in_name(o["ssid"]), "75822990")
        self.assertEqual(hs.pw_name_for(E2F1, "Passwort:"), "Passwort:75822990")
        # what the owner types or taps: with or without the colon, any case; the default is PW:
        for t, want in (("Password", "Password:"), ("password:", "Password:"), ("PW", "PW:"), ("pw:", "PW:"), ("Passwort", "Passwort:"),
                        ("passwort:", "Passwort:"), ("", "Password:"), (None, "Password:")):
            self.assertEqual(hs.pw_form(t), want)
        with self.assertRaises(ValueError):
            hs.pw_form("Kennwort")

    def test_owner_picks_the_form_and_a_running_hotspot_follows(self):
        folder = tempfile.mkdtemp()
        try:
            air = {}
            h = Hotspot(fake_node(folder, E2F1), FakeDriver(air, host_class="fixed_parallel", opens_open=False))
            s = h.set_share(True)
            self.assertEqual(s["own"]["ssid"], "Password:75822990"); self.assertEqual(s["own"]["pw_form"], "Password:")
            self.assertEqual([o["ssid"] for o in s["own"]["pw_forms"]], ["Password:75822990", "PW:75822990", "Passwort:75822990"])   # to pick from
            s = h.set_pw_form("Passwort")
            self.assertEqual((s["own"]["ssid"], s["own"]["pw_form"], s["own"]["passphrase"]), ("Passwort:75822990", "Passwort:", "75822990"))
            self.assertIn("Passwort:75822990", air); self.assertNotIn("Password:75822990", air)   # reopened under the other form
            self.assertEqual(air["Passwort:75822990"]["pw"], "75822990")
            with open(h.path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["pw_form"], "Passwort:")                           # survives a restart
            h2 = Hotspot(fake_node(folder, E2F1), FakeDriver(air, host_class="fixed_parallel", opens_open=False))
            h2.tick(); self.assertEqual(h2.own_ssid, "Passwort:75822990")
            jd = FakeDriver(air, host_class="none"); j = Hotspot(fake_node(folder, "0000aaaa"), jd); j.tick()
            self.assertEqual(jd.conn, "Passwort:75822990")                                       # a joiner reads the other form too
            with self.assertRaises(ValueError):
                h2.set_pw_form("Kennwort")
            # an open platform (BYTE-Mesh-XXXX) and an owner's own name offer no forms: the name carries no password
            o = Hotspot(fake_node(folder, "0000bbbb"), FakeDriver({}, host_class="fixed_parallel")); o.tick()
            self.assertNotIn("pw_forms", o.state()["own"])
            n = Hotspot(fake_node(folder, "0000cccc"), FakeDriver({}, host_class="fixed_parallel", opens_open=False)); n.set_name("Cafe")
            self.assertNotIn("pw_forms", n.state()["own"])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class StaleName(unittest.TestCase):
    def test_hotspot_left_under_an_old_name_is_reopened(self):
        """phone B 21.12.2026: hostapd still ran as BYTE-Mesh-8CA7 from an older node id while the node called it 3437."""
        folder = tempfile.mkdtemp()
        try:
            air = {"BYTE-Mesh-8CA7": {"pw": None, "dbm": -40}}
            d = FakeDriver(air, host_class="fixed_parallel")
            d.hosted = "BYTE-Mesh-8CA7"
            events = []
            n = fake_node(folder, E2F1); n.event = lambda kind, text, *a, **k: events.append(text)
            h = Hotspot(n, d)
            h.set_share(True)
            self.assertEqual(d.hosted, "BYTE-Mesh-E2F1"); self.assertNotIn("BYTE-Mesh-8CA7", air)
            self.assertTrue(any("old name" in e for e in events))
            self.assertEqual(h.state()["own"]["ssid"], "BYTE-Mesh-E2F1")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class AppHost(unittest.TestCase):
    """Android: the app opens the hotspot and posts it (own, addr); the node serves the welcome page on that address."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self):
        n = fake_node(self.folder, E2F1)
        n.cfg = {"welcome_dir": n.data_dir, "welcome_addrs": ["127.0.0.1"], "welcome_ports": [0], "welcome_dns_port": 0}
        n.name = "Phone"
        with mock.patch.dict(os.environ, {"BYTE_HOST": "android-app"}):
            d = hs.pick_driver()
        self.assertIsInstance(d, hs.TermuxDriver)
        h = Hotspot(n, d)
        h.started = True   # as in a real node process: the welcome page may run
        return h

    def test_app_hotspot_gets_the_welcome_page(self):
        h = self.make()
        try:
            with self.assertRaises(ValueError):
                h.offer("AndroidShare_7969", "short", own=True, addr="192.168.43.1")
            with self.assertRaises(ValueError):
                h.offer("BYTE-Mesh-E2F1", "", own=True, addr="not-an-ip", open_=True)
            s = h.offer("AndroidShare_7969", "r4nd0mpass", "Phone", own=True, addr="127.0.0.1")
            self.assertEqual((s["role"], s["hosting"], s["host_ssid"]), ("hosting", True, "AndroidShare_7969"))
            o = s["own"]
            self.assertEqual((o["on"], o["byte"], o["open"], o["passphrase"], o["addr"], o["app"]), (True, True, False, "r4nd0mpass", "127.0.0.1", True))
            self.assertEqual(o["qr"], "WIFI:T:WPA;S:AndroidShare_7969;P:r4nd0mpass;;")
            w = s["welcome"]
            self.assertTrue(w["on"]); self.assertTrue(w["url"].startswith("http://127.0.0.1:")); self.assertEqual(w["addr"], "127.0.0.1")
            self.assertFalse(w["captive"]); self.assertIn("Android without root", w["captive_reason"]); self.assertIn("QR code", w["captive_reason"])
            body = urllib.request.urlopen(w["url"], timeout=5).read().decode()
            self.assertIn("Get BYTE", body)
            self.assertEqual(s["offers"], [])          # the own hotspot is no offer to join
            # root (phone A): open, the app redirects DNS and HTTP itself: captive by the app
            s = h.offer("BYTE-Mesh-E2F1", "", "Phone", own=True, addr="127.0.0.1", open_=True, captive=True)
            self.assertEqual((s["own"]["open"], s["own"]["passphrase"], s["own"]["qr"]), (True, None, "WIFI:T:nopass;S:BYTE-Mesh-E2F1;;"))
            self.assertTrue(s["welcome"]["captive"]); self.assertIn("(no password)", s["own"]["line"])
            self.assertIsInstance(s["welcome"]["dns_port"], int)   # the captive DNS runs; the app's firewall points UDP 53 at it
            # closed: the page goes, the state is the phone's usual one
            s = h.offer("BYTE-Mesh-E2F1", "", own=True, closed=True)
            self.assertFalse(s["hosting"]); self.assertFalse(s["welcome"]["on"]); self.assertEqual(s["role"], "unavailable")
            # the app stopped re-posting: gone after APP_HOST_TTL
            h.offer("AndroidShare_7969", "r4nd0mpass", own=True, addr="127.0.0.1")
            t0 = h.clock()
            h.clock = lambda: t0 + hs.APP_HOST_TTL + 1
            self.assertFalse(h.state()["hosting"])
        finally:
            h.welcome.sync(False)

    def test_api_offer_own(self):
        from mesh.node import Node, app_server
        from tests.test_address import make_config
        folder = tempfile.mkdtemp()
        try:
            cfg = make_config(folder, "H", 19642, nearby={"interval": 60})
            k = Node(cfg)
            k.cfg.update({"welcome_dir": folder, "welcome_addrs": ["127.0.0.1"], "welcome_ports": [0], "welcome_dns_port": 0})
            with mock.patch.dict(os.environ, {"BYTE_HOST": "android-app"}):
                k.hotspot = Hotspot(k, hs.pick_driver())
            k.hotspot.started = True
            s = app_server(k)
            threading.Thread(target=s.serve_forever, daemon=True).start()
            try:
                r = api(19642, "/api/hotspot/offer", {"ssid": "AndroidShare_1", "passphrase": "12345678", "from": "P", "own": True, "addr": "127.0.0.1"})
                self.assertTrue(r["hosting"]); self.assertTrue(r["welcome"]["on"]); self.assertEqual(r["own"]["addr"], "127.0.0.1")
                r = api(19642, "/api/hotspot/offer", {"ssid": "AndroidShare_1", "own": True, "closed": True})
                self.assertFalse(r["hosting"]); self.assertFalse(r["welcome"]["on"])
            finally:
                k.hotspot.welcome.sync(False)
                s.shutdown()
                s.server_close()
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class GuestFirewall(unittest.TestCase):
    """HART (owner 21.12.2026 18:39): a Linux hotspot forwards nothing from its interface (iptables FORWARD DROP)."""

    def test_rule_added_once_and_removed(self):
        calls, present = [], [False]

        def run(cmd, timeout=15, env=None):
            calls.append(cmd)
            if cmd[0] == "iptables-legacy":   # phone B: only the legacy binary works on its kernel (nf_tables fails)
                if cmd[1] == "-S":
                    return 0, "-P FORWARD DROP"
                if cmd[1] == "-C":
                    return (0, "") if present[0] else (1, "")
                if cmd[1] == "-I":
                    present[0] = True
                    return 0, ""
                if cmd[1] == "-D":
                    present[0] = False
                    return 0, ""
            return 1, "Could not fetch rule set generation id: Invalid argument"
        with mock.patch.object(hs, "_run", run):
            self.assertTrue(hs.guest_firewall("ap0", True)); self.assertTrue(present[0])
            self.assertTrue(hs.guest_firewall("ap0", True))     # already there: not added twice
            self.assertEqual(sum(c[:2] == ["iptables-legacy", "-I"] for c in calls), 1)
            self.assertEqual([c for c in calls if c[1] == "-I"][0][2:], ["FORWARD", "-i", "ap0", "-j", "DROP"])
            self.assertFalse(any(c[0] == "iptables" and c[1] in ("-I", "-D") for c in calls))   # never the failing binary
            self.assertTrue(hs.guest_firewall("ap0", False)); self.assertFalse(present[0])
        with mock.patch.object(hs, "_run", lambda *a, **k: (127, "")):
            self.assertFalse(hs.guest_firewall("ap0", True))    # no iptables: says so

    def test_wpa_host_start_sets_the_rule(self):
        calls = []

        def run(cmd, timeout=15, env=None):
            calls.append(cmd)
            if cmd[0] == "wpa_cli":
                return 0, "freq=2437\nssid=Home\n"
            if cmd[0] == "iptables-legacy":
                return 1, ""          # not on this device: plain iptables works
            if cmd[:2] == ["iptables", "-C"]:
                return 1, ""          # not there yet
            return 0, ""
        d = hs.WpaDriver(dev="wlan0", run_dir=tempfile.mkdtemp())
        d._caps = {"host_class": "fixed_parallel", "can_join": True, "present": True, "reason": ""}
        d._pid = lambda name: 4711
        with mock.patch.object(hs, "_run", run):
            self.assertTrue(d.host_start("BYTE-Mesh-E2F1", None))
            self.assertIn(["iptables", "-I", "FORWARD", "-i", "bytemesh0", "-j", "DROP"], calls)
            self.assertEqual(d.hosting_ssid(), "BYTE-Mesh-E2F1")
            conf = open(os.path.join(d.run_dir, "hostapd.conf"), encoding="utf-8").read()
            self.assertNotIn("wpa=", conf)                   # open, no password
            calls.clear()
            d.host_stop()
            self.assertIn(["iptables", "-C", "FORWARD", "-i", "bytemesh0", "-j", "DROP"], calls)


if __name__ == "__main__":
    unittest.main()
