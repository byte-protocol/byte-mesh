"""«Relay for others» › Internet is ON from the factory (owner 21.12.2026 17:36, task 7d9f).

- A config without a saved choice gets `exit` = pricing.gateway_default(): active, 1:1 + 1 %, never free.
- The exit only works while the device relays at all (Relay switch on, `pause_relay` off): with relaying off the offer
  carries no exit, a web request is refused and the BYTE hotspot hands out no system internet (hotspot.leaks_internet).
- A saved choice (exit.active False in the config, or set over /api/settings) is kept over a restart.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import hotspot as hs, pricing  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402
from tests.test_hotspot import E2F1, FakeDriver, fake_node  # noqa: E402


class FactoryDefault(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def fresh(self, name="Fresh", **kw):
        kw.setdefault("exit", None)   # no saved choice
        kw.setdefault("pause_relay", None)   # the node's own factory setting (relayways.DEFAULT_ON = off)
        p = make_config(self.folder, name, 0, **kw)
        c = json.load(open(p, encoding="utf-8"))
        for k in [k for k, v in c.items() if v is None]:
            del c[k]
        json.dump(c, open(p, "w", encoding="utf-8"))
        return p

    def test_1_default_is_on_but_waits_for_the_relay_switch(self):
        p = self.fresh()
        n = Node(p)
        st = n.exit_state()
        self.assertEqual((st["active"], st["free"], st["markup"], st["price"]), (True, False, 1, 101 * pricing.RATE_BASE // 100))
        self.assertTrue(n.cfg.get("pause_relay"), "the node's factory setting: relaying off until the owner switches it on")
        self.assertFalse(st["on"], "the choice is on, but nothing is shared while the Relay switch is off")
        self.assertFalse(n.exit_on())
        self.assertIsNone(n.offer()["exit"], "no exit in the offer while relaying is off")
        self.assertEqual(n.offer()["popular"], [])
        # the Relay switch on (the app's first-start «Yes» or the Home card): the exit works, 1:1 + 1 %
        n.settings({"pause_relay": False})
        self.assertTrue(n.exit_on())
        self.assertEqual(n.offer()["exit"]["price"], 101 * pricing.RATE_BASE // 100)
        self.assertTrue(n.exit_state()["on"])
        # the Relay switch off again: the choice stays, the exit stops
        n.settings({"pause_relay": True})
        self.assertTrue(n.exit_state()["active"])
        self.assertIsNone(n.offer()["exit"])

    def test_2_saved_choice_is_kept(self):
        # the owner chose «BYTE only» (exit off) once: kept over restarts, the factory default never overrides it
        p = self.fresh("Chose", pause_relay=False)
        n = Node(p)
        n.settings({"exit": {"active": False}})
        self.assertFalse(Node(p).exit_state()["active"])
        self.assertIsNone(Node(p).offer()["exit"])
        # an old config that says exit off stays off
        q = make_config(self.folder, "Old", 0, exit={"active": False, "markup": 3, "free": False})
        self.assertFalse(Node(q).exit_state()["active"])
        # ... and the app's settings call creates the exit block if a config lacks it
        r = self.fresh("Late", pause_relay=False)
        m = Node(r)
        del m.cfg["exit"]
        m.settings({"exit": {"active": True, "markup": 5}})
        self.assertEqual((m.cfg["exit"]["active"], m.cfg["exit"]["markup"], m.cfg["exit"]["free"]), (True, 5, False))

    def test_3_hotspot_guard_never_hands_out_the_system_internet(self):
        """A hotspot that is the system's NAT never opens, whatever the gateway choice or the Relay switch say: guests
        reach the internet only through BYTE (HART, owner 21.12.2026 18:39; before 0.85 relaying on allowed it)."""
        n = fake_node(self.folder, E2F1)
        d = FakeDriver({})
        d.os_internet = True
        n.cfg = {"exit": {"active": True}, "pause_relay": True}
        self.assertTrue(hs.Hotspot(n, d).leaks_internet(), "exit chosen but relaying off: the guard holds")
        n.cfg = {"exit": {"active": True}, "pause_relay": False}
        self.assertTrue(hs.Hotspot(n, d).leaks_internet(), "relaying on: the system's NAT would still bypass BYTE, the guard holds")
        n.cfg = {"exit": {"active": False}, "pause_relay": False}
        self.assertTrue(hs.Hotspot(n, d).leaks_internet())
        d.os_internet = False
        self.assertFalse(hs.Hotspot(n, d).leaks_internet(), "a hotspot without NAT (BYTE's own DHCP) is fine")

    def test_4_pricing_default(self):
        self.assertIs(pricing.GATEWAY_DEFAULT_ON, True)
        self.assertEqual(pricing.gateway_default(), {"active": True, "free": False, "markup": 1})


if __name__ == "__main__":
    unittest.main()
