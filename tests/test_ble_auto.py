"""The Bluetooth LE bridge to BYTE phones runs exactly while the Bluetooth way is allowed (mesh/ble_auto.py)."""
import asyncio
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh.ble_auto import BleAuto  # noqa: E402


class BleAutoTest(unittest.TestCase):
    def test_on_off(self):
        runs = []

        async def fake(name, log):
            runs.append(name)
            while True:
                await asyncio.sleep(0.05)

        b = BleAuto("PC-test", runner=fake)
        b.sync(True)
        time.sleep(0.2)
        self.assertTrue(b.running())
        self.assertEqual(runs, ["PC-test"])
        b.sync(True)                       # already running: no second bridge
        time.sleep(0.1)
        self.assertEqual(len(runs), 1)
        t = time.time()
        b.sync(False)
        self.assertFalse(b.running())
        self.assertLess(time.time() - t, 2)
        self.assertEqual(b.state()["note"], "stopped")

    def test_switched_off_by_env(self):
        os.environ["BYTE_BLE_AUTO"] = "0"
        try:
            b = BleAuto(runner=None)
            b.sync(True)
            self.assertFalse(b.running())
            self.assertIn("BYTE_BLE_AUTO", b.state()["note"])
        finally:
            del os.environ["BYTE_BLE_AUTO"]

    def test_state_line_and_phones_from_the_bridge(self):
        from mesh import ble_chat
        clock = [1000.0]

        async def phone(address, line):
            rq = json.loads(line)
            return json.dumps({"ok": True, "pub": "ab" * 32, "name": "VOG-L29"} if rq.get("hello") else {"ok": True, "accepted": [], "letters": []})

        async def fake(name, log, holder=None):
            while True:
                await asyncio.sleep(0.05)

        b = BleAuto("PC-test", runner=fake)
        self.assertEqual(b.state()["line_state"], "off")
        b.sync(True)
        time.sleep(0.2)
        self.assertEqual(b.state()["line"], "Starting Bluetooth LE …")
        br = ble_chat.Bridge(phone, log=lambda *_: None, clock=lambda: clock[0], send_beacon=lambda d: None)
        b.holder["bridge"] = br
        self.assertEqual(b.state()["line"], "Looking for BYTE devices over Bluetooth · none found yet")
        br.heard("AA")

        async def go():
            await br.greet(br.peers["AA"])
            await br.exchange("AA", json.dumps({"me": "cd" * 32}))
        asyncio.run(go())
        s = b.state()
        self.assertEqual((s["line_state"], s["line"]), ("on", "Connected with VOG-L29"))
        self.assertEqual(s["phones"][0]["name"], "VOG-L29")
        b.sync(False)
        self.assertEqual(b.state()["line_state"], "off")

    def test_not_available_is_said_once_in_the_log(self):
        logs = []
        os.environ["BYTE_BLE_AUTO"] = "0"
        try:
            b = BleAuto(log=logs.append)
            b.sync(True)
            b.sync(True)
            self.assertEqual(len(logs), 1)
            self.assertIn("not available on this device", logs[0])
            self.assertEqual(b.state()["line_state"], "warn")
        finally:
            del os.environ["BYTE_BLE_AUTO"]

    def test_vendor_folder_goes_on_the_import_path(self):
        import tempfile
        from mesh import ble_auto
        d = tempfile.mkdtemp()
        os.environ["BYTE_PYLIB"] = d
        try:
            self.assertIn(d, ble_auto._vendor_paths())
            self.assertEqual(sys.path[0], d)
        finally:
            del os.environ["BYTE_PYLIB"]
            sys.path.remove(d)


if __name__ == "__main__":
    unittest.main()
