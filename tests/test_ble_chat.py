"""BLE chat bridge (mesh/ble_chat.py) without a radio: framing like BleFrame.java, greeting, local proxy port, beacons."""
import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mesh import ble_chat  # noqa: E402

PUB = "ab" * 32


class FakePhone:
    """Answers like ChatService.handleLine; every line goes through the framing in pieces of 20 bytes (smallest MTU)."""

    def __init__(self):
        self.lines = []

    async def __call__(self, address, line):
        a = ble_chat.Assembler()
        got = None
        for p in ble_chat.chunks(line, 20):
            got = a.feed(p) or got
        self.lines.append(got)
        rq = json.loads(got)
        if rq.get("hello"):
            reply = {"ok": True, "pub": PUB, "name": "VOG-L29", "accepted": [], "letters": []}
        else:
            reply = {"ok": True, "accepted": [b["id"] for b in rq.get("letters", [])], "letters": [{"id": "x", "to": rq.get("me")}]}
        out, b = None, ble_chat.Assembler()
        for p in ble_chat.chunks(json.dumps(reply), 20):
            out = b.feed(p) or out
        return out


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FramingTest(unittest.TestCase):
    def test_roundtrip_in_small_pieces_with_umlauts(self):
        m = json.dumps({"name": "Gr\u00fcezi " * 50})
        a = ble_chat.Assembler()
        parts = ble_chat.chunks(m, 20)
        self.assertGreater(len(parts), 10)
        self.assertTrue(all(len(p) <= 20 for p in parts))
        res = [a.feed(p) for p in parts]
        self.assertEqual(res[-1], m)
        self.assertTrue(all(r is None for r in res[:-1]))

    def test_same_bytes_as_bleframe_java(self):
        # BleFrame.chunks("hi", 244): 4 bytes big-endian length + UTF-8
        self.assertEqual(ble_chat.chunks("hi", 244), [b"\x00\x00\x00\x02hi"])

    def test_too_large_is_refused(self):
        a = ble_chat.Assembler()
        with self.assertRaises(ValueError):
            a.feed((ble_chat.MAX + 1).to_bytes(4, "big"))
        with self.assertRaises(ValueError):
            ble_chat.chunks("x" * (ble_chat.MAX + 1), 100)


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.phone, self.clock, self.beacons = FakePhone(), Clock(), []
        self.bridge = ble_chat.Bridge(self.phone, log=lambda *_: None, clock=self.clock, send_beacon=self.beacons.append)

    def run_(self, coro):
        return asyncio.run(coro)

    def test_greets_then_beacons_the_phone_to_the_desktop_chat(self):
        async def go():
            self.bridge.heard("AA:BB:CC:00:00:02")
            await self.bridge.tick()
            p = self.bridge.peers["AA:BB:CC:00:00:02"]
            b = json.loads(self.beacons[-1])
            self.assertEqual((b["pub"], b["port"], b["reply"], b["byte_chat"]), (PUB, p.port, True, 1))
            self.assertTrue(json.loads(self.phone.lines[0])["hello"])
            # local proxy port: one request line of the chat goes to the phone, the reply comes back as one line
            r, w = await asyncio.open_connection("127.0.0.1", p.port)
            w.write((json.dumps({"me": "cd" * 32, "letters": [{"id": "L1"}], "acked": []}) + "\n").encode())
            await w.drain()
            reply = json.loads(await asyncio.wait_for(r.readline(), 5))
            w.close()
            self.assertEqual(reply["accepted"], ["L1"])
            self.assertEqual(reply["letters"][0]["to"], "cd" * 32)
            p.server.close()
        self.run_(go())

    def test_silent_phone_gets_no_beacon_and_is_forgotten(self):
        async def go():
            self.bridge.heard("A")
            await self.bridge.tick()
            n = len(self.beacons)
            self.clock.t += ble_chat.FRESH + 1
            await self.bridge.tick()
            self.assertEqual(len(self.beacons), n)          # not heard lately: not offered to the chat
            self.clock.t += ble_chat.FORGET
            await self.bridge.tick()
            self.assertNotIn("A", self.bridge.peers)
        self.run_(go())

    def test_device_without_byte_answer_is_not_offered(self):
        async def bad(address, line):
            raise OSError("no GATT service")
        b = ble_chat.Bridge(bad, log=lambda *_: None, clock=self.clock, send_beacon=self.beacons.append)

        async def go():
            b.heard("B")
            await b.tick()
            await b.tick()     # retry only after GREET_RETRY seconds
            self.assertEqual(self.beacons, [])
            self.assertIsNone(b.peers["B"].pub)
        self.run_(go())

    def test_honest_line_looking_greeting_connected(self):
        async def go():
            self.assertEqual(self.bridge.line(), ("wait", "Looking for BYTE devices over Bluetooth · none found yet"))
            self.bridge.heard("AA:BB:CC:00:00:02")
            st, text = self.bridge.line()
            self.assertEqual(st, "wait")
            self.assertIn("1 heard", text)
            await self.bridge.tick()
            p = self.bridge.peers["AA:BB:CC:00:00:02"]
            self.assertEqual(json.loads(self.beacons[-1])["via"], "bluetooth")   # the desktop chat lists it under Bluetooth
            await self.bridge.exchange(p.address, json.dumps({"me": "cd" * 32, "letters": [], "acked": []}))
            self.assertEqual(self.bridge.line(), ("on", "Connected with VOG-L29"))
            self.clock.t += ble_chat.FRESH + 1
            self.assertEqual(self.bridge.line()[0], "wait")                     # silent: looking again, not "connected"
            p.server.close()
        self.run_(go())


if __name__ == "__main__":
    unittest.main()
