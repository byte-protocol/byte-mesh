"""ByteSearch over the Bluetooth LE bridge for phones without a node (mesh/ble_lookup.py + Bridge.lookup_round), no radio."""
import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mesh import ble_chat, ble_lookup  # noqa: E402

PUB = "cd" * 32
SID, PRIV = "a" * 32, "b" * 32


class Phone:
    """Like ChatService.handleBluetooth with BleLookup: greeting says lookup=true, a lookup line returns the waiting asks."""

    def __init__(self, asks):
        self.asks, self.got = list(asks), []

    async def __call__(self, address, line):
        rq = json.loads(line)
        if rq.get("hello"):
            return json.dumps({"ok": True, "pub": PUB, "name": "VOG-L29", "lookup": True})
        self.got += rq.get("answers", [])
        out, self.asks = self.asks[:2], self.asks[2:]
        return json.dumps({"ok": True, "asks": out})


class Store:
    def __init__(self):
        self.items = {SID: {"manifest": {"vis": "public"}}, PRIV: {"manifest": {"vis": "private"}}}


class Node:
    cfg = {"token": "t", "app_port": 1}

    def __init__(self):
        self.shares = type("S", (), {"store": Store()})()


def api(calls):
    def call(method, path, body):
        calls.append((method, path, body))
        if path == "/find":
            return {"hits": [{"title": "Gartenwelt", "domain": "15df715b.share.byte"}]}
        if path.startswith("/shares/") and path != "/shares/read":
            return {"id": SID, "vis": "public", "folder": "C:/Users/x/site", "files": []}
        return {"ok": True}
    return call


class LookupTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.lk = ble_lookup.Lookup(Node(), call=api(self.calls))

    def ask(self, path, body=None):
        return json.loads(self.lk.answer({"id": "q1", "path": path, "body": json.dumps(body) if body is not None else ""})["text"])

    def test_search_goes_to_the_node(self):
        self.assertEqual(self.ask("/find", {"q": "Hochbeete"})["hits"][0]["title"], "Gartenwelt")

    def test_only_reading_is_allowed(self):
        for path, body in (("/pay", {"to": "x", "amount": 1}), ("/settings", {"price": 9}), ("/shares/upload/begin", {}),
                           ("/names/claim", {"name": "x"}), ("/status", None), ("/shares", None), ("/find", None)):
            self.assertIn("not allowed", self.ask(path, body).get("error", ""), path)
        self.assertEqual(self.calls, [])

    def test_private_share_is_refused_and_the_folder_stays_here(self):
        self.assertIn("public", self.ask("/shares/" + PRIV)["error"])
        self.assertIn("public", self.ask("/shares/read", {"id": PRIV, "file": 0, "start": 0, "end": 10})["error"])
        v = self.ask("/shares/" + SID)
        self.assertEqual(v["id"], SID)
        self.assertNotIn("folder", v)

    def test_a_piece_stays_small(self):
        self.ask("/shares/read", {"id": SID, "file": 0, "start": 0, "end": 1024 * 1024})
        self.assertEqual(self.calls[-1][2]["end"], ble_lookup.PIECE)


class RoundTest(unittest.TestCase):
    def test_asks_and_answers_cross_the_bridge(self):
        calls = []
        asks = [{"id": f"q{i}", "path": "/find", "body": json.dumps({"q": "garten"})} for i in range(3)]
        phone = Phone(asks)
        br = ble_chat.Bridge(phone, log=lambda *_: None, send_beacon=lambda d: None,
                             lookup=ble_lookup.Lookup(Node(), call=api(calls)))

        async def go():
            br.heard("AA")
            await br.tick()
            self.assertTrue(br.peers["AA"].lookup)
            return await br.lookup_round()
        self.assertEqual(asyncio.run(go()), 3)
        self.assertEqual(sorted(a["id"] for a in phone.got), ["q0", "q1", "q2"])
        self.assertEqual(json.loads(phone.got[0]["text"])["hits"][0]["title"], "Gartenwelt")

    def test_new_bluetooth_address_takes_over_the_waiting_answers(self):
        calls = []
        phone = Phone([{"id": "q1", "path": "/find", "body": json.dumps({"q": "garten"})}])
        clock = [1000.0]
        br = ble_chat.Bridge(phone, log=lambda *_: None, clock=lambda: clock[0], send_beacon=lambda d: None,
                             lookup=ble_lookup.Lookup(Node(), call=api(calls)))

        async def go():
            br.heard("OLD")
            await br.tick()
            br.peers["OLD"].answers = [{"id": "q0", "text": "{}"}]
            clock[0] += 5
            br.heard("NEW")                                # Android rotated its address
            await br.tick()
            await br.lookup_round()
        asyncio.run(go())
        self.assertEqual(sorted(a["id"] for a in phone.got), ["q0", "q1"])
        self.assertEqual(br.peers["OLD"].answers, [])

    def test_old_phone_without_lookup_gets_no_lookup_lines(self):
        class Old(Phone):
            async def __call__(self, address, line):
                self.got.append(json.loads(line))
                return json.dumps({"ok": True, "pub": PUB, "name": "Old", "accepted": [], "letters": []})
        phone = Old([])
        br = ble_chat.Bridge(phone, log=lambda *_: None, send_beacon=lambda d: None, lookup=ble_lookup.Lookup(Node(), call=api([])))

        async def go():
            br.heard("BB")
            await br.tick()
            return await br.lookup_round()
        self.assertEqual(asyncio.run(go()), 0)
        self.assertFalse(any("lookup" in g for g in phone.got))


if __name__ == "__main__":
    unittest.main()
