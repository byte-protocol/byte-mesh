"""USB stick way (sneakernet): A writes sealed messages into a folder ("the stick"), B imports them, no network at all.

python -m unittest tests.test_sneakernet -v
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import sneakernet  # noqa: E402
from mesh.crypto import CryptoError  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def read(f):
    with open(f, "rb") as h:
        return h.read()


def stick_files(stick):
    out = []
    for d, _, fs in os.walk(stick):
        out += [os.path.join(d, f) for f in fs if f.endswith(".byte")]
    return out


class Sneakernet(unittest.TestCase):
    def setUp(self):
        self.folder = o = tempfile.mkdtemp()
        self.stick = os.path.join(o, "STICK")
        os.makedirs(self.stick)
        kw = {"nearby": {"interval": 60}, "stick_folders": [self.stick], "stick_on": True}
        self.a = Node(make_config(o, "A", 19531, **kw))
        self.b = Node(make_config(o, "B", 19532, **kw))
        self.c = Node(make_config(o, "C", 19533, **kw))

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def got(self, n):
        return [m for m in n.chat if m.get("state") == "received via USB stick"]

    def test_a_to_b_over_a_folder(self):
        a, b = self.a, self.b
        r = a.stick.send(b.sealer.pub, "Hallo \u00fcber den Stick, \u00e4\u00f6\u00fc")
        self.assertEqual(r["state"], "queued")
        self.assertEqual(r["sync"]["sticks"][0]["written"], 1)
        files = stick_files(self.stick)
        self.assertEqual(len(files), 1)
        raw = read(files[0])
        self.assertNotIn("Stick".encode(), raw)                    # never plaintext on the stick
        self.assertNotIn(b.sealer.pub, files[0])                    # folder name does not show the recipient key
        s = b.stick.sync()
        self.assertEqual(s["sticks"][0]["received"], 1)
        m = self.got(b)
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0]["text"], "Hallo \u00fcber den Stick, \u00e4\u00f6\u00fc")
        self.assertEqual(m[0]["peer_id"], a.signing_key.id)
        self.assertEqual(m[0]["peer"], "A")
        self.assertEqual(stick_files(self.stick), [])               # delivered: gone from the stick
        # A plugs the stick in again: sees the done marker, drops the message, does not write it again
        self.assertEqual(a.stick.sync()["sticks"][0]["written"], 0)
        self.assertEqual(a.stick.state()["waiting"], 0)

    def test_wrong_recipient_cannot_read(self):
        a, b, c = self.a, self.b, self.c
        a.stick.send(b.sealer.pub, "only for B")
        raw = read(stick_files(self.stick)[0])
        with self.assertRaises(CryptoError):
            sneakernet.open_message(c.sealer, raw)
        # tampered: B rejects it
        bad = bytearray(raw)
        bad[-1] ^= 1
        with self.assertRaises(CryptoError):
            sneakernet.open_message(b.sealer, bytes(bad))
        # C only carries it (store and forward), never reads it
        s = c.stick.sync()["sticks"][0]
        self.assertEqual((s["received"], s["carried"]), (0, 1))
        self.assertEqual(self.got(c), [])

    def test_duplicate_import_ignored(self):
        a, b = self.a, self.b
        a.stick.send(b.sealer.pub, "once")
        copy = {f: read(f) for f in stick_files(self.stick)}
        b.stick.sync()
        for f, data in copy.items():      # the same file comes back (a second stick, a copy)
            with open(f, "wb") as h:
                h.write(data)
        s = b.stick.sync()["sticks"][0]
        self.assertEqual((s["received"], s["duplicate"]), (0, 1))
        self.assertEqual(len(self.got(b)), 1)

    def test_carry_forward_relay(self):
        """A -> stick 1 -> C carries -> stick 2 -> B: C cannot read it but delivers it."""
        a, b, c = self.a, self.b, self.c
        stick2 = os.path.join(self.folder, "STICK2")
        os.makedirs(stick2)
        a.stick.send(b.sealer.pub, "via C")
        self.assertEqual(c.stick.sync(self.stick)["sticks"][0]["carried"], 1)
        shutil.rmtree(self.stick)                 # stick 1 is lost
        self.assertEqual(c.stick.sync(stick2)["sticks"][0]["written"], 1)
        self.assertEqual(b.stick.sync(stick2)["sticks"][0]["received"], 1)
        self.assertEqual(self.got(b)[0]["text"], "via C")
        self.assertEqual(self.got(c), [])

    def test_card_on_stick_lets_b_answer_a_stranger(self):
        a, b = self.a, self.b
        a.stick.send(b.sealer.pub, "hi, never met")
        b.stick.sync()
        with self.assertRaises(ValueError):
            b.stick.recipient("ab" * 31)
        b.stick.send(a.signing_key.id, "answer by node id")   # A's card came with the stick
        a.stick.sync()
        self.assertEqual(self.got(a)[0]["text"], "answer by node id")

    def test_way_off_and_no_stick(self):
        o = Node(make_config(self.folder, "D", 19534, stick_folders=[self.stick]))
        self.assertFalse(o.stick.state()["on"])                   # off by default: never writes on a stick unasked
        self.assertEqual(o.stick.sync()["state"], "off")
        a = self.a
        self.assertEqual(a.stick.set_on(False)["line"], "Off · tap to use USB sticks")
        self.assertEqual(a.stick.sync()["state"], "off")
        a.stick.set_on(True)
        a.cfg["stick_folders"] = []
        st = a.stick.state()
        if not sneakernet.removable_drives():
            self.assertEqual(st["line"], "No USB stick plugged in")
            self.assertEqual(a.stick.sync()["state"], "none")

    def test_app_interface(self):
        a, b = self.a, self.b
        sa, sb = app_server(a), app_server(b)
        for s in (sa, sb):
            threading.Thread(target=s.serve_forever, daemon=True).start()

        def api(port, path, body=None):
            r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else json.dumps(body).encode(),
                                       headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
            return json.loads(urllib.request.urlopen(r, timeout=5).read())
        try:
            self.assertTrue(api(19531, "/api/stick")["present"])
            self.assertEqual(api(19531, "/api/stick/send", {"to": b.sealer.pub, "text": "over http"})["state"], "queued")
            self.assertEqual(api(19532, "/api/stick/sync", {})["sticks"][0]["received"], 1)
            self.assertEqual(self.got(b)[0]["text"], "over http")
        finally:
            for s in (sa, sb):
                s.shutdown()
                s.server_close()


if __name__ == "__main__":
    unittest.main()
