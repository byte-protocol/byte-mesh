"""SMS way inside the node: the phone app only moves frames over the local interface (/api/sms/*).

python -m unittest tests.test_sms_node -v
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import threading  # noqa: E402

from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def api(port, path, body=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else json.dumps(body).encode(),
                               headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(r, timeout=5).read())


class SmsNode(unittest.TestCase):
    def setUp(self):
        self.folder = o = tempfile.mkdtemp()
        self.a = Node(make_config(o, "A", 19521, nearby={"interval": 60}))
        self.b = Node(make_config(o, "B", 19522, nearby={"interval": 60}))

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_off_by_default_then_message_over_two_phones(self):
        a, b = self.a, self.b
        self.assertEqual(a.sms_send(b.sealer.pub, "hi")["state"], "off")
        for n in (a, b):
            n.nearby.set_allowed(["wifi", "lan", "sms"])
        self.assertEqual(a.sms_send(b.sealer.pub, "hi")["state"], "refused")      # no number
        with self.assertRaises(ValueError):
            a.sms.book.set_number(b.sealer.pub, "+41790000001")             # no home country chosen yet: no number
        a.settings({"phone_home": "CH"})
        a.sms.book.set_number(b.sealer.pub, "+41790000001")
        self.assertEqual(a.sms_send(b.sealer.pub, "hi")["state"], "refused")      # cost not confirmed
        a.sms.book.confirm_cost()
        r = a.sms_send(b.sealer.pub, "Hello over SMS, \u00e4\u00f6\u00fc " * 12)
        self.assertEqual(r["state"], "queued")
        frames = a.sms_take(50)
        self.assertEqual(len(frames), r["segments"])
        self.assertTrue(all(f["number"] == "+41790000001" for f in frames))
        self.assertEqual(a.sms_state()["used_today"], r["segments"])
        # the "network" loses one segment; the parity segment repairs it
        for f in frames[:1] + frames[2:]:
            b.sms_receive(f["frame"])
        got = [c for c in b.chat if c["state"] == "received via SMS"]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["peer_id"], a.signing_key.id)
        self.assertTrue(got[0]["text"].startswith("Hello over SMS"))

    def test_app_interface_moves_frames(self):
        """What the Android app does: set number, confirm, send, poll /api/sms/out, hand frames to the other phone's /api/sms/in."""
        a, b = self.a, self.b
        for n in (a, b):
            n.nearby.set_allowed(["sms"])
        sa, sb = app_server(a), app_server(b)
        for s in (sa, sb):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            api(19521, "/api/settings", {"phone_home": "CH"})                # the app hands on the user's home country
            self.assertEqual(api(19521, "/api/sms")["home"], "CH")
            api(19521, "/api/sms/number", {"to": b.sealer.pub, "number": "+41790000003"})
            self.assertTrue(api(19521, "/api/sms/confirm", {})["confirmed"])
            self.assertEqual(api(19521, "/api/sms/send", {"to": b.sealer.pub, "text": "over http"})["state"], "queued")
            n_before = len(b.chat)
            out = api(19521, "/api/sms")["waiting"], api(19521, "/api/sms/out")["frames"]
            self.assertEqual(out[0], len(out[1]))
            done = [api(19522, "/api/sms/in", {"frame": f["frame"]})["complete"] for f in out[1]]
            self.assertEqual(sum(done), 1)
            self.assertEqual(b.chat[n_before]["text"], "over http")
        finally:
            for s in (sa, sb):
                s.shutdown()
                s.server_close()

    def test_daily_limit(self):
        a = self.a
        a.nearby.set_allowed(["sms"])
        a.settings({"phone_home": "CH"})
        a.sms.book.set_number("ab" * 32, "+41790000002")
        a.sms.book.confirm_cost()
        a.sms.guard.per_day = 3
        a.sms.book.d["log"] = {}
        self.assertEqual(a.sms_send("ab" * 32, "x" * 900)["state"], "refused")


if __name__ == "__main__":
    unittest.main()
