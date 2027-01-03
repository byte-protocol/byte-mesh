"""The way «Phone call» (mesh/phone/way.py): switch, number book, dialing a contact or a number, the BYTE link over the call,
chat through it, hang up. Two line providers: the simulated line (two nodes in one process) and the app line (the app moves
PCM over the API; here a pump moves it between the two nodes, ten times faster than real time, silence in between)."""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.node import Node  # noqa: E402
from mesh.phone import way as phoneway  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


def wait(cond, secs):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


class PhoneWayTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.phone.hangup()
            n.running = False
            for l in list(n.links.values()):
                l.close()
        phoneway.SIM_BOOK.clear()
        shutil.rmtree(self.folder, ignore_errors=True)

    def node(self, name, port, **kw):
        n = Node(make_config(self.folder, name, port, **kw))
        self.nodes.append(n)
        return n

    def test_switch_numbers_and_errors(self):
        a = self.node("Anna", 18611, phone_line={"kind": "sim"})
        st = a.phone.state()
        self.assertFalse(st["way"]["allowed"])
        self.assertTrue(st["way"]["present"])
        self.assertEqual(st["call"]["state"], "idle")
        with self.assertRaises(ValueError):
            a.phone.dial(number="+41790000002")          # way off
        a.phone.set_on(True)
        self.assertIn("call", a.nearby.allowed)
        a.nearby.set_allowed(["wifi"])                   # the app's way list never switches the phone way off
        self.assertIn("call", a.nearby.allowed)
        with self.assertRaises(ValueError):
            a.phone.dial()                               # nothing picked
        with self.assertRaises(ValueError):
            a.phone.dial(to="ab" * 16)                   # contact without a number
        with self.assertRaises(ValueError):
            a.phone.set_number("ab" * 16, "hello")       # not a number
        with self.assertRaises(ValueError):
            a.phone.set_number("ab" * 16, "079 000 00 02")   # no home country chosen: no number at all
        a.settings({"phone_home": "CH"})                     # the user picks it (Settings > Calls)
        self.assertEqual(a.phone.state()["home"], "CH")
        a.phone.set_number("ab" * 16, "079 000 00 02")
        self.assertEqual(a.phone.book().number("ab" * 16), "+41790000002")
        self.assertEqual(a.phone.numbers(), {})         # not a contact: not listed
        with self.assertRaises(ValueError):
            a.phone.dial(number="+41790000002")          # nobody at this number
        self.assertEqual(a.phone.state()["call"]["state"], "failed")
        a.phone.set_on(False)
        self.assertNotIn("call", a.nearby.allowed)
        self.assertEqual(a.phone.state()["way"]["state"], "off")

    def test_call_over_simulated_line_carries_chat(self):
        a = self.node("Anna", 18613, phone_line={"kind": "sim"})
        b = self.node("Ben", 18614, phone_line={"kind": "sim"})
        a.phone.my_number, b.phone.my_number = "+4915112345671", "+4915112345672"
        phoneway.SIM_BOOK.update({"+4915112345671": a.phone, "+4915112345672": b.phone})
        for n in (a, b):
            n.settings({"phone_home": "DE"})   # any country: the user's own pick (here Germany)
            n.phone.set_on(True)
        t0 = time.time()
        st = a.phone.dial(number="0151 1234 5672")
        self.assertEqual(st["call"]["state"], "active")
        self.assertEqual(b.phone.state()["call"]["state"], "active")
        self.assertTrue(wait(lambda: b.signing_key.id in a.links and a.signing_key.id in b.links, 240), "no link over the call")
        self.assertEqual((a.links[b.signing_key.id].kind, b.links[a.signing_key.id].kind), ("call", "call"))
        self.assertTrue(wait(lambda: a.phone.state()["call"]["state"] == "linked", 20))
        self.assertEqual(a.phone.state()["call"]["name"], "Ben")
        self.assertTrue(wait(lambda: b.signing_key.id in a.topo, 240), "offer of Ben did not arrive")
        a.send_chat(b.signing_key.id, "Hello over the phone call")
        self.assertTrue(wait(lambda: any(c.get("text") == "Hello over the phone call" and c["direction"] == "in" for c in b.chat), 240))
        s = a.phone.state()["call"]
        print(f"\nsim line: link + chat in {time.time() - t0:.0f} s wall, {s.get('bps')} bit/s, {s.get('bytes_in')} B in, {s.get('bytes_out')} B out")
        self.assertIn("Phone call", a.status()["phone_way"]["title"])
        self.assertEqual(a.status()["links"][0]["way"], "call")
        a.phone.hangup("hung up")
        self.assertEqual(a.phone.state()["call"]["state"], "ended")
        self.assertTrue(wait(lambda: not a.links[b.signing_key.id].open if b.signing_key.id in a.links else True, 20))
        self.assertTrue(wait(lambda: b.phone.state()["call"]["state"] in ("ended", "failed"), 30))

    def test_call_over_app_line_pcm_pump(self):
        """The app line: both apps move PCM through /api/phone/pcm. A pump stands in for the two apps and the acoustic path."""
        a = self.node("Anna", 18615)
        b = self.node("Ben", 18616)
        for n in (a, b):
            self.assertEqual(n.phone.provider.kind, "app")
            self.assertFalse(n.phone.present())         # until the platform says it has a phone line
            n.phone.report(True, "ready")
            n.settings({"phone_home": "DE"})
            n.phone.set_on(True)
        st = a.phone.api("POST", "/api/phone/dial", {"number": "+4915112345672"})
        self.assertEqual(st["app_dial"], "+4915112345672")   # the app has to place the call itself
        self.assertEqual(st["call"]["state"], "dialing")
        a.phone.api("POST", "/api/phone/line", {"on": True, "side": "caller"})
        b.phone.api("POST", "/api/phone/line", {"on": True, "side": "answer"})
        self.assertEqual(a.phone.state()["call"]["role"], "caller")
        self.assertEqual(b.phone.state()["call"]["role"], "answerer")
        stop = threading.Event()
        step = 1600   # 100 ms of s16le 8 kHz per round, padded with silence like a real microphone stream

        def pump():
            import base64
            x = b""
            while not stop.is_set():
                ya = base64.b64decode(a.phone.pcm(base64.b64encode(x).decode()))
                ya = ya + bytes(max(0, step - len(ya)))
                x = base64.b64decode(b.phone.pcm(base64.b64encode(ya).decode()))
                x = x + bytes(max(0, step - len(x)))
                time.sleep(0.01)                      # ten times faster than real time
        threading.Thread(target=pump, daemon=True).start()
        try:
            t0 = time.time()
            self.assertTrue(wait(lambda: b.signing_key.id in a.links and a.signing_key.id in b.links, 300), "no link over the app line")
            self.assertTrue(wait(lambda: b.signing_key.id in a.topo, 240))
            a.send_chat(b.signing_key.id, "Hello through the loudspeaker")
            self.assertTrue(wait(lambda: any(c.get("text") == "Hello through the loudspeaker" and c["direction"] == "in" for c in b.chat), 300))
            s = a.phone.state()["call"]
            print(f"\napp line (PCM pump): link + chat in {time.time() - t0:.0f} s wall, {s.get('bps')} bit/s")
            self.assertEqual(s["state"], "linked")
        finally:
            stop.set()
        a.phone.api("POST", "/api/phone/line", {"on": False})
        self.assertEqual(a.phone.state()["call"]["state"], "ended")


if __name__ == "__main__":
    unittest.main()
