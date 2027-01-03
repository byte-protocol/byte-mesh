"""Web gateway (iPhone web app): a browser key without a node chats and sends through a gateway node.

PC (normal node) -internet- Gateway (WebGate) ; the "browser" is only an Ed25519 key here, it signs its calls and
receipts itself like the web app (byte-app/web/app.js).

python -m unittest tests.test_webgate -v
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import update  # noqa: E402
from mesh.balance import create_genesis, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh.webgate import WebGate, web_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def until(f, s=20):
    end = time.time() + s
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(0.2)
    return f()


class Browser:
    """What the web app does: sign every call with its own key."""

    def __init__(self, port):
        self.k, self.port = SigningKey(), port

    def call(self, path, d=None, sig=None, t=None):
        body = json.dumps(dict(d or {}, t=t if t is not None else int(time.time() * 1000), n=os.urandom(6).hex())).encode()
        rq = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Byte-Id": self.k.id,
            "X-Byte-Sig": sig or self.k.sign(b"BYTE-web|" + path.encode() + b"|" + body)})
        try:
            with urllib.request.urlopen(rq, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


class WebGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        gw = make_config(o, "Gateway", 18791, web_port=18792, welcome=500, privacy={"online_min": 0},
                         listen=[{"host": "127.0.0.1", "port": 18793, "kind": "internet"}])
        pc = make_config(o, "PC", 18794, connect=[{"host": "127.0.0.1", "port": 18793, "kind": "internet"}],
                         privacy={"online_min": 0})   # two nodes only: no relays for the online minimum (mesh/privacy.py)
        cls.gw, cls.pc = WebGate(gw), Node(pc)
        g = create_genesis("BYTE-web-test", [[cls.pc.account.id, 100_000_000], [cls.gw.account.id, 1_000_000]])
        for x in (cls.gw, cls.pc):
            x.set_genesis(g)
            x.online = True
            x.start()
        cls.network = g["network"]
        cls.srv = web_server(cls.gw)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.a, cls.b = Browser(18792), Browser(18792)
        until(lambda: cls.gw.signing_key.id in cls.pc.topo and cls.pc.signing_key.id in cls.gw.topo)

    @classmethod
    def tearDownClass(cls):
        for x in (cls.gw, cls.pc):
            x.running = False
        cls.srv.shutdown()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_hello_welcome_and_listed(self):
        c, s = self.a.call("/api/hello", {"name": "Ann"})
        self.assertEqual(c, 200, s)
        self.assertEqual(s["balance"], 50000, "welcome test balance: 500 BYTE in units")
        self.assertTrue(s["gateway"]["testnet"])
        self.assertEqual(s["gateway"]["version"], update.APP_VERSION_NAME, "the web app shows the one BYTE version")
        self.assertIn("PC", [r["name"] for r in s["recipients"]])
        c, s = self.b.call("/api/hello", {"name": "Ben<script>"})
        self.assertEqual(s["me"]["name"], "Benscript")
        self.assertIn("Ann", [r["name"] for r in s["recipients"]])
        # the PC sees both web users as recipients through the gateway
        r = until(lambda: {x["name"]: x for x in self.pc.targets()["recipients"] if x.get("web")}.get("Ann"))
        self.assertEqual(r["via"], self.gw.signing_key.id)

    def test_2_calls_must_be_signed(self):
        c, s = self.a.call("/api/state", sig="00" * 64)
        self.assertEqual(c, 403)
        c, s = self.a.call("/api/state", t=int(time.time() * 1000) - 600_000)
        self.assertEqual(c, 403, "old call")
        stranger = Browser(18792)
        c, s = stranger.call("/api/state")
        self.assertEqual(c, 403, "unknown web user")
        body = json.dumps({"t": int(time.time() * 1000), "n": "x"}).encode()
        sig = self.a.k.sign(b"BYTE-web|/api/state|" + body)
        for want in (200, 403):   # the same signed call only once
            rq = urllib.request.Request("http://127.0.0.1:18792/api/state", data=body, method="POST",
                                        headers={"X-Byte-Id": self.a.k.id, "X-Byte-Sig": sig})
            try:
                code = urllib.request.urlopen(rq, timeout=10).status
            except urllib.error.HTTPError as e:
                code = e.code
            self.assertEqual(code, want)

    def test_3_send_from_browser_to_pc_and_web(self):
        before = self.pc.ledger.balance()
        _, s = self.a.call("/api/state")
        q = sign_receipt(self.a.k, self.network, self.pc.account.id, 12000, s["counter"])
        c, r = self.a.call("/api/send", {"receipt": q})
        self.assertTrue(r["accepted"], r)
        self.assertEqual(r["balance"], 38000)
        self.assertTrue(until(lambda: self.pc.ledger.balance() == before + 12000), "PC got it by reconciliation")
        q = sign_receipt(self.a.k, self.network, self.b.k.id, 3000, s["counter"] + 1)
        self.assertTrue(self.a.call("/api/send", {"receipt": q})[1]["accepted"])
        self.assertEqual(self.b.call("/api/state")[1]["balance"], 53000)
        c, r = self.a.call("/api/send", {"receipt": sign_receipt(self.a.k, self.network, self.b.k.id, 9999999, s["counter"] + 2)})
        self.assertFalse(r["accepted"], "no overdraft")
        other = sign_receipt(self.b.k, self.network, self.a.k.id, 100, 0)
        c, r = self.a.call("/api/send", {"receipt": other})
        self.assertEqual(c, 400, "only own receipts")

    def test_4_pc_sends_to_web_user(self):
        r = self.pc.pay(self.b.k.id, 7000)
        self.assertTrue(r["head"].get("accepted"), r)
        self.assertEqual(until(lambda: self.b.call("/api/state")[1]["balance"] == 60000 and 60000), 60000)

    def test_5_chat_both_ways(self):
        c, r = self.a.call("/api/chat", {"to": self.pc.signing_key.id, "text": "hello from Safari"})
        self.assertEqual(r["state"], "delivered", r)
        got = until(lambda: [m for m in self.pc.chat if m["text"] == "hello from Safari"])
        self.assertEqual(got[0]["peer_id"], self.a.k.id)
        self.assertEqual(got[0]["peer"], "Ann · web")
        r = self.pc.send_chat(self.a.k.id, "hello back from the PC")
        self.assertEqual(r["state"], "delivered", r)
        _, s = self.a.call("/api/state")
        self.assertIn("hello back from the PC", [m["text"] for m in s["chat"] if m["direction"] == "in"])
        c, r = self.a.call("/api/chat", {"to": self.b.k.id, "text": "web to web"})
        self.assertEqual(r["state"], "delivered")
        self.assertIn("web to web", [m["text"] for m in self.b.call("/api/state")[1]["chat"]])


if __name__ == "__main__":
    unittest.main()
