"""Core API v1 for foreign apps (mesh/apps.py, node.app_server, docs/CORE-API.md; byte docs/CORE-SPLIT-PLAN.md C1).

A foreign app pairs without the owner's token, gets its own token and only the rights the owner approved; the service
API (chat, browser, …) stays closed to it; payments stay within its limits; it reads the event stream and the own
receipts; a message of an own kind travels to the app on another device.

python -I -X utf8 -m unittest discover -s tests -t . -p test_core_api.py
"""
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import appauth, apps as appsmod  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402

PORT = 19561
PORT_B = 19562
PORT_C = 19564
LINK = 19563


def nonce():
    return "%d.%s" % (int(time.time()), secrets.token_hex(16))


def call(port, path, body=None, token="t", app=None, method=None, plain=False):
    """-> (status, headers, json) signed like the Java NodeAuth does; `app` adds X-Byte-App; `plain` = no auth at all."""
    raw = b"" if body is None else json.dumps(body).encode()
    method = method or ("GET" if body is None else "POST")
    h = {"Content-Type": "application/json"}
    if not plain:
        n = nonce()
        h.update({"X-Byte-Nonce": n, "X-Byte-Auth": appauth.request_mac(token, method, path, n, raw)})
        if app:
            h["X-Byte-App"] = app
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else raw, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as f:
            return f.status, f.headers, json.loads(f.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, json.loads(e.read() or b"{}")


class Rights(unittest.TestCase):
    def test_clean_rights_defaults_and_bounds(self):
        r = appsmod.clean_rights(None)
        self.assertEqual(r, appsmod.DEFAULT_RIGHTS)
        r = appsmod.clean_rights({"pay": {"on": True, "per_day": 10 ** 30, "per_call": "7"}, "kinds": ["Poll", "bad kind", "x" * 40],
                                  "services": 1, "unknown": True})
        self.assertEqual(r["pay"], {"on": True, "per_day": appsmod.CEILING_UNITS, "per_call": 7})
        self.assertEqual(r["kinds"], ["poll"])
        self.assertTrue(r["services"])
        self.assertNotIn("unknown", r)
        r = appsmod.clean_rights({"pay": {"on": False, "per_day": 5}})
        self.assertEqual(r["pay"]["per_day"], 0)   # off = nothing

    def test_groups(self):
        self.assertEqual(appsmod.group_of("/api/status"), "read")
        self.assertEqual(appsmod.group_of("/api/events?since=3"), "read")
        self.assertEqual(appsmod.group_of("/api/pay"), "pay")
        self.assertEqual(appsmod.group_of("/api/send"), "send")
        self.assertEqual(appsmod.group_of("/api/settings"), "settings")
        self.assertEqual(appsmod.group_of("/api/nearby/on"), "settings")
        self.assertEqual(appsmod.group_of("/api/apps/approve"), "owner")
        self.assertEqual(appsmod.group_of("/api/chat"), "service")
        self.assertEqual(appsmod.group_of("/api/browser"), "paid")   # spends at the other side's price (run 27)

    def test_allowed(self):
        r = appsmod.clean_rights({})
        self.assertTrue(appsmod.allowed(r, "GET", "/api/status")[0])
        self.assertTrue(appsmod.allowed(r, "GET", "/api/settings")[0])          # reading a settings path is reading
        self.assertFalse(appsmod.allowed(r, "POST", "/api/settings")[0])
        self.assertFalse(appsmod.allowed(r, "POST", "/api/pay")[0])
        self.assertFalse(appsmod.allowed(r, "POST", "/api/chat")[0])
        self.assertFalse(appsmod.allowed(r, "POST", "/api/apps/approve")[0])   # never, whatever the rights
        r = appsmod.clean_rights({"pay": {"on": True}, "services": True, "settings": True, "send": True})
        self.assertTrue(appsmod.allowed(r, "POST", "/api/pay")[0])
        self.assertTrue(appsmod.allowed(r, "POST", "/api/chat")[0])
        self.assertTrue(appsmod.allowed(r, "POST", "/api/settings")[0])
        self.assertTrue(appsmod.allowed(r, "POST", "/api/send")[0])
        self.assertFalse(appsmod.allowed(r, "POST", "/api/apps/revoke")[0])

    def test_store_pairing_and_limits(self):
        folder = tempfile.mkdtemp()
        try:
            a = appsmod.Apps(os.path.join(folder, "apps.json"))
            with self.assertRaises(ValueError):
                a.pair_request("X", {}, "short")
            r = a.pair_request("  Poll  App ", {"pay": {"on": True, "per_day": 300, "per_call": 100}}, "s" * 16)
            self.assertEqual(r["name"], "Poll App")
            self.assertEqual(a.collect(r["id"], "s" * 16)["state"], "pending")   # not yet
            with self.assertRaises(ValueError):
                a.collect(r["id"], "wrong" * 4)
            # an unanswered request expires for the app too (0.95): «unknown or expired», so it asks anew
            old = a.pair_request("Slow", {}, "o" * 16)
            a.pending[old["id"]]["t"] -= appsmod.PENDING_TTL + 1
            with self.assertRaises(ValueError):
                a.collect(old["id"], "o" * 16)
            a.approve(r["id"])
            c = a.collect(r["id"], "s" * 16)
            self.assertEqual(c["state"], "approved")
            self.assertEqual(len(c["token"]), 64)
            self.assertNotIn("token", a.collect(r["id"], "s" * 16))             # once only
            self.assertEqual(a.pay_allowed(r["id"], 100), (True, ""))
            self.assertFalse(a.pay_allowed(r["id"], 101)[0])                    # per call
            a.spend(r["id"], 250)
            self.assertFalse(a.pay_allowed(r["id"], 60)[0])                     # per day: 250 + 60 > 300
            self.assertTrue(a.pay_allowed(r["id"], 50)[0])
            b = appsmod.Apps(os.path.join(folder, "apps.json"))                 # survives a restart, spending too
            self.assertEqual(b.get(r["id"])["token"], c["token"])
            self.assertFalse(b.pay_allowed(r["id"], 60)[0])
            for i in range(appsmod.PENDING_MAX):
                b.pair_request(f"n{i}", {}, "q" * 16)
            with self.assertRaises(ValueError):
                b.pair_request("one too many", {}, "q" * 16)
            b.revoke(r["id"])
            self.assertIsNone(b.checker(r["id"]))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class Server(unittest.TestCase):
    """One node with its app server: pairing over HTTP, rights per path, events, receipts."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.k = Node(make_config(cls.folder, "A", PORT))
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def pair(self, name, rights, approve_rights=None):
        secret = secrets.token_hex(16)
        code, _, r = call(PORT, "/api/apps/pair", {"name": name, "rights": rights, "secret": secret}, plain=True)
        self.assertEqual(code, 200, r)
        self.assertEqual(r["state"], "pending")
        code, _, v = call(PORT, "/api/apps")                                    # the owner sees it
        self.assertIn(r["id"], [p["id"] for p in v["pending"]])
        code, _, v = call(PORT, "/api/apps/approve", {"id": r["id"], **({"rights": approve_rights} if approve_rights else {})})
        self.assertEqual(code, 200, v)
        code, _, c = call(PORT, "/api/apps/pair", {"id": r["id"], "secret": secret}, plain=True)
        self.assertEqual(code, 200, c)
        self.assertEqual(c["state"], "approved")
        return r["id"], c["token"], c["rights"]

    def test_1_pair_then_read_with_own_token(self):
        aid, tok, rights = self.pair("Reader", {})
        code, h, st = call(PORT, "/api/status", token=tok, app=aid)
        self.assertEqual(code, 200, st)
        self.assertEqual(st["name"], "A")
        self.assertTrue(h["X-Byte-Proof"])                                      # reply signed with the APP's token
        code, _, me = call(PORT, "/api/apps/me", token=tok, app=aid)
        self.assertEqual((me["id"], me["name"], me["rights"]["pay"]["on"]), (aid, "Reader", False))
        code, _, e = call(PORT, "/api/status", token=tok)                       # app token without X-Byte-App: no
        self.assertEqual(code, 403)
        code, _, e = call(PORT, "/api/status", token="t", app=aid)             # owner's token under the app's name: no
        self.assertEqual(code, 403)
        code, _, e = call(PORT, "/api/apps/pair", {"id": aid, "secret": "wrong" * 4}, plain=True)
        self.assertEqual(code, 400)

    def test_2_rights_close_the_service_api_and_payments(self):
        aid, tok, rights = self.pair("Reader2", {})
        code, _, e = call(PORT, "/api/chat", token=tok, app=aid)
        self.assertEqual(code, 403, e)
        self.assertIn("service API", e["error"])
        code, _, e = call(PORT, "/api/pay", {"to": "x", "amount": 1}, token=tok, app=aid)
        self.assertEqual(code, 403, e)
        self.assertIn("pay", e["error"])
        code, _, e = call(PORT, "/api/settings", {"free": True}, token=tok, app=aid)
        self.assertEqual(code, 403, e)
        code, _, e = call(PORT, "/api/apps", token=tok, app=aid)               # pairing decisions: owner only
        self.assertEqual(code, 403, e)
        code, _, e = call(PORT, "/api/apps/approve", {"id": "x"}, token=tok, app=aid)
        self.assertEqual(code, 403, e)

    def test_3_owner_lowers_rights_and_pay_limits_hold(self):
        aid, tok, rights = self.pair("Payer", {"pay": {"on": True, "per_day": 10 ** 9, "per_call": 10 ** 9}},
                                     approve_rights={"pay": {"on": True, "per_day": 300, "per_call": 100}})
        self.assertEqual(rights["pay"], {"on": True, "per_day": 300, "per_call": 100})   # the owner's numbers won
        code, _, e = call(PORT, "/api/pay", {"to": "x", "amount": 101}, token=tok, app=aid)
        self.assertEqual(code, 403, e)
        self.assertIn("at most 100", e["error"])
        code, _, v = call(PORT, "/api/apps/rights", {"id": aid, "rights": {"pay": {"on": False}}})
        self.assertEqual(code, 200)
        code, _, e = call(PORT, "/api/pay", {"to": "x", "amount": 1}, token=tok, app=aid)
        self.assertEqual(code, 403, e)

    def test_4_revoke_kills_the_token(self):
        aid, tok, rights = self.pair("Gone", {})
        self.assertEqual(call(PORT, "/api/info", token=tok, app=aid)[0], 200)
        code, _, v = call(PORT, "/api/apps/revoke", {"id": aid})
        self.assertEqual(code, 200)
        self.assertEqual(call(PORT, "/api/info", token=tok, app=aid)[0], 403)
        self.assertNotIn(aid, [a["id"] for a in v["apps"]])

    def test_5_events_stream_with_seq_and_long_poll(self):
        aid, tok, rights = self.pair("Listener", {})
        code, _, e0 = call(PORT, "/api/events", token=tok, app=aid)
        self.assertEqual(code, 200)
        last = e0["seq"]
        self.assertTrue(all(x["seq"] <= last for x in e0["events"]))
        t0 = time.time()
        threading.Timer(0.4, lambda: self.k.event("test", "hello apps")).start()
        code, _, e1 = call(PORT, f"/api/events?since={last}&wait=5", token=tok, app=aid)
        self.assertLess(time.time() - t0, 4)                                    # woke up by the event, not by the limit
        self.assertEqual([x["text"] for x in e1["events"] if x["type"] == "test"], ["hello apps"])
        self.assertTrue(all(x["seq"] > last for x in e1["events"]))
        code, _, e2 = call(PORT, f"/api/events?since={e1['seq']}&wait=0", token=tok, app=aid)
        self.assertEqual(e2["events"], [])

    def test_6_receipts_and_kinds(self):
        aid, tok, rights = self.pair("Books", {"kinds": ["poll"]})
        code, _, r = call(PORT, "/api/receipts", token=tok, app=aid)
        self.assertEqual(code, 200)
        self.assertIn("receipts", r)                                            # no ledger in this node: empty, honest
        code, _, kd = call(PORT, "/api/kinds", token=tok, app=aid)
        self.assertIn("poll", kd["kinds"])
        self.assertEqual(kd["prefix"], appsmod.KIND_PREFIX)

    def test_7_owner_token_unchanged(self):
        code, _, st = call(PORT, "/api/status")                                  # the owner's own page as before
        self.assertEqual(code, 200)
        code, _, v = call(PORT, "/api/apps")
        self.assertIn("apps", v)


class CoreOnly(unittest.TestCase):
    """byte-core without the service API (0.93, plan C5): config core_only, the owner's token included."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cfg = make_config(cls.folder, "C", PORT_C)
        with open(cfg) as f:
            d = json.load(f)
        d["core_only"] = True
        with open(cfg, "w") as f:
            json.dump(d, f)
        cls.k = Node(cfg)
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_core_api_answers_service_api_is_off(self):
        self.assertTrue(self.k.core_only)
        code, _, st = call(PORT_C, "/api/status")
        self.assertEqual(code, 200)
        self.assertIn("name", st)
        code, _, v = call(PORT_C, "/api/apps")            # the owner still manages apps
        self.assertEqual(code, 200)
        self.assertEqual(v["apps"], [])
        for path in ("/api/chat/nearby", "/api/contacts", "/api/browser", "/api/shares", "/api/names"):
            code, _, r = call(PORT_C, path)
            self.assertEqual(code, 404, (path, r))
            self.assertIn("byte-core only", r["error"])
        code, _, r = call(PORT_C, "/api/chat", {"to": "x", "text": "hi"})
        self.assertEqual(code, 404)
        # a paired app with the right «services» gets the same no: the services are not there
        secret = secrets.token_hex(16)
        code, _, p = call(PORT_C, "/api/apps/pair", {"name": "Shop", "rights": {"services": True}, "secret": secret}, plain=True)
        call(PORT_C, "/api/apps/approve", {"id": p["id"]})
        code, _, c = call(PORT_C, "/api/apps/pair", {"id": p["id"], "secret": secret}, plain=True)
        code, _, r = call(PORT_C, "/api/contacts", token=c["token"], app=p["id"])
        self.assertEqual(code, 404)
        code, _, r = call(PORT_C, "/api/status", token=c["token"], app=p["id"])
        self.assertEqual(code, 200)


class TwoDevices(unittest.TestCase):
    """A message of an own kind from an app on A to the app on B that takes it; nobody takes it = error to the sender."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        a = make_config(cls.folder, "A", PORT, connect=[{"host": "127.0.0.1", "port": LINK, "kind": "wifi"}])
        b = make_config(cls.folder, "B", PORT_B, listen=[{"host": "127.0.0.1", "port": LINK, "kind": "wifi"}])
        cls.a, cls.b = Node(a), Node(b)
        g = create_genesis("BYTE-core-api-test", [[cls.a.account.id, 1_000_000], [cls.b.account.id, 1_000_000]])
        for x in (cls.a, cls.b):
            x.set_genesis(g)
            x.online = True
            x.start()
        cls.sa, cls.sb = app_server(cls.a), app_server(cls.b)
        for s in (cls.sa, cls.sb):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        t0 = time.time()
        while time.time() - t0 < 30 and not (len(cls.a.topo) >= 2 and len(cls.b.topo) >= 2
                                             and all(l.kbit for l in cls.a.links.values())):
            time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.sa, cls.sb):
            s.shutdown()
            s.server_close()
        for x in (cls.a, cls.b):
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def pair(self, port, name, rights):
        secret = secrets.token_hex(16)
        code, _, r = call(port, "/api/apps/pair", {"name": name, "rights": rights, "secret": secret}, plain=True)
        self.assertEqual(code, 200, r)
        self.assertEqual(call(port, "/api/apps/approve", {"id": r["id"]})[0], 200)
        code, _, c = call(port, "/api/apps/pair", {"id": r["id"], "secret": secret}, plain=True)
        return r["id"], c["token"]

    def test_send_to_the_app_on_the_other_device(self):
        self.assertGreaterEqual(len(self.a.topo), 2, "the two nodes did not link")
        sa, ta = self.pair(PORT, "Poll sender", {"send": True, "pay": {"on": True, "per_day": 10 ** 6, "per_call": 10 ** 6}})
        sb, tb = self.pair(PORT_B, "Poll taker", {"kinds": ["poll"]})
        code, _, e0 = call(PORT_B, "/api/events", token=tb, app=sb)
        body = {"question": "Pizza?", "options": ["yes", "no"]}
        code, _, r = call(PORT, "/api/send", {"to": self.b.signing_key.id, "kind": "poll", "body": body}, token=ta, app=sa)
        self.assertEqual(code, 200, r)
        self.assertEqual(r["state"], "delivered", r)
        self.assertEqual(r["takers"], 1)
        code, _, e1 = call(PORT_B, f"/api/events?since={e0['seq']}&wait=5", token=tb, app=sb)
        got = [x for x in e1["events"] if x["type"] == "app_message"]
        self.assertEqual(len(got), 1, e1)
        self.assertEqual((got[0]["app"], got[0]["kind"], got[0]["body"], got[0]["sender"]), (sb, "poll", body, self.a.signing_key.id))
        # a kind nobody takes: the sender learns it
        code, _, r = call(PORT, "/api/send", {"to": self.b.signing_key.id, "kind": "nothing", "body": {}}, token=ta, app=sa)
        self.assertEqual(r["state"], "failed", r)
        self.assertIn("no app here takes", r["note"])
        # without the right «send»: refused before anything travels
        code, _, r = call(PORT, "/api/send", {"to": self.b.signing_key.id, "kind": "poll", "body": {}}, token=tb, app=sb)
        self.assertEqual(code, 403, r)
        # a body over the limit: refused
        code, _, r = call(PORT, "/api/send", {"to": self.b.signing_key.id, "kind": "poll", "body": {"x": "y" * 5000}}, token=ta, app=sa)
        self.assertEqual(code, 400, r)
        # the owner's own token sends too (no app, no limits)
        code, _, r = call(PORT, "/api/send", {"to": self.b.signing_key.id, "kind": "poll", "body": {"q": 2}})
        self.assertEqual(r["state"], "delivered", r)


if __name__ == "__main__":
    unittest.main()
