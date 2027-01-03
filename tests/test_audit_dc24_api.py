"""API audit 25.12.2026 (task dc24): the identity's membership rule is the founder-only rule everywhere, secrets on disk
are owner-readable only, the /api/send budget is booked in one step, name paths that move BYTE are the owner's, a
mutating GET needs «settings», raw bodies and big bodies on the token-less path answer 4xx, a web page cannot pair,
and the core API table says what the code does.

python -I -X utf8 -m unittest discover -s tests -t . -p test_audit_dc24_api.py
"""
import json
import os
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import appauth, apps as appsmod, identity, keystore, owndevices, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402
from tests.test_core_api import call  # noqa: E402
from tests.test_payment_state import free_port  # noqa: E402
from tests.test_wallet_audit import add, device, forged_cert, sync  # noqa: E402

SITE = "ab" * 32


class StolenPhoneSeenByOthers(unittest.TestCase):
    """PC opens the group, adds Phone and Tablet; the Phone is stolen and the PC removes it. The thief now certifies a
    device of its own with the stolen phone's key. Nobody else may ever take that device for the owner's."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-dc24-id-")
        self.pc, self.phone, self.tab = (device(self.folder, n) for n in ("PC", "Phone", "Tablet"))
        add(self.pc, self.phone)
        add(self.pc, self.tab)
        sync(self.pc, self.phone, self.tab)
        self.group = self.pc["own"].group()
        self.certs_before = list(self.pc["own"].certs)            # what the phone still holds (no revocation in it)
        self.pc["own"].revoke(self.phone["node"].id)
        sync(self.pc, self.tab)                                     # the thief is not synced: it keeps the old chain
        self.thief = SigningKey()
        self.thief_cert = forged_cert(self.phone["node"], self.group, self.thief, self.phone["node"], int(time.time()))
        self.thief_proof = {"certs": self.certs_before + [self.thief_cert], "revokes": []}

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_1_a_fourth_party_never_lists_the_thief(self):
        fourth = identity.Peers(os.path.join(self.folder, "identities.json"))
        g = fourth.learn(self.thief_proof["certs"], self.thief_proof["revokes"])
        self.assertEqual(g, self.group)
        self.assertNotIn(self.thief.id, fourth.devices(g), "a certificate signed by a non-first device counts nothing")
        self.assertIn(self.phone["node"].id, fourth.devices(g))   # the revocation has not reached the fourth party yet
        certs, revokes = self.pc["own"].snapshot()
        fourth.learn(certs, revokes)                                # a message from the PC brings the revocation
        self.assertEqual(sorted(fourth.devices(g)), sorted([self.pc["node"].id, self.tab["node"].id]))
        fourth.learn(self.thief_proof["certs"], self.thief_proof["revokes"])   # the thief's proof again, without it
        self.assertEqual(sorted(fourth.devices(g)), sorted([self.pc["node"].id, self.tab["node"].id]),
                         "a learned revocation is never forgotten because a later proof leaves it out")
        self.assertIsNone(fourth.of(self.thief.id))
        self.assertIsNone(fourth.of(self.phone["node"].id))

    def test_2_a_card_signed_by_the_thief_or_the_removed_phone_does_not_pass(self):
        ent = {"": [{"kind": "content", "value": SITE}]}
        by_thief = identity.make_card(self.thief, self.group, ent, certs=self.thief_proof["certs"], revokes=[])
        self.assertFalse(identity.card_valid(by_thief))
        # the stolen phone itself signs a card and leaves the PC's revocation out: alone it still checks (the card
        # cannot carry what it hides), but a node that learned the revocation refuses it
        by_phone = identity.make_card(self.phone["node"], self.group, ent, certs=self.certs_before, revokes=[])
        self.assertTrue(identity.card_valid(by_phone))
        certs, revokes = self.pc["own"].snapshot()
        self.assertFalse(identity.card_valid(by_phone, revokes=revokes))
        peers = identity.Peers(os.path.join(self.folder, "identities.json"))
        peers.learn(certs, revokes)
        cards = identity.Cards(os.path.join(self.folder, "idcards.json"), peers=peers)
        self.assertEqual(cards.add(by_phone), "invalid")
        self.assertEqual(cards.add(by_thief), "invalid")
        by_tab = identity.make_card(self.tab["node"], self.group, ent, certs=certs, revokes=revokes)
        self.assertEqual(cards.add(by_tab), "new")                 # a real member's card passes as before

    def test_3_members_of_is_the_rule_of_the_devices_themselves(self):
        for certs, revokes in ((self.thief_proof["certs"], self.thief_proof["revokes"]),
                               self.pc["own"].snapshot(), (self.certs_before, []),
                               (self.certs_before + [self.thief_cert], self.pc["own"].snapshot()[1])):
            self.assertEqual(identity.members_of(certs, revokes, self.group),
                             owndevices._members_of(certs, revokes, self.group))
        self.assertNotIn(self.thief.id, identity.members_of(self.thief_proof["certs"], [], self.group))
        # junk never raises
        self.assertEqual(identity.members_of([None, 3, {"group": self.group}], [{"group": self.group}, "x"], self.group), {})


class PrivateFiles(unittest.TestCase):
    """config.json, apps.json, own-devices.json, p2p.json hold secrets: written 0600 (POSIX), always readable by the owner."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-dc24-priv-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def _private(self, path):
        self.assertTrue(os.path.exists(path), path)
        self.assertFalse(os.path.exists(path + ".tmp"))
        with open(path, encoding="utf-8") as f:
            json.load(f)                                            # written completely and readable by its owner
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0, path)

    def test_write_private_and_the_writers(self):
        p = os.path.join(self.folder, "config.json")
        with open(p, "w") as f:                                     # an old world-readable file is tightened, not kept
            f.write("{}")
        if os.name != "nt":
            os.chmod(p, 0o644)
        keystore.write_private(p, json.dumps({"token": "t"}))
        self._private(p)
        a = appsmod.Apps(os.path.join(self.folder, "apps.json"))
        r = a.pair_request("Shop", {}, "s" * 16)
        a.approve(r["id"])
        self._private(os.path.join(self.folder, "apps.json"))
        own = device(self.folder, "PC")
        add(own, device(self.folder, "Phone"))
        self._private(os.path.join(self.folder, "PC.json"))
        if os.name != "nt":
            os.chmod(os.path.join(self.folder, "PC.json"), 0o644)
            own["own"]._save()
            self._private(os.path.join(self.folder, "PC.json"))


class ServerPaths(unittest.TestCase):
    """One node with its app server: the rights of foreign apps on the paths this audit touched."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-dc24-srv-")
        cls.port = free_port()
        cls.k = Node(make_config(cls.folder, "A", cls.port))
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def pair(self, name, rights):
        secret = secrets.token_hex(16)
        code, _, r = call(self.port, "/api/apps/pair", {"name": name, "rights": rights, "secret": secret}, plain=True)
        self.assertEqual(code, 200, r)
        code, _, v = call(self.port, "/api/apps/approve", {"id": r["id"]})
        self.assertEqual(code, 200, v)
        code, _, c = call(self.port, "/api/apps/pair", {"id": r["id"], "secret": secret}, plain=True)
        self.assertEqual(c["state"], "approved", c)
        return r["id"], c["token"]

    def raw(self, path, body: bytes, headers=None, signed=False):
        """A POST with any bytes as the body (the signing helper only takes JSON)."""
        import urllib.error
        import urllib.request
        h = {"Content-Type": "application/json", **(headers or {})}
        if signed:
            n = "%d.%s" % (int(time.time()), secrets.token_hex(16))
            h.update({"X-Byte-Nonce": n, "X-Byte-Auth": appauth.request_mac("t", "POST", path, n, body)})
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, headers=h, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=30) as f:
                return f.status, json.loads(f.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_4_name_paths_that_move_byte_are_the_owner_s(self):
        aid, tok = self.pair("Services", {"services": True, "settings": True, "pay": {"on": True}})
        for path in ("/api/names/transfer", "/api/names/claim", "/api/names/renew"):
            self.assertEqual(appsmod.group_of(path, "POST"), "owner", path)
            code, _, e = call(self.port, path, {"name": "word", "to": "x" * 64, "years": 1}, token=tok, app=aid)
            self.assertEqual(code, 403, (path, e))
            self.assertIn("owner", e["error"])
        code, _, e = call(self.port, "/api/names/check", {"name": "word"}, token=tok, app=aid)   # reading stays open
        self.assertNotEqual(code, 403, e)

    def test_5_a_mutating_get_needs_settings(self):
        ro_id, ro = self.pair("Reader", {})
        self.assertEqual(appsmod.group_of("/api/sms/out", "GET"), "settings")
        code, _, e = call(self.port, "/api/sms/out", token=ro, app=ro_id)
        self.assertEqual(code, 403, e)
        self.assertIn("settings", e["error"])
        code, _, e = call(self.port, "/api/hotspot", token=ro, app=ro_id)    # a GET on a settings path stays a read
        self.assertEqual(code, 200, e)
        st_id, st = self.pair("Phone app", {"settings": True})
        code, _, e = call(self.port, "/api/sms/out", token=st, app=st_id)
        self.assertEqual(code, 200, e)
        self.assertIn("frames", e)

    def test_6_a_body_that_is_not_an_object_answers_400(self):
        for body in (b"[1, 2]", b"7", b"not json", b'"text"'):
            code, e = self.raw("/api/apps/pair", body)
            self.assertEqual(code, 400, (body, e))
            self.assertIn("error", e)
            code, e = self.raw("/api/settings", body, signed=True)             # an owner's request with a raw body
            self.assertEqual(code, 400, (body, e))
        code, e = self.raw("/api/apps/pair", b"[]", headers={"Content-Length": "2"})
        self.assertEqual(code, 400)

    def test_7_a_big_body_on_the_token_less_path_answers_413_without_reading_it(self):
        self.assertEqual(type(self.s.RequestHandlerClass.timeout), int)
        self.assertEqual(self.s.RequestHandlerClass.timeout, 30)
        n = 2 * 1024 * 1024
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            s.sendall((f"POST /api/apps/pair HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                       f"Content-Length: {n}\r\n\r\n").encode())
            s.sendall(b"{" + b" " * 1000)                           # the start of the body only: the answer comes anyway
            head = b""
            while b"\r\n\r\n" not in head:
                part = s.recv(4096)
                if not part:
                    break
                head += part
            self.assertIn(b" 413 ", head.split(b"\r\n", 1)[0], head[:200])
        finally:
            s.close()
        # an owner's request may still carry a large body (a file to publish), and the long poll still works
        code, e = self.raw("/api/settings", b"{" + b" " * (1024 * 1024 + 10) + b"}", signed=True)
        self.assertNotEqual(code, 413, e)
        t0 = time.time()
        code, _, ev = call(self.port, "/api/events?since=99999999&wait=1")
        self.assertEqual(code, 200, ev)
        self.assertGreaterEqual(time.time() - t0, 0.9)

    def test_8_a_web_page_cannot_pair_a_program_can(self):
        body = json.dumps({"name": "Page", "rights": {}, "secret": "p" * 16}).encode()
        # another local web app (any other loopback port) is refused too since 0.130 (security audit 6373 F8, task 3812)
        for origin in ("http://evil.example", "https://shop.example:8443", "null", "file://", f"http://localhost:{self.port + 1}"):
            code, e = self.raw("/api/apps/pair", body, headers={"Origin": origin})
            self.assertEqual(code, 403, (origin, e))
        ids = []
        for origin in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}", "https://app.byte.invalid", None):
            code, e = self.raw("/api/apps/pair", body, headers={"Origin": origin} if origin else {})
            self.assertEqual(code, 200, (origin, e))
            ids.append(e["id"])
        for i in ids:
            call(self.port, "/api/apps/decline", {"id": i})
        self.assertNotIn("Page", [p["name"] for p in call(self.port, "/api/apps")[2]["pending"]])


class SendBudget(unittest.TestCase):
    """Two /api/send at the same time, each under the daily remainder: together they never exceed it."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-dc24-send-")
        cls.port = free_port()
        cls.k = Node(make_config(cls.folder, "S", cls.port))
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()
        k = cls.k
        cls.calls = []
        # the way is simulated: a route of cost 0.6 BYTE (= 60 units), a request that takes half a second
        k.identity_reach = lambda dev: dev
        k.routes_for = lambda area, target, n, relays=None: {"chosen": {"cost": 0.6, "hops": []}, "note": ""}

        def request(hops, price, req, max_reply, time_limit=120, **kw):
            cls.calls.append(req["kind"])
            time.sleep(0.5)
            if req["body"] == "boom":
                raise OSError("link lost")
            return {"ok": True, "takers": 1}, None, {"cost": 0.6, "route": ["S", "T"], "duration_ms": 1}
        k.request = request

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_9_two_sends_at_once_stay_within_the_day(self):
        secret = secrets.token_hex(16)
        rights = {"send": True, "pay": {"on": True, "per_day": units.UNITS_PER_BYTE, "per_call": units.UNITS_PER_BYTE}}
        code, _, r = call(self.port, "/api/apps/pair", {"name": "Poll", "rights": rights, "secret": secret}, plain=True)
        call(self.port, "/api/apps/approve", {"id": r["id"]})
        code, _, c = call(self.port, "/api/apps/pair", {"id": r["id"], "secret": secret}, plain=True)
        aid, tok = r["id"], c["token"]
        out = []

        def one(body):
            out.append(call(self.port, "/api/send", {"to": "f" * 64, "kind": "poll", "body": body}, token=tok, app=aid))
        ts = [threading.Thread(target=one, args=(i,)) for i in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        states = sorted(o[2]["state"] for o in out)
        self.assertEqual(states, ["delivered", "refused"], out)
        self.assertEqual(self.k.apps.view()["apps"][0]["spent_today"], 6 * units.UNITS_PER_BYTE // 10)
        self.assertEqual(len(self.calls), 1, "the refused send never went on the way")
        # a send that fails on the way gives the estimate back
        self.k.apps.release(aid, 6 * units.UNITS_PER_BYTE // 10)
        code, _, e = call(self.port, "/api/send", {"to": "f" * 64, "kind": "poll", "body": "boom"}, token=tok, app=aid)
        self.assertEqual(e["state"], "failed", e)
        self.assertEqual(self.k.apps.view()["apps"][0]["spent_today"], 0)


class DocumentedRights(unittest.TestCase):
    """Every row of docs/CORE-API.md table 3 names the right the code asks for (apps.group_of)."""

    ROWS = {
        "read": (("GET", "/api/status"), ("GET", "/api/info"), ("GET", "/api/measurements"), ("GET", "/api/events"),
                 ("GET", "/api/receipts"), ("GET", "/api/kinds"), ("GET", "/api/apps/me"), ("GET", "/api/address"),
                 ("POST", "/api/resolve"), ("POST", "/api/suggestions"), ("GET", "/api/identity"), ("GET", "/api/nearby"),
                 ("GET", "/api/bluetooth"), ("GET", "/api/wifi/scan"), ("GET", "/api/hotspot"), ("GET", "/api/phone"),
                 ("POST", "/api/routes"), ("GET", "/api/privacy"), ("GET", "/api/update"), ("GET", "/api/explorer"),
                 ("GET", "/api/place"), ("GET", "/api/wallet/balance"), ("GET", "/api/genesis")),
        "owner": (("GET", "/api/own"), ("POST", "/api/own/invite"), ("POST", "/api/identity/mount"),
                  ("POST", "/api/sms/send"), ("POST", "/api/sms/confirm"), ("POST", "/api/sms/number"),   # carrier SMS cost money (audit 6373)
                  ("POST", "/api/search/submit"), ("POST", "/api/contacts/request"), ("POST", "/api/contacts/retry"),
                  ("GET", "/api/account/words"), ("POST", "/api/account/restore"), ("POST", "/api/update/install"),
                  ("POST", "/api/stake"), ("POST", "/api/wallet/balance"), ("POST", "/api/wallet/submit"),
                  ("POST", "/api/place"), ("GET", "/api/apps"), ("POST", "/api/apps/approve"), ("POST", "/api/apps/decline"),
                  ("POST", "/api/apps/revoke"), ("POST", "/api/apps/rights"), ("POST", "/api/genesis"), ("POST", "/api/demo"),
                  ("GET", "/api/debug/threads"), ("POST", "/api/names/claim"), ("POST", "/api/names/renew"),
                  ("POST", "/api/names/transfer")),
        "settings": (("POST", "/api/nearby/on"), ("POST", "/api/bluetooth/x"), ("POST", "/api/wifi/join"),
                     ("POST", "/api/hotspot/search"), ("POST", "/api/sms/x"), ("GET", "/api/sms/out"), ("POST", "/api/stick"),
                     ("POST", "/api/settings"), ("POST", "/api/exit"), ("POST", "/api/privacy"), ("POST", "/api/place/sign"),
                     ("POST", "/api/hotspot")),
        "pay": (("POST", "/api/pay"), ("POST", "/api/pay_check")),
        "send": (("POST", "/api/send"),),
        "service": (("GET", "/api/chat"), ("POST", "/api/names/check"), ("POST", "/api/names/set")),
        "paid": (("POST", "/api/browser"), ("POST", "/api/site/file"), ("POST", "/api/live/watch")),   # run 27
    }

    def test_10_table_three_matches_the_code(self):
        for right, rows in self.ROWS.items():
            for method, path in rows:
                self.assertEqual(appsmod.group_of(path, method), right, (method, path))
        self.assertEqual(appsmod.group_of("/api/apps/pair", "POST"), "owner")   # the handler answers it before the token check
        ro = appsmod.clean_rights({})
        self.assertTrue(appsmod.allowed(ro, "POST", "/api/resolve")[0])         # a read asked with a POST is a read
        self.assertTrue(appsmod.allowed(ro, "GET", "/api/settings")[0])
        self.assertFalse(appsmod.allowed(ro, "GET", "/api/sms/out")[0])
        self.assertTrue(appsmod.allowed(appsmod.clean_rights({"settings": True}), "GET", "/api/sms/out")[0])


if __name__ == "__main__":
    unittest.main()
