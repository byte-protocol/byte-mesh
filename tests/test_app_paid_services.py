"""Foreign apps and the services that spend the balance at the other side's price (run 27, 1.1.2027, mesh/apps.py PAID_SERVICE).

Measured at the PC node 0.195 (18:10): a paired app with «services», «settings» and «send» but WITHOUT «pay» passed the gate of
/api/site/file, /api/browser, /api/live/watch, /api/live/media, /api/programs/grants and /api/programs/install (400 from the
handler, not 403), so it could make the node pay a host of its maker's choice; GET /api/debug/stall, commented «owner only»,
answered 200. RED on main before the fix (f124447), green after.

python -I -X utf8 -m unittest discover -s tests -t . -p test_app_paid_services.py
"""
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import apps as appsmod  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests import test_core_api as capi  # noqa: E402
from tests.test_address import make_config  # noqa: E402

PORT = 19571
NODE_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mesh", "node.py")
PAID = ["/api/site/file", "/api/browser", "/api/search/query", "/api/live/watch", "/api/live/media", "/api/live/pull",
        "/api/programs/install", "/api/programs/grants"]
ALL_BUT_PAY = {"read": True, "pay": {"on": False}, "send": True, "kinds": [], "settings": True, "services": True}


def rights(**kw):
    return appsmod.clean_rights(dict(ALL_BUT_PAY, **kw))


class Gate(unittest.TestCase):
    def test_1_paid_services_need_pay_without_a_limit(self):
        free = rights(pay={"on": True})
        limited = rights(pay={"on": True, "per_day": 1000, "per_call": 10})
        for p in PAID:
            self.assertEqual(appsmod.group_of(p, "POST"), "paid", p)
            ok, why = appsmod.allowed(rights(), "POST", p)
            self.assertFalse(ok, p)
            self.assertIn("pay", why)
            ok, why = appsmod.allowed(limited, "POST", p)
            self.assertFalse(ok, p)
            self.assertIn("limited", why)
            self.assertTrue(appsmod.allowed(free, "POST", p)[0], p)
            self.assertFalse(appsmod.allowed(dict(free, services=False), "POST", p)[0], p)

    def test_2_other_services_unchanged(self):
        for p in ("/api/chat", "/api/site/quote", "/api/files/pull", "/api/live/publish", "/api/programs/start"):
            self.assertTrue(appsmod.allowed(rights(), "POST", p)[0], p)

    def test_3_debug_and_resync_are_the_owners(self):
        free = rights(pay={"on": True})
        for m, p in (("GET", "/api/debug/stall"), ("GET", "/api/debug/threads"), ("POST", "/api/resync"), ("GET", "/api/resync")):
            self.assertEqual(appsmod.group_of(p, m), "owner", p)
            self.assertFalse(appsmod.allowed(free, m, p)[0], p)

    def test_5_visit_budget_is_the_owners(self):
        """POST /api/visitpay/set spends the owner's balance on every visiting device: owner only; check and claim stay."""
        free = rights(pay={"on": True})
        self.assertEqual(appsmod.group_of("/api/visitpay/set", "POST"), "owner")
        self.assertFalse(appsmod.allowed(free, "POST", "/api/visitpay/set")[0])
        for p in ("/api/visitpay/check", "/api/visitpay/claim"):
            self.assertTrue(appsmod.allowed(rights(), "POST", p)[0], p)

    def test_4_every_path_commented_owner_only_is_the_owners(self):
        """A handler line in node.py that says «owner only» must be owner in apps.group_of (the stall watch was not)."""
        src = open(NODE_PY, encoding="utf-8").read()
        found = re.findall(r'path == "(/api/[^"]+)":\s*#\s*owner only', src)
        self.assertGreaterEqual(len(found), 3, found)
        for p in found:
            self.assertEqual(appsmod.group_of(p, "GET"), "owner", p)
            self.assertEqual(appsmod.group_of(p, "POST"), "owner", p)


class Server(unittest.TestCase):
    """The probe of the PC node, against a test node: every paid path is refused at the gate."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.k = Node(make_config(cls.folder, "A", PORT))
        cls.s = app_server(cls.k)
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()
        capi.PORT, cls._port = PORT, capi.PORT

    @classmethod
    def tearDownClass(cls):
        capi.PORT = cls._port
        cls.s.shutdown()
        cls.s.server_close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    pair = capi.Server.pair

    def test_1_app_without_pay_is_refused_at_the_gate(self):
        aid, tok, r = self.pair("Probe", ALL_BUT_PAY)
        self.assertTrue(r["services"])
        for p in PAID:
            code, _, e = capi.call(PORT, p, {"id": "0" * 64}, token=tok, app=aid)
            self.assertEqual(code, 403, (p, e))
            self.assertIn("pay", e["error"])
        code, _, e = capi.call(PORT, "/api/debug/stall", token=tok, app=aid)
        self.assertEqual(code, 403, e)
        code, _, e = capi.call(PORT, "/api/resync", {}, token=tok, app=aid)
        self.assertEqual(code, 403, e)
        code, _, e = capi.call(PORT, "/api/site/quote", {"id": "0" * 64}, token=tok, app=aid)   # a question, nothing paid
        self.assertEqual(code, 200, e)

    def test_2_app_with_a_pay_limit_is_refused_app_without_limit_passes(self):
        aid, tok, _ = self.pair("Limited", dict(ALL_BUT_PAY, pay={"on": True, "per_day": 1000, "per_call": 10}))
        code, _, e = capi.call(PORT, "/api/site/file", {"id": "0" * 64, "node": "0" * 64}, token=tok, app=aid)
        self.assertEqual(code, 403, e)
        self.assertIn("limited", e["error"])
        aid, tok, _ = self.pair("Reference", dict(ALL_BUT_PAY, pay={"on": True}))   # what CoreLink.java asks
        code, _, e = capi.call(PORT, "/api/site/file", {"id": "0" * 64, "node": "0" * 64}, token=tok, app=aid)
        self.assertNotEqual(code, 403, e)                                          # past the gate: the handler answers
        code, _, st = capi.call(PORT, "/api/debug/stall")                           # the owner still reads it
        self.assertEqual(code, 200, st)


if __name__ == "__main__":
    unittest.main()
