"""Local app interface: signed requests, signed replies, constant-time token check (mesh/appauth.py, node.app_server).

Finding 11.12. (overall review): on Android any app could listen on 127.0.0.1:8480 while the node was not running; the BYTE
apps sent it the token and sent the SMS it listed under /api/sms/out. Now the apps sign requests (the token never crosses
the port) and act only on replies with a valid X-Byte-Proof.

python -m unittest tests.test_appauth -v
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

from mesh import appauth  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402

PORT = 19551


def nonce(t=None):
    return "%d.%s" % (int(time.time() if t is None else t), secrets.token_hex(16))


def signed(path, body=None, token="t", n=None, method=None):
    """-> (status, headers, body bytes) of a request signed like the Java NodeAuth does."""
    n = n or nonce()
    raw = b"" if body is None else json.dumps(body).encode()
    method = method or ("GET" if body is None else "POST")
    h = {"X-Byte-Nonce": n, "X-Byte-Auth": appauth.request_mac(token, method, path, n, raw), "Content-Type": "application/json"}
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=None if body is None else raw, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as f:
            return f.status, f.headers, f.read(), n
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(), n


class Unit(unittest.TestCase):
    def test_request_mac_binds_method_path_nonce_body(self):
        c = appauth.Checker("secret")
        n = nonce()
        good = appauth.request_mac("secret", "POST", "/api/sms/send", n, b"{}")
        self.assertFalse(c.signed_ok("POST", "/api/sms/send", n, appauth.request_mac("other", "POST", "/api/sms/send", n, b"{}"), b"{}"))
        self.assertFalse(c.signed_ok("GET", "/api/sms/send", n, good, b"{}"))
        self.assertFalse(c.signed_ok("POST", "/api/sms/out", n, good, b"{}"))
        self.assertFalse(c.signed_ok("POST", "/api/sms/send", n, good, b"{\"x\":1}"))
        self.assertTrue(c.signed_ok("POST", "/api/sms/send", n, good, b"{}"))
        self.assertFalse(c.signed_ok("POST", "/api/sms/send", n, good, b"{}"))      # same nonce again = replay

    def test_old_or_malformed_nonce_refused(self):
        c = appauth.Checker("secret")
        old = nonce(time.time() - appauth.MAX_SKEW - 5)
        self.assertFalse(c.signed_ok("GET", "/api/info", old, appauth.request_mac("secret", "GET", "/api/info", old, b""), b""))
        for bad in ("", "abc", "123.xyz", None, 5):
            self.assertFalse(c.signed_ok("GET", "/api/info", bad, "00" * 32, b""))

    def test_token_compare(self):
        c = appauth.Checker("secret")
        self.assertTrue(c.token_ok("secret"))
        for bad in ("secre", "secret ", "", None, b"secret"):
            self.assertFalse(c.token_ok(bad))
        self.assertTrue(c.query_token_ok("a=1&token=secret"))
        self.assertFalse(c.query_token_ok("token=secretX&b"))


class Server(unittest.TestCase):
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

    def test_signed_request_gets_signed_reply(self):
        code, h, b, n = signed("/api/info")
        self.assertEqual(code, 200)
        self.assertEqual(h["X-Byte-Proof"], appauth.response_proof("t", n, 200, b))
        self.assertNotEqual(h["X-Byte-Proof"], appauth.response_proof("wrong", n, 200, b))

    def test_signed_post(self):
        code, h, b, n = signed("/api/sms/confirm", {})
        self.assertEqual(code, 200)
        self.assertEqual(h["X-Byte-Proof"], appauth.response_proof("t", n, 200, b))

    def test_wrong_token_or_replay_refused_without_proof(self):
        code, h, _, _ = signed("/api/info", token="guess")
        self.assertEqual(code, 403)
        self.assertIsNone(h.get("X-Byte-Proof"))
        n = nonce()
        self.assertEqual(signed("/api/info", n=n)[0], 200)
        self.assertEqual(signed("/api/info", n=n)[0], 403)            # replayed request

    def test_page_token_header_still_works(self):
        r = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/info", headers={"X-Byte-Token": "t"})
        with urllib.request.urlopen(r, timeout=5) as f:
            self.assertEqual(f.status, 200)
            self.assertIsNone(f.headers.get("X-Byte-Proof"))
        r = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/info", headers={"X-Byte-Token": "tt"})
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(r, timeout=5)


if __name__ == "__main__":
    unittest.main()
