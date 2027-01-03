"""A failed request of the app interface answers in plain words, never a Python internal (release run 18, task b5c1).

Measured on the owner's PC with 0.159 (31.12.2026): POST /api/own/accept {} answered «'id'», /api/pay {"to": "nobody",
"amount": "abc"} answered «invalid literal for int() with base 10: 'abc'», /api/pay {} «'to'», /api/stake {"amount": "x"}
«invalid literal for int() …», /api/genesis {} «'network'». The app shows the node's `error` text as a toast
(byte-app ui/*.js), so every one of these reached a person. Now `node.api_error_text` names the missing field, says
«a whole number is needed» for a number that is not one, and turns a fault of the node itself (TypeError, AttributeError)
into one sentence that points to the node log; the modules' own texts pass through.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from tests.test_address import make_config  # noqa: E402

PORT = 19581

# what a Python internal looks like when it reaches a person: a bare quoted word (KeyError), a parser message, an
# attribute/type message, a traceback, a repr
INTERNAL = re.compile(r"^'[^']*'$|invalid literal|could not convert|object has no attribute|object is not|NoneType|Traceback|"
                      r"unsupported operand|takes \d+ positional|missing \d+ required|^<")


def post(path, body):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=json.dumps(body).encode(),
                               headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=10) as f:
            return f.status, json.loads(f.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


class Text(unittest.TestCase):
    def test_key_error_names_the_field(self):
        self.assertEqual(nodemod.api_error_text(KeyError("to")), "missing field 'to'")

    def test_int_parse_says_whole_number(self):
        try:
            int("abc")
        except ValueError as e:
            self.assertEqual(nodemod.api_error_text(e), "a whole number is needed, not «abc»")
        try:
            float("x y")
        except ValueError as e:
            self.assertEqual(nodemod.api_error_text(e), "a number is needed, not «x y»")
        try:
            int(None)
        except TypeError as e:
            self.assertEqual(nodemod.api_error_text(e), "The node could not do that (TypeError); the node log has the details")

    def test_module_texts_pass_through(self):
        self.assertEqual(nodemod.api_error_text(ValueError("Unknown recipient")), "Unknown recipient")
        self.assertEqual(nodemod.api_error_text(ValueError("The code has 8 characters")), "The code has 8 characters")
        self.assertEqual(nodemod.api_error_text(RuntimeError("the hotspot is locked by the owner")), "the hotspot is locked by the owner")

    def test_node_faults_become_one_sentence(self):
        for e in (TypeError("'NoneType' object is not subscriptable"), AttributeError("'dict' object has no attribute 'x'"),
                  IndexError("list index out of range"), ValueError(""), RuntimeError("")):
            t = nodemod.api_error_text(e)
            self.assertFalse(INTERNAL.search(t), (e, t))
            self.assertRegex(t, r"^[A-Za-z]")

    def test_long_value_is_cut(self):
        try:
            int("x" * 200)
        except ValueError as e:
            self.assertLess(len(nodemod.api_error_text(e)), 80)


class Server(unittest.TestCase):
    """The real app interface of a node: the measured requests of 31.12.2026 and what a person reads now."""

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

    CASES = (
        ("/api/own/accept", {}, "missing field 'id'"),
        ("/api/own/remove", {}, "missing field 'id'"),
        ("/api/pay", {}, "missing field 'to'"),
        ("/api/pay", {"to": "nobody", "amount": "abc"}, "a whole number is needed, not «abc»"),
        ("/api/stake", {"amount": "x"}, "a whole number is needed, not «x»"),
        ("/api/genesis", {}, "missing field 'network'"),
        ("/api/contacts/retry", {}, "missing field 'id'"),
        ("/api/names/claim", {}, "missing field 'name'"),
    )

    def test_measured_requests_answer_in_words(self):
        for path, body, want in self.CASES:
            code, r = post(path, body)
            self.assertEqual(code, 400, (path, body, r))
            self.assertEqual(r.get("error"), want, (path, body, r))

    def test_no_internal_text_on_bad_requests(self):
        """A sweep over the POST paths with empty, wrong-typed and odd bodies: whatever comes back reads as a sentence."""
        paths = sorted(set(re.findall(r'path == "(/api/[a-z_/]+)"', open(nodemod.__file__, encoding="utf-8").read())))
        self.assertGreater(len(paths), 60)
        skip = {"/api/apps/pair", "/api/genesis", "/api/own/leave", "/api/own/invite", "/api/hotspot/share", "/api/hotspot/on",
                "/api/hotspot/off", "/api/power", "/api/update/install", "/api/update/check", "/api/update/download",
                "/api/update/keep", "/api/update/nobody", "/api/leave", "/api/reset"}
        bodies = ({}, {"to": 5, "amount": None, "id": [], "name": 7, "text": {}, "q": None, "n": "x", "entries": 3, "lot": "a"},
                  {"to": "nobody", "amount": "-1", "id": "", "name": "", "text": "", "q": "", "n": -1, "key": None})
        found = []
        for path in paths:
            if path in skip or any(path.startswith(s + "/") for s in skip):
                continue
            for body in bodies:
                try:
                    code, r = post(path, body)
                except Exception as e:   # noqa: BLE001 — a path that does not answer JSON is not this test's matter
                    found.append((path, body, repr(e)[:80]))
                    continue
                t = r.get("error") if isinstance(r, dict) and code >= 400 else None   # a status answer may carry a last-error field
                if t is not None and (INTERNAL.search(str(t)) or not re.match(r"^[A-Za-z«(]", str(t))):
                    found.append((path, body, t))
        self.assertEqual(found, [], "\n".join(repr(f) for f in found))


if __name__ == "__main__":
    unittest.main()
