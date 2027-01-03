"""0.176 (task b5a3): the node's app server stays quiet when a page closes its request early (ConnectionAbortedError,
ConnectionResetError, BrokenPipeError): no traceback in the node log. Other errors are still printed."""
import io
import sys
import unittest
from http.server import BaseHTTPRequestHandler

from mesh import node as nodemod


class AppServerQuietTest(unittest.TestCase):
    def setUp(self):
        self.s = nodemod.AppServer(("127.0.0.1", 0), BaseHTTPRequestHandler)

    def tearDown(self):
        self.s.server_close()

    def _handle(self, exc):
        buf, old = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            try:
                raise exc
            except Exception:   # noqa: BLE001
                self.s.handle_error(None, ("127.0.0.1", 1))
        finally:
            sys.stderr = old
        return buf.getvalue()

    def test_client_gone_is_quiet(self):
        for exc in (ConnectionAbortedError(10053, "closed"), ConnectionResetError(10054, "reset"), BrokenPipeError(32, "pipe")):
            self.assertEqual(self._handle(exc), "", type(exc).__name__)

    def test_other_errors_are_printed(self):
        out = self._handle(ValueError("a real error"))
        self.assertIn("ValueError", out)
        self.assertIn("a real error", out)

    def test_server_reuses_windows_rule(self):
        self.assertEqual(nodemod.AppServer.allow_reuse_address, nodemod.os.name != "nt")


if __name__ == "__main__":
    unittest.main()
