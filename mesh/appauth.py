"""Local app interface (127.0.0.1): both sides prove they know the token, the token itself never crosses the port.

Why: on Android another app can open 127.0.0.1:8480 while the BYTE node is not running. Before, the BYTE apps then sent it
the token and obeyed its answers (e.g. /api/sms/out: "send these SMS"). Now:

- request:  X-Byte-Nonce = "<unix seconds>.<32 hex>", X-Byte-Auth = HMAC-SHA256(token, "BYTE-app-req\\n" + method + "\\n" +
  path with query + "\\n" + nonce + "\\n" + sha256(body) hex). The node accepts it once (seen nonces) and only within
  MAX_SKEW seconds; a listener that is not the node learns nothing usable.
- response: X-Byte-Proof = HMAC-SHA256(token, "BYTE-node-resp\\n" + nonce + "\\n" + status + "\\n" + sha256(body) hex).
  The apps act on a reply only with a valid proof; an impostor on the port does not know the token and cannot make one.

The old header X-Byte-Token stays accepted for the node's own page in a browser (compared in constant time).
Java side: platforms/android/.../NodeAuth.java (byte-app) and android/.../NodeAuth.java (byte-mesh), same strings.
"""
import hashlib
import hmac
import re
import threading
import time

MAX_SKEW = 300            # seconds a signed request may be old or ahead
SEEN_MAX = 20000          # remembered nonces (each counts once), oldest dropped first
_NONCE = re.compile(r"(\d{9,12})\.([0-9a-f]{32})")


def _mac(token: str, text: str) -> str:
    return hmac.new(token.encode(), text.encode(), hashlib.sha256).hexdigest()


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def request_mac(token: str, method: str, path: str, nonce: str, body: bytes) -> str:
    return _mac(token, "BYTE-app-req\n%s\n%s\n%s\n%s" % (method.upper(), path, nonce, body_hash(body)))


def response_proof(token: str, nonce: str, status: int, body: bytes) -> str:
    return _mac(token, "BYTE-node-resp\n%s\n%d\n%s" % (nonce, int(status), body_hash(body)))


def same(a, b) -> bool:
    """Constant-time comparison of two strings (False for anything that is not a string)."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode(), b.encode())


class Checker:
    """Node side: token check for one app server."""

    def __init__(self, token: str):
        if not isinstance(token, str) or len(token) < 1:
            raise ValueError("app token missing")
        self.token = token
        self.seen = {}
        self.lock = threading.Lock()

    def signed_ok(self, method: str, path: str, nonce, auth, body: bytes, now: float | None = None) -> bool:
        if not isinstance(nonce, str) or not isinstance(auth, str):
            return False
        m = _NONCE.fullmatch(nonce)
        now = time.time() if now is None else now
        if not m or abs(now - int(m.group(1))) > MAX_SKEW:
            return False
        if not same(auth, request_mac(self.token, method, path, nonce, body)):
            return False
        with self.lock:
            if nonce in self.seen:
                return False                      # replayed request
            self.seen[nonce] = now
            if len(self.seen) > SEEN_MAX:
                for k in [k for k, t in self.seen.items() if now - t > 2 * MAX_SKEW] or list(self.seen)[:SEEN_MAX // 10]:
                    del self.seen[k]
        return True

    def token_ok(self, header_value) -> bool:
        return same(header_value, self.token)

    def query_token_ok(self, query: str) -> bool:
        for part in (query or "").split("&"):
            if part.startswith("token=") and same(part[6:], self.token):
                return True
        return False

    def proof(self, nonce: str, status: int, body: bytes) -> str:
        return response_proof(self.token, nonce, status, body)
