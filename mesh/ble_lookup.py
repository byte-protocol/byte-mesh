"""ByteSearch for phones without a node, over the Bluetooth LE bridge (mesh/ble_chat.py): the phone asks, this node answers.

Why: the Android app has no mesh node of its own (no Termux), and the Bluetooth LE bridge carried only chat letters. So
ByteSearch on a phone that is linked to a computer only over Bluetooth stayed empty (owner 11.12. 23:20: Phone A «Phone A»
connected, not one site in the Browser). Now the bridge also carries read-only lookups to this node:

  bridge -> phone   {"lookup": 1, "answers": [{"id", "text"}]}      every second while the phone is heard
  phone  -> bridge  {"ok": true, "asks": [{"id", "path", "body"}]}  what the Browser of the phone wants to know

Only reading public things is allowed (ALLOWED), nothing that pays, changes settings, publishes or reads private data:
search, suggestions, names, and views/pieces of PUBLIC sites (paid or private Shares are refused, the local folder is
removed). A piece is at most PIECE bytes, so one answer stays below the Bluetooth message limit (256 kB, BleFrame).
The answer is this node's view of the network (its index, the cards of its neighbours), not checked again by the phone.
"""
import json
import re

PIECE = 48 * 1024                 # bytes of a site file per answer (base64 ~64 kB, below BleFrame.MAX = 256 kB)
MAX_TEXT = 200 * 1024             # one answer as text
ALLOWED = {
    ("POST", "/find"), ("POST", "/suggest"), ("GET", "/names/aliases"), ("POST", "/names/resolve"),
    ("POST", "/shares/resolve"), ("POST", "/shares/read"),
}
_VIEW = re.compile(r"^/shares/([0-9a-f]{16,64})$")


def allowed(method, path):
    return (method, path) in ALLOWED or (method == "GET" and bool(_VIEW.match(path)))


class Lookup:
    """Answers one ask with the node's own app API (same code as for the app), limited to ALLOWED and to public Shares."""

    def __init__(self, node, call=None):
        self.node = node
        self.call = call or self._http          # tests: call(method, path, body) -> dict

    def _http(self, method, path, body):
        import urllib.request
        cfg = self.node.cfg
        r = urllib.request.Request(f"http://127.0.0.1:{int(cfg.get('app_port', 8480))}/api{path}",
                                   data=json.dumps(body).encode() if method == "POST" else None, method=method,
                                   headers={"X-Byte-Token": cfg["token"], "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=20) as f:
                return json.loads(f.read().decode("utf-8"))
        except urllib.error.HTTPError as e:      # the API says why (unknown Share ...): pass it on
            try:
                return json.loads(e.read().decode("utf-8"))
            except Exception:   # noqa: BLE001
                return {"error": f"HTTP {e.code}"}

    def _public(self, sid):
        sh = getattr(self.node, "shares", None)
        it = sh.store.items.get(sid) if sh else None
        if it is None:
            return None                          # not known here yet: resolve may fetch it from the neighbours
        m = it.get("manifest") or {}
        return m.get("vis", "public") == "public" and not it.get("blocked")

    def answer(self, ask):
        """ask = {"id", "path", "body"} -> {"id", "text"} (text = the JSON answer, or {"error": ...})."""
        aid = str(ask.get("id", ""))[:40]
        path = str(ask.get("path", ""))
        try:
            body = json.loads(ask["body"]) if ask.get("body") else None
        except (TypeError, ValueError):
            return {"id": aid, "text": json.dumps({"error": "bad request"})}
        method = "POST" if body is not None else "GET"
        if not allowed(method, path):
            return {"id": aid, "text": json.dumps({"error": "not allowed over Bluetooth"})}
        try:
            r = self._run(method, path, body)
        except Exception as e:   # noqa: BLE001
            r = {"error": str(e)[:200] or type(e).__name__}
        t = json.dumps(r, ensure_ascii=False)
        if len(t) > MAX_TEXT:
            t = json.dumps({"error": "answer too large for Bluetooth"})
        return {"id": aid, "text": t}

    def _run(self, method, path, body):
        v = _VIEW.match(path)
        sid = v.group(1) if v else (body or {}).get("id")
        if path.startswith("/shares/"):
            if path == "/shares/resolve" and not sid:
                return {"error": "only by id over Bluetooth"}
            if self._public(sid) is False:
                return {"error": "not a public site"}
        if path == "/shares/read":
            a = max(0, int(body.get("start", 0)))
            e = body.get("end")
            e = a + PIECE if e is None else min(int(e), a + PIECE)
            body = {"id": sid, "file": int(body.get("file", 0)), "start": a, "end": e}
        r = self.call(method, path, body)
        if isinstance(r, dict) and path.startswith("/shares/") and path != "/shares/read":
            if r.get("vis", "public") != "public":
                return {"error": "not a public site"}
            r.pop("folder", None)                # the owner's local folder stays on this computer
        return r
