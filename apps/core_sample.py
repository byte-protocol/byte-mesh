"""A second reference app on the core API (docs/CORE-API.md), 60 lines, no node code imported: pairs with the core on this
device without the owner's token, waits until the owner allowed it under Settings › Apps, then reads the balance with its
own token and prints every event the core reports (payments in and out, links, rounds, messages of its kind «sample»).

    python -I apps/core_sample.py [--base http://127.0.0.1:8480] [--once]

Keeps its id, secret and token in core_sample.json next to this file (0600 is up to you; it is a sample). Shows what any
app needs: three calls to pair, the two headers to sign, X-Byte-App to name itself. The BYTE App on Android does the same
(byte-app CoreLink.java); this one has no interface at all (task 45cd, 22.12.2026).
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "core_sample.json")
RIGHTS = {"read": True, "kinds": ["sample"], "pay": {"on": False}}   # read only: it never touches the balance


def call(base, method, path, body=None, token=None, app=None):
    raw = b"" if body is None else json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if token:
        nonce = "%d.%s" % (time.time(), secrets.token_hex(16))
        mac = hmac.new(token.encode(), ("BYTE-app-req\n%s\n%s\n%s\n%s" % (method, path, nonce, hashlib.sha256(raw).hexdigest())).encode(), hashlib.sha256).hexdigest()
        h.update({"X-Byte-Nonce": nonce, "X-Byte-Auth": mac, "X-Byte-App": app})
    rq = urllib.request.Request(base + path, data=raw if body is not None else None, headers=h, method=method)
    try:
        with urllib.request.urlopen(rq, timeout=35) as f:
            return f.status, json.loads(f.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8480")
    ap.add_argument("--once", action="store_true", help="print status and the last events once, then exit")
    a = ap.parse_args()
    st = json.load(open(STATE)) if os.path.exists(STATE) else {}
    while not st.get("token"):
        if not st.get("id"):
            st["secret"] = secrets.token_hex(16)
            code, r = call(a.base, "POST", "/api/apps/pair", {"name": "Core sample", "rights": RIGHTS, "secret": st["secret"]})
            if code != 200:
                sys.exit(f"pairing refused: {r}")
            st["id"] = r["id"]
            print(f"asked the core to be paired as «Core sample» (id {st['id']}): allow it under Settings › Apps", flush=True)
        code, r = call(a.base, "POST", "/api/apps/pair", {"id": st["id"], "secret": st["secret"]})
        if r.get("state") == "approved":
            st["token"] = r["token"]
            print("allowed, token received; rights:", r["rights"], flush=True)
        elif r.get("state") == "pending":
            time.sleep(3)
            continue
        else:   # declined, expired or collected elsewhere: ask anew
            print("the core said:", r, "- asking anew", flush=True)
            st = {}
            time.sleep(3)
        json.dump(st, open(STATE, "w"))
    code, s = call(a.base, "GET", "/api/status", token=st["token"], app=st["id"])
    print(f"status {code}: node {s.get('name')} · balance {s.get('balance_text') or s.get('balance')} · build {(s.get('build') or {}).get('text') if isinstance(s.get('build'), dict) else s.get('build')}")
    code, me = call(a.base, "GET", "/api/apps/me", token=st["token"], app=st["id"])
    print("me:", me)
    code, r = call(a.base, "POST", "/api/chat", {"to": "x", "text": "hi"}, token=st["token"], app=st["id"])
    print(f"service API without the right: {code} {r.get('error', '')}")
    since = 0
    while True:
        code, ev = call(a.base, "GET", f"/api/events?since={since}&wait={0 if a.once else 25}", token=st["token"], app=st["id"])
        if code != 200:
            sys.exit(f"events: {code} {ev}")
        for e in ev.get("events", []):
            print(f"event {e.get('seq')} {e.get('type')}: {e.get('text', '')[:100]}")
            since = e["seq"]
        if a.once:
            return
        since = max(since, ev.get("seq", since))


if __name__ == "__main__":
    main()
