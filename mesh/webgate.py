"""BYTE web gateway: a normal mesh node that also hosts web users (the iPhone web app, byte-app/web).

Safari on an iPhone cannot run a node (no Bluetooth, no hotspot, no ultrasound, no background), so the web app only
holds its own key: the browser creates an Ed25519 key with WebCrypto and keeps it in IndexedDB; the gateway never
sees it. Its public key is the web user's id and account. The gateway
- lists its web users in its signed offer ("members"), so every node can choose them as recipients,
- keeps chat messages for them until the browser fetches them (the gateway can read these: honest, see docs),
- passes receipts the browser signed itself into the list of redeemed receipts (wallet_submit, gossip),
- sends chat messages of a web user into the mesh as onions (sender = the web user's key, name with "· web").

Every web call is signed by the browser key: header X-Byte-Id (public key, hex) and X-Byte-Sig over
"BYTE-web|" + path + "|" + body; the body carries "t" (ms) and "n" (nonce); 120 s window, each signature once.

Start: python -m mesh.webgate --config CONFIG.json   (config like a node + "web_port", optional "welcome")
Interface: docs/WEB-GATEWAY.md
"""
import argparse
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import address, balance, units, update
from .balance import Rejected, fingerprint, receipt_id
from .crypto import random_bytes, verify
from .node import ARROW, Node, app_server, now

WINDOW_S = 120            # signed calls older or newer than this are refused
BODY_MAX = 8 * 1024
MEMBERS_MAX = 5000
OFFER_MEMBERS = 200       # most recently seen web users listed in the offer
ACTIVE_S = 30 * 86400     # a web user stays listed this long after its last visit
INBOX_MAX = 200
RATE_PER_MIN = 90         # calls per minute per web user and per IP
WELCOME_PER_IP_DAY = 3
WEB_REASK_S = 60          # a web user's receipt still waiting for its certificate is asked for again this often (A1)
WEB_WAITING_MAX = 1000    # receipts to web users waiting for finality remembered for that (like Ledger.WAITING_MAX)
HEX64 = re.compile(r"[0-9a-f]{64}")


def clean_name(s):
    s = re.sub(r"[\x00-\x1f<>\"'`\\]", "", str(s or "")).strip()
    return s[:32]


class WebMembers:
    """Web users of this gateway: name, first and last visit, chat kept for the browser. One JSON file."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.d = {"members": {}, "chat": {}, "welcome": {}}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.d.update(json.load(f))

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.d, f, ensure_ascii=False)
            os.replace(tmp, self.path)

    def get(self, mid):
        return self.d["members"].get(mid)

    def touch(self, mid, name=None):
        with self.lock:
            m = self.d["members"].get(mid)
            if m is None:
                if len(self.d["members"]) >= MEMBERS_MAX:
                    raise ValueError("This gateway is full, please try again later")
                m = self.d["members"][mid] = {"name": clean_name(name) or "web", "since": int(time.time())}
            elif name is not None and clean_name(name):
                m["name"] = clean_name(name)
            m["seen"] = int(time.time())
            return m

    def public(self):
        t = time.time()
        with self.lock:
            act = [(m.get("seen", 0), k, m) for k, m in self.d["members"].items() if t - m.get("seen", 0) < ACTIVE_S]
        act.sort(reverse=True)
        return [{"id": k, "name": m["name"]} for _, k, m in act[:OFFER_MEMBERS]]

    def add_chat(self, mid, entry):
        with self.lock:
            lst = self.d["chat"].setdefault(mid, [])
            lst.append(entry)
            del lst[:-INBOX_MAX]
        self.save()

    def chat(self, mid):
        with self.lock:
            return list(self.d["chat"].get(mid, []))


class WebGate(Node):
    def __init__(self, config_path):
        super().__init__(config_path)
        self.web = WebMembers(os.path.join(self.data_dir, "web-members.json"))
        self.web_outbox = []     # (member id, chat entry) without a route yet, retried every 10 s
        self.seen_sigs = {}      # signature -> time (each signed call counts once)
        self.rate = {}           # key -> [minute, count]
        self.web_waiting = {}    # receipt id -> {mid, q, asked}: receipts to web users listed but not final yet (A1, task 3812)

    # ---------- the node side ----------
    def _offer_extra(self):
        web = getattr(self, "web", None)
        return {"members": web.public()} if web else {}

    def _for_member(self, a):
        mid = a["to"]
        m = self.web.get(mid)
        if not m:
            raise ValueError("Unknown recipient")
        if a.get("kind") == "message":
            self.web.add_chat(mid, {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()), "direction": "in",
                                    "peer": clean_name(a.get("from_name")) or "unknown", "peer_id": a.get("from"),
                                    "text": str(a.get("text", ""))[:2000], "state": "received"})
            return ({"head": {"delivered": True}, "content": b""},
                    f"Message for web user {m['name']} kept at the gateway")
        if a.get("kind") == "payment":
            q = a.get("receipt") or {}
            if q.get("to") != mid:
                raise ValueError("Receipt is not addressed to this web user")
            head = self._take_receipt(q, a.get("cert") if isinstance(a.get("cert"), dict) else None, peer="BYTE network")
            return {"head": head, "content": b""}, f"Receipt for web user {m['name']}: {head.get('text')}"
        raise ValueError("A web user only takes messages and receipts")

    # ---------- receipts to web users: the ledger's rules, not the gossip rule (security audit 6373, A1; task 3812) ----------
    # Until 0.129 a receipt for a web user was booked «accepted» by absorb_list alone (covered by the payer's incoming,
    # unconfirmed money included, no certificate, no online check) and the web wallet showed balance(): two gateways,
    # the same number, two web users, both «received» and both spendable on. Now a receipt to a web user is listed by
    # the gossip rule (absorb_list) and becomes FINAL only as the node's own payments do (Ledger.accept): with confirmers
    # by their certificate (collected here, asked again every WEB_REASK_S), without confirmers by the online check; until
    # then it is an offline payment («not confirmed yet»), not in the figure the web wallet may spend (available).
    # Ledger.accept itself takes receipts addressed to the node's account only, so the rule is applied here with the
    # ledger's own pieces (_cert_for, _keep_cert, _make_final, complete); a `Ledger.accept_for(account, …)` would make
    # this a one-liner (ledger agent).
    def _take_receipt(self, q, cert=None, peer=None, peer_id=None):
        if not self.ledger:
            raise ValueError("no balance ledger")
        led = self.ledger
        try:
            led._check_format(q)
            if not isinstance(q.get("counter"), int) or q["counter"] < 0 or len(str(q.get("to", ""))) != 64:
                raise Rejected("format", "Invalid receipt")
            rid = receipt_id(q)
        except (Rejected, KeyError, TypeError) as e:
            return {"accepted": False, "text": str(e)}
        with led.lock:
            old = led.redeemed.get(rid)
            if old is not None and old.get("sig") != q.get("sig"):
                return {"accepted": False, "text": "Duplicate number"}
            if rid in led.final_ids:
                return {"accepted": True, "text": "accepted", "state": balance.SECURE, "fingerprint": fingerprint(q)}
        if old is None:
            if led.absorb_list([q]).get("new") != 1:   # format, signature, network, number once, covered by the list
                return {"accepted": False, "text": "Duplicate number or balance too low"}
            self.save_ledger()
            self._spread([q])
        head = self._member_final(q, cert)
        state = "received" if head.get("accepted") else "offline"
        self.web.add_chat(q["to"], {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()), "direction": "in",
                                    "peer": peer or "BYTE network", "peer_id": peer_id, "kind": "received", "amount": q["amount"],
                                    "rid": rid, "text": f"Received {units.fmt(q['amount'])} BYTE"
                                    + ("" if state == "received" else " (offline payment, not confirmed yet)"), "state": state})
        return head

    def _member_final(self, q, cert=None):
        """Finality of a listed receipt to a web user by the ledger's rules (see above). Returns the head for the payer:
        accepted + SECURE, or not accepted + reason «offline» + OFFLINE (the payer's node shows it as such and asks later)."""
        led, rid = self.ledger, receipt_id(q)
        chip = isinstance(q.get("chip"), dict) and q["from"] in led.bound
        cert_ok = isinstance(cert, dict) and led._cert_for(cert, q)
        if led.committee_active() and not cert_ok and not chip:
            got = self.collect_cert(q)   # the confirmers' votes (CERT_WAIT_S); kept in led.certs when they agree
            cert_ok = isinstance(got, dict) and led._cert_for(got, q)
            cert = got if cert_ok else cert
        with led.lock:
            if rid in led.final_ids:
                final = True
            elif cert_ok:
                led._keep_cert(cert)
                led._make_final(q)
                final = True
            elif chip:
                final = bool(led.complete(q)) and self.online   # history complete and covered (absorb_list), checked online
                if final:
                    led._make_final(q)
            elif led.committee_active() or not self.online:
                final = False
            else:
                led._make_final(q)   # listed, covered, online: the online check makes it secure (as Ledger.accept)
                final = True
            if not final:
                if len(self.web_waiting) < WEB_WAITING_MAX:
                    self.web_waiting.setdefault(rid, {"mid": q["to"], "q": dict(q), "asked": time.time()})
            else:
                self.web_waiting.pop(rid, None)
        self.save_ledger()
        info = led.cert_info(rid) if final else None
        name = (self.web.get(q["to"]) or {}).get("name", "?")
        if final:
            self.event("received", f"Payment for web user {name}: {units.fmt(q['amount'])} "
                       + (f"secure (certificate of {info['votes']} confirmers)" if info else "secure (checked online)"),
                       amount=q["amount"], state=balance.SECURE, rid=rid, account=q["from"], **({"cert": info["votes"]} if info else {}))
            return {"accepted": True, "text": "accepted", "state": balance.SECURE, "fingerprint": fingerprint(q),
                    **({"cert": info["votes"]} if info else {})}
        why = "the confirmers' certificate is missing" if led.committee_active() else "no online check here"
        self.event("pending", f"Offline payment for web user {name}: {units.fmt(q['amount'])} is not confirmed yet ({why}), "
                              "it does not count as available balance",
                   amount=q["amount"], state=balance.OFFLINE, rid=rid, account=q["from"])
        return {"accepted": False, "reason": "offline", "text": f"offline payment: {why}", "state": balance.OFFLINE,
                "fingerprint": fingerprint(q)}

    def _web_waiting_tick(self):
        """Receipts to web users that wait for finality: final when their certificate arrived meanwhile (gossip) or the
        online check is possible now; one of them is asked for again per tick (WEB_REASK_S); one the ledger replaced goes."""
        led = self.ledger
        if not led:
            return
        t = time.time()
        with led.lock:
            items = list(self.web_waiting.items())
        for rid, w in items:
            q = w["q"]
            held = led.redeemed.get(rid)
            if held is None or held.get("sig") != q.get("sig"):
                with led.lock:
                    self.web_waiting.pop(rid, None)
                continue
            cert = led.certs.get(rid)
            if cert is None and (led.committee_active() or not self.online):
                if t - w["asked"] < WEB_REASK_S:
                    continue
                w["asked"] = t
            head = self._member_final(q, cert)
            if head.get("accepted"):
                with self.web.lock:
                    for c in self.web.d["chat"].get(q["to"], []):
                        if c.get("rid") == rid and c.get("state") == "offline":
                            c["state"], c["text"] = "received", f"Received {units.fmt(q['amount'])} BYTE"
                self.web.save()
                break   # one certificate collection per tick: the loop never stalls the outbox

    def member_pending(self, mid) -> int:
        """What a web user was paid that is not confirmed yet (listed, not final): shown apart, never spendable."""
        if not self.ledger:
            return 0
        return max(0, self.ledger.balance(mid) - self.ledger.available(mid))

    def _tick_web(self):
        while self.running:
            time.sleep(10)
            for mid, e in list(self.web_outbox):
                self._deliver(mid, e)
            try:
                self._web_waiting_tick()
            except Exception as e:   # noqa: BLE001
                self.event("error", f"waiting web receipts: {e}")

    def start(self):
        super().start()
        threading.Thread(target=self._tick_web, daemon=True).start()

    # ---------- what the browser sees ----------
    def recipients(self, mid):
        out = []
        for kid, a in list(self.topo.items()):
            if kid != self.signing_key.id and a.get("account"):
                out.append({"id": kid, "account": a["account"], "name": a["name"], "kind": "device"})
            for m in a.get("members") or []:
                if kid != self.signing_key.id and isinstance(m, dict) and HEX64.fullmatch(str(m.get("id", ""))) and m["id"] != mid:
                    out.append({"id": m["id"], "account": m["id"], "name": clean_name(m.get("name")) or "web", "kind": "web"})
        for m in self.web.public():
            if m["id"] != mid:
                out.append({"id": m["id"], "account": m["id"], "name": m["name"], "kind": "web"})
        for r in out:
            r["adr"], r["check"] = address.text(address.derive(r["id"])), address.check_chars(r["id"])
        return sorted(out, key=lambda r: (r["kind"] != "device", r["name"].lower()))

    def info(self):
        with self.lock:
            links = [{"name": l.peer["name"], "kind": l.kind, "rtt_ms": l.rtt_ms} for l in self.links.values() if l.open]
        g = self.ledger.g if self.ledger else None
        return {"testnet": not (g and g.get("kind") == "fair" and not g.get("dev")), "mainnet": bool(g and g.get("kind") == "fair" and not g.get("dev")),
                "network": self.ledger.network if self.ledger else None,
                "network_name": self.ledger.g.get("name") if self.ledger else None,
                "gateway": self.name, "online": bool(self.links), "links": links,
                "nodes": len([k for k in self.topo if k != self.signing_key.id]),
                "web_users": len(self.web.public()), "welcome": int(self.cfg.get("welcome", 0)),
                "version": update.APP_VERSION_NAME}

    def member_state(self, mid):
        m = self.web.get(mid) or {}
        w = self.wallet_info(mid)
        # `balance` is what the web user may spend: its SECURE money (Ledger.available: final receipts minus spent, as the
        # app shows for the node's own account); `pending` what arrived unconfirmed, `total` the list figure (A1, task 3812)
        avail = self.ledger.available(mid) if self.ledger else 0
        return {"me": {"id": mid, "name": m.get("name"), "adr": address.text(address.derive(mid)),
                       "check": address.check_chars(mid)},
                "balance": avail, "pending": max(0, w["balance"] - avail), "total": w["balance"], "counter": w["counter"],
                "recipients": self.recipients(mid), "chat": self.web.chat(mid)[-100:], "gateway": self.info()}

    def hello(self, mid, name, ip):
        new = self.web.get(mid) is None
        m = self.web.touch(mid, name)
        self.web.save()
        welcome = units.to_units(self.cfg.get("welcome", 0))   # config in BYTE, the ledger in units (14.12.)
        if new and welcome > 0 and self.ledger:
            day = time.strftime("%Y-%m-%d")
            per_ip = self.web.d["welcome"].setdefault(day, {})
            for d in [d for d in self.web.d["welcome"] if d != day]:
                del self.web.d["welcome"][d]
            if per_ip.get(ip, 0) < WELCOME_PER_IP_DAY and self.ledger.balance() >= welcome:
                try:
                    q = self.ledger.pay(mid, welcome, "welcome")
                    self.save_ledger()
                    self._spread([q])
                    per_ip[ip] = per_ip.get(ip, 0) + 1
                    self.web.save()
                    self.web.add_chat(mid, {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()),
                                            "direction": "in", "peer": "Welcome (gift of this gateway)", "peer_id": None,
                                            "kind": "received", "amount": welcome, "text": f"Received {units.fmt(welcome)} BYTE",
                                            "state": "received"})
                    self.event("gift_out", f"Welcome gift for new web user {m['name']}: {units.fmt(welcome)}", amount=welcome)
                except Exception as e:   # noqa: BLE001
                    self.event("error", f"welcome for {m['name']} failed: {e}")
        self._send_offer()
        return self.member_state(mid)

    def member_send(self, mid, q):
        if not isinstance(q, dict) or q.get("from") != mid:
            raise ValueError("The receipt must be signed by this web user")
        if not HEX64.fullmatch(str(q.get("to", ""))):
            raise ValueError("Unknown recipient")
        avail = self.ledger.available(mid) if self.ledger else 0
        if not isinstance(q.get("amount"), int) or q["amount"] > avail:
            # the web wallet spends its secure money only, like the node's own `pay` (A1, task 3812): a receipt that is
            # listed but not confirmed (offline payment) is shown as pending and cannot be passed on
            return {"accepted": False, "text": f"Balance is not enough: {units.fmt(avail)} BYTE available "
                                              "(unconfirmed payments do not count yet)", "balance": avail}
        r = self.wallet_submit(q)
        if r.get("accepted"):
            name = next((x["name"] for x in self.recipients(mid) if x["account"] == q["to"]), q["to"][:8])
            self.web.add_chat(mid, {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()), "direction": "out",
                                    "peer": name, "peer_id": q["to"], "kind": "sent", "amount": q["amount"],
                                    "text": f"Sent {units.fmt(q['amount'])} BYTE", "state": "accepted",
                                    "receipt": fingerprint(q)})
            local = self.web.get(q["to"])
            if local:   # a web user of this gateway: its receipt is final by the same rules as one from the network
                me = self.web.get(mid) or {}
                self._take_receipt(q, peer=me.get("name") or "web", peer_id=mid)
        return dict(r, balance=self.ledger.available(mid) if self.ledger else 0)

    def member_chat(self, mid, to, text):
        text = str(text or "").strip()[:2000]
        if not text:
            raise ValueError("Empty message")
        r = next((x for x in self.recipients(mid) if x["id"] == to), None)
        if r is None:
            raise ValueError("Unknown recipient")
        e = {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()), "direction": "out", "peer": r["name"],
             "peer_id": to, "text": text, "state": "in_transit"}
        self.web.add_chat(mid, e)
        return self._deliver(mid, e)

    def _deliver(self, mid, e):
        me = self.web.get(mid) or {}
        to = e["peer_id"]
        local = self.web.get(to)
        if local:
            self.web.add_chat(to, {"seq": random_bytes(4).hex(), "time": now(), "t": int(time.time()), "direction": "in",
                                   "peer": me.get("name") or "web", "peer_id": mid, "text": e["text"], "state": "received"})
            return self._chat_state(mid, e, "delivered", [self.name])
        via = None if to in self.topo else self.member_host(to)[0]
        dest = via or to
        r = self.routes_for("send", {"type": "payment", "node": dest}, 2500)
        if not r["chosen"]:
            if (mid, e) not in self.web_outbox:
                self.web_outbox.append((mid, e))
            return self._chat_state(mid, e, "outbox", None, r.get("note"))
        req = {"kind": "message", "text": e["text"], "from": mid, "from_name": (me.get("name") or "web") + " · web"}
        if via:
            req["to"] = to
        try:
            header, _, stat = self.request(r["chosen"]["hops"], 0, req, 2000, store=True)
        except Exception as ex:   # noqa: BLE001
            if (mid, e) not in self.web_outbox:
                self.web_outbox.append((mid, e))
            return self._chat_state(mid, e, "outbox", None, str(ex))
        state = f"stored at {header['stored']}" if header.get("stored") else "delivered"
        self.event("chat", f"Web user {me.get('name')} to {e['peer']} via {ARROW.join(stat['route'])}: {state}")
        return self._chat_state(mid, e, state, stat["route"])

    def _chat_state(self, mid, e, state, route, note=None):
        with self.web.lock:
            for c in self.web.d["chat"].get(mid, []):
                if c["seq"] == e["seq"]:
                    c["state"], c["route"] = state, route
            e["state"] = state
        if state != "outbox" and (mid, e) in self.web_outbox:
            self.web_outbox.remove((mid, e))
        self.web.save()
        return {"state": state, "route": route, "note": note}

    # ---------- signed calls ----------
    def check_call(self, path, body, mid, sig, ip):
        if not HEX64.fullmatch(mid or "") or not re.fullmatch(r"[0-9a-f]{128}", sig or ""):
            raise PermissionError("Signature missing")
        if not verify(mid, b"BYTE-web|" + path.encode() + b"|" + body, sig):
            raise PermissionError("Signature invalid")
        d = json.loads(body or b"{}")
        t = d.get("t")
        if not isinstance(t, (int, float)) or abs(time.time() * 1000 - t) > WINDOW_S * 1000:
            raise PermissionError("Clock of this device is off, or the call is old")
        tn = time.time()
        with self.lock:
            for s in [s for s, ts in self.seen_sigs.items() if tn - ts > WINDOW_S * 2]:
                del self.seen_sigs[s]
            if sig in self.seen_sigs:
                raise PermissionError("Call already used")
            self.seen_sigs[sig] = tn
        self.limit(mid)
        if path != "/api/hello" and self.web.get(mid) is None:
            raise PermissionError("Unknown web user: open the app again")
        if self.web.get(mid):
            self.web.touch(mid)
        return d

    def limit(self, key):
        minute = int(time.time() // 60)
        with self.lock:
            r = self.rate.get(key)
            if not r or r[0] != minute:
                if len(self.rate) > 20000:
                    self.rate.clear()
                r = self.rate[key] = [minute, 0]
            r[1] += 1
            if r[1] > RATE_PER_MIN:
                raise PermissionError("Too many calls, please wait a minute")


def web_server(k: WebGate):
    class H(BaseHTTPRequestHandler):
        server_version = "BYTE"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _ip(self):
            # the welcome gift and the per-IP limits are keyed by this: X-Forwarded-For is any caller's word unless a proxy
            # the owner trusts (config `trust_proxy`) sets it (task dc24: four hellos with four made-up headers from one
            # address took four gifts)
            if k.cfg.get("trust_proxy") and self.headers.get("X-Forwarded-For"):
                return self.headers["X-Forwarded-For"].split(",")[0].strip()
            return self.client_address[0]

        def _json(self, obj, code=200):
            b = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            path = self.path.split("?")[0]
            try:
                k.limit("ip:" + self._ip())
            except PermissionError as e:
                return self._json({"error": str(e)}, 429)
            if path == "/api/info":
                return self._json(k.info())
            root = k.cfg.get("web_root")   # only for local tests; live, the web server serves byte-app/web itself
            if root and not path.startswith("/api/"):
                f = os.path.realpath(os.path.join(root, path.lstrip("/") or "index.html"))
                if f.startswith(os.path.realpath(root)) and os.path.isfile(f):
                    b = open(f, "rb").read()
                    self.send_response(200)
                    self.send_header("Content-Type", {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
                                                      ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json",
                                                      ".ttf": "font/ttf"}.get(os.path.splitext(f)[1], "application/octet-stream"))
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                    return
            self._json({"error": "unknown"}, 404)

        def do_POST(self):
            path = self.path.split("?")[0]
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > BODY_MAX:
                return self._json({"error": "Too large"}, 413)
            body = self.rfile.read(n)
            try:
                k.limit("ip:" + self._ip())
                mid = (self.headers.get("X-Byte-Id") or "").lower()
                d = k.check_call(path, body, mid, (self.headers.get("X-Byte-Sig") or "").lower(), self._ip())
            except PermissionError as e:
                return self._json({"error": str(e)}, 429 if "many" in str(e) else 403)
            except ValueError:
                return self._json({"error": "Invalid data"}, 400)
            try:
                if path == "/api/hello":
                    return self._json(k.hello(mid, d.get("name"), self._ip()))
                if path == "/api/state":
                    return self._json(k.member_state(mid))
                if path == "/api/send":
                    return self._json(k.member_send(mid, d.get("receipt")))
                if path == "/api/chat":
                    return self._json(k.member_chat(mid, str(d.get("to", "")), d.get("text")))
            except Exception as e:   # noqa: BLE001
                return self._json({"error": str(e)[:300]}, 400)
            self._json({"error": "unknown"}, 404)

    class Server(ThreadingHTTPServer):
        allow_reuse_address = os.name != "nt"

    s = Server((k.cfg.get("web_host", "127.0.0.1"), int(k.cfg.get("web_port", 8490))), H)
    s.daemon_threads = True
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    k = WebGate(a.config)
    k.online = True
    k.start()
    threading.Thread(target=app_server(k).serve_forever, daemon=True).start()
    s = web_server(k)
    k.event("start", f"Web gateway {k.name} is running, web calls on {s.server_address[0]}:{s.server_address[1]}")
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
    k.save_ledger()
    sys.exit(0)


if __name__ == "__main__":
    main()
