"""Apps on the core: one token and its own rights per app (byte-core API v1, docs/CORE-API.md).

Why: until 0.91 every user interface on a device shared the node's ONE token (the owner's page and the BYTE app). Plan
16.12.2026 (byte docs/CORE-SPLIT-PLAN.md, owner 17:29 «Core Wallet and our proposal for an app on top, anyone can
do it differently, but access the same Core»): a foreign app must be able to use the core without the owner's token
and without being able to empty the balance. Pattern of mesh/programs/rights.py (pay per_day/per_call), nothing is granted
by itself.

Pairing (the app never sees the owner's token):
  1. app  -> POST /api/apps/pair {name, rights, secret}   (no token)   -> {id, state: "pending"}
  2. owner (the node's page or the wallet, main token): GET /api/apps shows it, POST /api/apps/approve {id} (or /decline)
  3. app  -> POST /api/apps/pair {id, secret}            (no token)   -> {token, id, rights}   once; then it signs every
     request like the owner's apps (mesh/appauth.py) and names itself with the header X-Byte-App: <id>.
The owner can lower rights or revoke the app any time (POST /api/apps/revoke {id}); the token dies with it.

Rights (every field has a default; the owner sees the asked rights before approving):
  read      True   the core's state: /api/status, /api/info, /api/address, /api/receipts, /api/events, /api/kinds, …
  pay       {"on": False, "per_day": 0, "per_call": 0}   send BYTE from the owner's balance (/api/pay) and pay for
                                                          /api/send messages, in units (mesh/units.py: 10^8 per BYTE in a units:8 network, 100 before)
  send      False  /api/send: an onion message of an own kind to another device (costs the price of the way, see pay)
  kinds     []     the message kinds this app takes from the network (the node hands them to it as events `app_message`)
  settings  False  change the node's settings (/api/settings, /api/exit, /api/stake, /api/nearby/*, /api/privacy, …)
  services  False  the service API (chat, contacts, browser, search, shares, files, programs, live, names, calls, …): it
                   belongs to the reference app and may change without a version step (docs/CORE-API.md)
Paths not in the core list are the service API. The owner's own token keeps every right (it is the device's owner).
"""
import json
import os
import re
import secrets
import threading
import time

from . import appauth, units
from .keystore import write_private   # apps.json holds every app's token: owner-readable only (task dc24)

STORE = "apps.json"
KIND_PREFIX = "app:"            # onion request kind of an app message: "app:<kind>" (plain "app" = a hosted program)
PENDING_MAX = 8                 # open pairing requests at once (a listener on 127.0.0.1 must not fill the disk)
PENDING_TTL = 600               # seconds a pairing request waits for the owner
NAME_MAX = 40
KIND_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
BODY_MAX = 4096                 # bytes of JSON an app message carries (docs/CORE-API.md)


@units.on_change
def _rescale():
    """The ceiling is 10^12 BYTE under both unit rules (units.apply, task 44bc)."""
    global CEILING_UNITS
    CEILING_UNITS = 10 ** 12 * units.UNITS_PER_BYTE   # never more per call or day than this, whatever is asked (10^12 BYTE)



DEFAULT_RIGHTS = {"read": True, "pay": {"on": False, "per_day": 0, "per_call": 0}, "send": False, "kinds": [],
                  "settings": False, "services": False}

# The core API (byte-core v1, frozen as a promise to foreign apps). Exact paths or prefixes ending in "/".
CORE_READ = (
    "/api/status", "/api/info", "/api/measurements", "/api/events", "/api/receipts", "/api/kinds", "/api/apps/me",
    "/api/address", "/api/resolve", "/api/suggestions", "/api/identity",
    "/api/nearby", "/api/bluetooth", "/api/wifi/scan", "/api/hotspot", "/api/phone",
    "/api/routes", "/api/privacy", "/api/explorer", "/api/wallet/balance", "/api/place", "/api/genesis", "/api/update",
)
CORE_SETTINGS = (
    "/api/settings", "/api/exit", "/api/privacy", "/api/place/sign",
    "/api/nearby/", "/api/bluetooth/", "/api/wifi/", "/api/hotspot/", "/api/sms/", "/api/stick", "/api/stick/",
)
CORE_PAY = ("/api/pay", "/api/pay_check")
CORE_SEND = ("/api/send",)
# Only the owner's own interface: pairing decisions, UI demo, a new genesis, and everything that hands the device or the
# balance to somebody else: the group of own devices (an invitation = a new member without a tap), what the device follows
# and installs as an update, locking the balance as stake, the identity card, the attestation record, raw receipts
# (wallet audit 22.12.2026, task eedf: an app with the right «settings» could add its maker's device to the owner's group)
OWNER_ONLY = ("/api/apps", "/api/apps/", "/api/demo", "/api/genesis", "/api/own", "/api/own/", "/api/update/", "/api/stake",
              "/api/identity/", "/api/wallet/", "/api/place", "/api/account/",   # account words/restore: the key itself (task 4616)
              # the node's inside, for the owner's diagnosis only: every thread with its frames (threads), the stall
              # watch with its last thread dump (stall, commented «owner only» since 7f64 but a «services» app read it
              # until 0.196, run 27); the owner starts the ledger over from the network's certificates (resync)
              "/api/debug/", "/api/resync",
              # carrier SMS cost real money: the owner confirms the cost, sets the numbers and sends (security audit 6373;
              # before: right «settings», the rest of /api/sms/ stays settings)
              "/api/sms/confirm", "/api/sms/number", "/api/sms/send",
              # profile fields: private values, and «Show for X BYTE» pays from the balance (task 2b3b W3)
              "/api/profile_fields", "/api/profile_fields/",
              # BYTE files (mesh/offline.py): a payment file spends the balance, a message file speaks for the owner
              "/api/offline/")
# Service paths that move BYTE or hand a name to somebody else: owner only for now, whatever right an app holds (the
# reference app is the owner's; no foreign app exists yet). With «services» alone an app could buy names from the balance
# outside its pay budget or give the owner's names away (API audit 25.12.2026, task dc24).
OWNER_SERVICE = ("/api/names/claim", "/api/names/renew", "/api/names/transfer",
                 # seller mode (task 6d91): the switch, a payment request and a rating are signed with the owner's
                 # account key, so only the owner's interface may do them; preview and lookup are reads
                 "/api/seller", "/api/seller/request", "/api/seller/rate",
                 # security audit 6373 (26.12.2026): submitting a site to a search engine pays its size to the engine's
                 # account, a contact request pays the fee the other side asks: both moved BYTE with «services» alone
                 "/api/search/submit", "/api/contacts/request", "/api/contacts/retry",
                 # visitors get paid (task 2b3b): the budget and the amount per visit are paid from the owner's balance to
                 # every visiting device; an app with «services» set them until run 27 (check and claim stay services)
                 "/api/visitpay/set")
# Services that spend the balance at a price the OTHER side sets, known only after the call: a site's visitor price
# (site/file and the browser's site and exit targets), a search engine's price, a live channel's price, and a hosted
# program that may be given a pay right of its own. Until 0.196 «services» alone opened them (run 27, 1.1.2027: a paired
# test app without «pay» passed the gate of every one at the PC node), so a foreign app paid a host of its maker's choice
# outside any pay budget. Now: «services» AND «pay» without a limit, because a limited budget cannot be reserved for a
# price that is not known before (an app with a limit keeps /api/pay, where the amount is known).
PAID_SERVICE = ("/api/site/file", "/api/browser", "/api/search/query", "/api/live/watch", "/api/live/media",
                "/api/live/pull", "/api/programs/install", "/api/programs/grants")
# Reads asked with a POST (the body carries the question, nothing changes): right «read», as the table promises
MUTATING_GET = ("/api/sms/out",)   # a GET that changes state (takes the SMS frames out of the queue): right «settings»
READ_POST = ("/api/resolve", "/api/suggestions", "/api/routes", "/api/seller/preview", "/api/seller/lookup")


def _int(v, default=0):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(0, min(CEILING_UNITS, v))


def clean_rights(r) -> dict:
    """What an app asked, bounded; unknown fields dropped, every field present afterwards."""
    r = r if isinstance(r, dict) else {}
    pay = r.get("pay") if isinstance(r.get("pay"), dict) else {}
    kinds = []
    for k in r.get("kinds") if isinstance(r.get("kinds"), (list, tuple)) else []:
        k = str(k).strip().lower()
        if KIND_RE.match(k) and k not in kinds:
            kinds.append(k)
        if len(kinds) >= 16:
            break
    out = {"read": bool(r.get("read", True)),
           "pay": {"on": bool(pay.get("on")), "per_day": _int(pay.get("per_day")), "per_call": _int(pay.get("per_call"))},
           "send": bool(r.get("send")), "kinds": kinds, "settings": bool(r.get("settings")),
           "services": bool(r.get("services"))}
    if not out["pay"]["on"]:
        out["pay"]["per_day"] = out["pay"]["per_call"] = 0
    return out


def _starts(path, prefixes):
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def group_of(path: str, method: str = "GET") -> str:
    """owner | pay | paid | send | settings | read | service: which right a path needs. Reading (GET) an exact read path is
    reading, also for /api/update or /api/place whose sub paths belong to the owner; a POST on a read path changes
    state (the hotspot, …) and counts as settings."""
    path = path.split("?", 1)[0]
    method = (method or "GET").upper()
    if path == "/api/apps/me":   # an app may always ask what it is and may
        return "read"
    if path in MUTATING_GET:
        return "settings"
    if method in ("GET", "HEAD") and path in CORE_READ or path in READ_POST:
        return "read"
    if _starts(path, OWNER_ONLY) or path in OWNER_SERVICE:
        return "owner"
    if path in PAID_SERVICE:
        return "paid"
    if path in CORE_PAY:
        return "pay"
    if path in CORE_SEND:
        return "send"
    if _starts(path, CORE_SETTINGS):
        return "settings"
    if _starts(path, CORE_READ):
        return "read" if method in ("GET", "HEAD") else "settings"
    return "service"


def allowed(rights: dict, method: str, path: str):
    """(ok, why) for an app with these rights. The owner's token never comes here."""
    method = (method or "GET").upper()
    g = group_of(path, method)
    if g == "owner":
        return False, "only the owner's own interface may do this"
    if g == "pay":
        return (True, "") if rights["pay"]["on"] else (False, "this app may not send BYTE (right «pay» not granted)")
    if g == "paid":
        if not rights["services"]:
            return False, "service API: not part of the core API this app was granted"
        pay = rights["pay"]
        if not pay["on"]:
            return False, "this service spends BYTE at the other side's price: the app needs the right «pay» as well"
        if pay["per_call"] or pay["per_day"]:
            return False, "this service spends BYTE at a price known only afterwards: not within a limited pay budget"
        return True, ""
    if g == "send":
        return (True, "") if rights["send"] else (False, "this app may not send messages (right «send» not granted)")
    if g == "settings":
        if method in ("GET", "HEAD") and path.split("?", 1)[0] not in MUTATING_GET:
            return (True, "") if rights["read"] else (False, "this app may not read the core's state")
        return (True, "") if rights["settings"] else (False, "this app may not change settings (right «settings» not granted)")
    if g == "read":
        return (True, "") if rights["read"] else (False, "this app may not read the core's state")
    return (True, "") if rights["services"] else (False, "service API: not part of the core API this app was granted")


def check_body(body):
    """An app message body: JSON of at most BODY_MAX bytes. Returns the body or raises ValueError."""
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    if len(raw) > BODY_MAX:
        raise ValueError(f"message body of {len(raw)} B is larger than {BODY_MAX} B")
    return body


def check_kind(kind) -> str:
    k = str(kind or "").strip().lower()
    if not KIND_RE.match(k):
        raise ValueError("kind: letters, digits, . _ - (1-32), e.g. «poll» or «shop.order»")
    return k


class Apps:
    """The apps of one node: pending pairings, approved apps with token and rights, today's spending."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.apps = {}        # id -> {id, name, rights, token, since, collected, last}
        self.pending = {}     # id -> {id, name, rights, secret_hash, t}
        self._checkers = {}
        self._load()

    # ---- storage ----
    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.apps = {a["id"]: a for a in d.get("apps", []) if isinstance(a, dict) and a.get("id") and a.get("token")}
        except (OSError, ValueError, KeyError, TypeError):
            self.apps = {}

    def _save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        write_private(self.path, json.dumps({"apps": list(self.apps.values())}, ensure_ascii=False, indent=1))

    # ---- pairing ----
    def pair_request(self, name, rights, secret) -> dict:
        """Step 1 (no token): the app asks. `secret`: 16+ characters the app made up; only its holder gets the token."""
        name = re.sub(r"\s+", " ", str(name or "")).strip()[:NAME_MAX]
        if not name:
            raise ValueError("name missing")
        if not isinstance(secret, str) or len(secret) < 16:
            raise ValueError("secret: at least 16 characters the app made up")
        now = time.time()
        with self.lock:
            for pid in [p for p, v in self.pending.items() if now - v["t"] > PENDING_TTL]:
                del self.pending[pid]
            if len(self.pending) >= PENDING_MAX:
                raise ValueError("too many open pairing requests: the owner has to answer them first")
            pid = secrets.token_hex(6)
            self.pending[pid] = {"id": pid, "name": name, "rights": clean_rights(rights),
                                 "secret_hash": appauth.body_hash(secret.encode()), "t": now, "state": "pending"}
        return {"id": pid, "state": "pending", "name": name, "rights": self.pending[pid]["rights"]}

    def collect(self, pid, secret) -> dict:
        """Step 3 (no token): the app fetches its token once, with the secret of step 1."""
        with self.lock:
            p = self.pending.get(pid)
            a = self.apps.get(pid)
            if p is not None and time.time() - p["t"] > PENDING_TTL:   # the owner never answered in time: the app asks anew
                del self.pending[pid]                                  # (0.92 answered «pending» forever while view() hid it)
                p = None
            if p is None and a is None:
                raise ValueError("unknown or expired pairing request")
            want = (p or a).get("secret_hash")
            if not isinstance(secret, str) or not appauth.same(appauth.body_hash(secret.encode()), want or ""):
                raise ValueError("secret does not match")
            if p is not None:
                return {"id": pid, "state": p["state"], "name": p["name"], "rights": p["rights"]}
            if a.get("collected"):
                return {"id": pid, "state": "collected", "name": a["name"], "rights": a["rights"]}
            a["collected"] = time.time()   # the secret's hash stays, so a later ask with it learns «collected», not an error
            self._save()
            return {"id": pid, "state": "approved", "token": a["token"], "name": a["name"], "rights": a["rights"]}

    def approve(self, pid, rights=None) -> dict:
        """Step 2 (owner): grants the asked rights, or lower ones given here."""
        with self.lock:
            p = self.pending.pop(pid, None)
            if p is None:
                raise ValueError("no such pairing request")
            r = clean_rights(rights) if rights is not None else p["rights"]
            self.apps[pid] = {"id": pid, "name": p["name"], "rights": r, "token": secrets.token_hex(32),
                              "secret_hash": p["secret_hash"], "since": time.time(), "collected": None,
                              "spent": {"day": "", "units": 0}}
            self._save()
        return self.view()

    def decline(self, pid) -> dict:
        with self.lock:
            p = self.pending.pop(pid, None)
            if p is None:
                raise ValueError("no such pairing request")
            # the app that asks later learns «declined» once, then the id is gone
            self.pending[pid] = dict(p, state="declined", t=time.time() - PENDING_TTL + 60)
        return self.view()

    def revoke(self, pid) -> dict:
        with self.lock:
            if self.apps.pop(pid, None) is None:
                raise ValueError("no such app")
            self._checkers.pop(pid, None)
            self._save()
        return self.view()

    def set_rights(self, pid, rights) -> dict:
        with self.lock:
            a = self.apps.get(pid)
            if a is None:
                raise ValueError("no such app")
            a["rights"] = clean_rights(rights)
            self._save()
        return self.view()

    # ---- use ----
    def get(self, pid):
        return self.apps.get(pid) if isinstance(pid, str) else None

    def checker(self, pid):
        """The request checker for this app's token (appauth.Checker), None for an unknown app."""
        a = self.get(pid)
        if a is None:
            return None
        c = self._checkers.get(pid)
        if c is None or c.token != a["token"]:
            c = self._checkers[pid] = appauth.Checker(a["token"])
        return c

    def touch(self, pid):
        a = self.get(pid)
        if a is not None:
            a["last"] = time.time()

    def pay_allowed(self, pid, units: int):
        """(ok, why) before an app spends `units`; counts today's spending (resets at the day's end, local time)."""
        a = self.get(pid)
        if a is None:
            return False, "unknown app"
        pay = a["rights"]["pay"]
        if not pay["on"]:
            return False, "this app may not send BYTE (right «pay» not granted)"
        units = max(0, int(units))
        if pay["per_call"] and units > pay["per_call"]:
            return False, f"this app may send at most {pay['per_call']} units at once"
        day = time.strftime("%Y-%m-%d")
        sp = a.setdefault("spent", {"day": day, "units": 0})
        if sp.get("day") != day:
            sp.update(day=day, units=0)
        if pay["per_day"] and sp["units"] + units > pay["per_day"]:
            return False, f"this app's daily limit of {pay['per_day']} units is used up ({sp['units']} spent today)"
        return True, ""

    def spend(self, pid, units: int):
        with self.lock:
            self._spend_locked(pid, units)

    def _spend_locked(self, pid, units: int):
        a = self.get(pid)
        if a is None or units == 0:
            return
        day = time.strftime("%Y-%m-%d")
        sp = a.setdefault("spent", {"day": day, "units": 0})
        if sp.get("day") != day:
            sp.update(day=day, units=0)
        sp["units"] = max(0, sp["units"] + int(units))
        self._save()

    def reserve(self, pid, units: int):
        """pay_allowed and spend in ONE step under the lock: two payments asked at the same time could both pass the
        daily check and together exceed it (wallet audit 22.12.2026, task eedf). Returns (ok, why)."""
        with self.lock:
            ok, why = self.pay_allowed(pid, units)
            if ok:
                self._spend_locked(pid, units)
            return ok, why

    def release(self, pid, units: int):
        """The payment did not happen: the amount goes back to today's budget."""
        with self.lock:
            self._spend_locked(pid, -max(0, int(units)))

    def takers(self, kind: str) -> list:
        """Ids of the apps that take messages of this kind."""
        return [a["id"] for a in self.apps.values() if kind in a["rights"].get("kinds", [])]

    def kinds(self) -> list:
        return sorted({k for a in self.apps.values() for k in a["rights"].get("kinds", [])})

    def view(self) -> dict:
        now = time.time()
        with self.lock:
            apps = [{"id": a["id"], "name": a["name"], "rights": a["rights"], "since": a.get("since"),
                     "collected": bool(a.get("collected")), "last": a.get("last"),
                     "spent_today": (a.get("spent") or {}).get("units", 0)
                     if (a.get("spent") or {}).get("day") == time.strftime("%Y-%m-%d") else 0}
                    for a in self.apps.values()]
            pend = [{"id": p["id"], "name": p["name"], "rights": p["rights"], "age_s": int(now - p["t"])}
                    for p in self.pending.values() if p["state"] == "pending" and now - p["t"] <= PENDING_TTL]
        return {"apps": apps, "pending": pend, "kinds": self.kinds()}

    def me(self, pid) -> dict:
        a = self.get(pid)
        return {"id": pid, "name": a["name"], "rights": a["rights"]} if a else {"id": None, "owner": True}
