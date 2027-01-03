"""Profile fields: sell your own data, or not (docs/PROFILE-FIELDS.md in the byte repo, task 2b3b W3).

One profile = a set of fields on the owner's device. Every field has one of four levels:

- private   the value never leaves this device (the factory setting of every field)
- contacts  confirmed contacts and own devices only, proven by the request signature of the onion (end to end)
- free      anyone who looks up the @name or address sees it
- paid      anyone sees the price first; the value comes after a signed payment to the owner (the normal receipt of
            `node.pay`, note «Profile view · <field> · <tag>»), checked here against the ledger before the value leaves;
            <tag> = the first 12 hex digits of SHA-256 of a secret only the viewer holds and sends with the fetch, so the
            viewer stays as hidden as with any payment (only its account, no device) and nobody else can use the receipt

A viewer that is no contact of the owner asks without its device id (hide_sender): the owner learns nothing about who
looked at the free fields, and for a paid one only the paying account, like for every payment.

Nothing of this is a network rule: no round, no mint, no consensus reads it. It is a service of the owner's device like a
hosted site or a live channel: fetched over the normal BYTE channel (pull only), answered only while the device is on.

Per field the owner also picks how precise it is (city instead of the street, age group instead of the date). Going
more public than before asks the consent text once (the app shows it, the node keeps time, text version, level and
precision). Someone under 16 cannot sell a field (GDPR art. 8). «Make everything private» drops every field at once.
The paying side keeps what it bought (a copy on its own device, as the consent text says); it can look at it again
without paying twice.
"""
import hashlib
import json
import os
import re
import threading
import time

from . import units

KINDS = ("profile",)          # onion request kind served here
WHO = ("private", "contacts", "free", "paid")
CONSENT_V = 1                 # version of the consent text (byte-app ui/pfields.js CONSENT); a new text asks again
MAX_TEXT = 120
MAX_PIC = 256 * 1024
SALES_KEEP = 500
BOUGHT_KEEP = 300
NOTE = "Profile view · "      # the note signed into the buyer's receipt: «Profile view · Birthday · 3fa9c21b0e44»

# id, label, value parts, precision steps (first = least precise), factory precision
FIELDS = (
    ("name", "Name", ("real",), ("nickname", "real"), "nickname"),
    ("picture", "Picture", (), ("picture",), "picture"),
    ("address", "Home address", ("country", "city", "street"), ("country", "city", "street"), "city"),
    ("company", "Work address", ("company", "city", "street"), ("city", "full"), "city"),
    ("birthday", "Birthday", ("date",), ("age_group", "age", "date"), "age_group"),
)
BY_ID = {f[0]: f for f in FIELDS}
PRECISION_WORDS = {"nickname": "Nickname only", "real": "Real name", "picture": "Your profile picture",
                   "country": "Country only", "city": "City", "street": "Full address", "full": "Full address",
                   "age_group": "Age group", "age": "Age", "date": "Full date"}
RISK = {"name": {"nickname": 0, "real": 2}, "picture": {"picture": 1}, "address": {"country": 0, "city": 1, "street": 3},
        "company": {"city": 1, "full": 2}, "birthday": {"age_group": 0, "age": 1, "date": 2}}   # points per public field
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
AGE_GROUPS = ((18, 24), (25, 34), (35, 44), (45, 54), (55, 64))


def clean_price(v) -> int:
    """Price in units (at least one receipt's minimum)."""
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise ValueError("The price must be a whole number of units")
    if p < units.MIN_RECEIPT:
        raise ValueError(f"The smallest price is {units.fmt(units.MIN_RECEIPT)} BYTE")
    if p > 10 ** 40:
        raise ValueError("That price is too large")
    return p


def default_price() -> int:
    return 100_000 * units.UNITS_PER_BYTE   # 100 kB, the same order as fetching a small page


def tag_of(secret) -> str:
    return hashlib.sha256(str(secret or "").encode()).hexdigest()[:12]


def age_of(date, today=None):
    """Whole years since «YYYY-MM-DD», None for no date."""
    if not date or not DATE.fullmatch(str(date)):
        return None
    y, m, d = (int(x) for x in str(date).split("-"))
    t = time.localtime(today if today is not None else time.time())
    return t.tm_year - y - ((t.tm_mon, t.tm_mday) < (m, d))


def age_group(age):
    if age is None:
        return None
    if age < 18:
        return "under 18"
    for lo, hi in AGE_GROUPS:
        if lo <= age <= hi:
            return f"{lo}-{hi}"
    return "65+"


class ProfileFields:
    """Lives in a mesh node: my fields (served to others) and what I fetched or bought of other profiles."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "profile_fields.json")
        self.lock = threading.RLock()
        self.fields = {}     # id -> {value: {...}, who, price, precision, consent: {t, v, who, precision}}
        self.sales = {}      # receipt id -> {t, field, amount, account, name}
        self.bought = {}     # "<device>/<field>" -> {t, value, amount, rid, name}
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.fields = {k: v for k, v in (d.get("fields") or {}).items() if k in BY_ID and isinstance(v, dict)}
            self.sales = d.get("sales") or {}
            self.bought = d.get("bought") or {}
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    def save(self):
        with self.lock:
            d = {"fields": self.fields, "sales": self.sales, "bought": self.bought}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    # ---- my fields -----------------------------------------------------------------------------------------------
    def _f(self, fid):
        f = self.fields.get(fid) or {}
        spec = BY_ID[fid]
        return {"value": dict(f.get("value") or {}), "who": f.get("who") if f.get("who") in WHO else "private",
                "price": int(f.get("price") or default_price()),
                "precision": f.get("precision") if f.get("precision") in spec[3] else spec[4],
                "consent": f.get("consent")}

    def _nickname(self):
        try:
            return self.node.contact_book.my_profile().get("name") or ""
        except Exception:   # noqa: BLE001
            return ""

    def _picture(self):
        try:
            return self.node.contact_book.my_profile().get("pic") or ""
        except Exception:   # noqa: BLE001
            return ""

    def _age(self):
        return age_of(self._f("birthday")["value"].get("date"))

    def shown(self, fid, f=None):
        """What others get for this field at its precision: text (or the picture as a data URL), «» when empty."""
        f = f or self._f(fid)
        v, p = f["value"], f["precision"]
        if fid == "name":
            return (v.get("real") or "") if p == "real" else self._nickname()
        if fid == "picture":
            return self._picture()
        if fid == "address":
            parts = {"country": ("country",), "city": ("city", "country"), "street": ("street", "city", "country")}[p]
            return ", ".join(v[k] for k in parts if v.get(k))
        if fid == "company":
            parts = ("company", "city") if p == "city" else ("company", "street", "city")
            return ", ".join(v[k] for k in parts if v.get(k))
        if fid == "birthday":
            a = age_of(v.get("date"))
            if a is None:
                return ""
            return age_group(a) if p == "age_group" else (f"{a} years" if p == "age" else v["date"])
        return ""

    def _rank(self, who):
        return WHO.index(who) if who in WHO else 0

    def set_field(self, d):
        """The app: `{field, who?, price?, precision?, value?, consent?}`. Going more public (or more precise while not
        private) than the consent held needs `consent: true` (the app showed the text); the node says so otherwise."""
        fid = str(d.get("field") or "")
        if fid not in BY_ID:
            raise ValueError("Unknown profile field")
        spec = BY_ID[fid]
        with self.lock:
            f = self._f(fid)
            if isinstance(d.get("value"), dict):
                val = {}
                for k in spec[2]:
                    t = re.sub(r"\s+", " ", str(d["value"].get(k) or "")).strip()[:MAX_TEXT]
                    if t:
                        val[k] = t
                if "date" in val and (not DATE.fullmatch(val["date"]) or age_of(val["date"]) is None
                                      or not 0 <= age_of(val["date"]) <= 130):
                    raise ValueError("Birthday: a date like 1990-05-17")
                f["value"] = val
            if "precision" in d:
                if d["precision"] not in spec[3]:
                    raise ValueError("Unknown precision for this field")
                f["precision"] = d["precision"]
            if "price" in d and d["price"] not in (None, ""):
                f["price"] = clean_price(d["price"])
            if "who" in d:
                if d["who"] not in WHO:
                    raise ValueError("Pick one of: private, contacts, free, paid")
                f["who"] = d["who"]
            if f["who"] in ("free", "paid"):
                a = age_of(f["value"].get("date")) if fid == "birthday" else self._age()
                if a is not None and a < 16:
                    raise ValueError("Under 16 nobody can share profile fields publicly")
            young = age_of(f["value"].get("date")) if fid == "birthday" else None
            if young is not None and young < 16 and any(
                    self._f(x)["who"] in ("free", "paid") for x in BY_ID if x != "birthday"):
                raise ValueError("Under 16 nobody can share profile fields publicly: set the public fields to "
                                 "«Only me» or «Contacts» first")
            c = f.get("consent") or {}
            needs = f["who"] != "private" and (
                c.get("v") != CONSENT_V or self._rank(c.get("who")) < self._rank(f["who"])
                or spec[3].index(f["precision"]) > (spec[3].index(c["precision"]) if c.get("precision") in spec[3] else -1))
            if needs:
                if not d.get("consent"):
                    raise ValueError("consent needed")
                f["consent"] = {"t": time.time(), "v": CONSENT_V, "who": f["who"], "precision": f["precision"]}
            self.fields[fid] = f
        self.save()
        return self.view()

    def all_private(self):
        """Panic off: every field private at once (values stay on the device)."""
        with self.lock:
            for fid in list(self.fields):
                self.fields[fid]["who"] = "private"
        self.save()
        self.node.event("profile", "Profile: every field is private now")
        return self.view()

    def risk(self):
        """One line about what the public fields together reveal (docs/PROFILE-FIELDS.md «risk line»)."""
        pts, on = 0, []
        for fid, *_ in FIELDS:
            f = self._f(fid)
            if f["who"] not in ("free", "paid") or not self.shown(fid, f):
                continue
            on.append(fid)
            pts += RISK[fid].get(f["precision"], 0)
        if not on:
            return {"level": "none", "text": "Nothing is public. Only you (and contacts, where you allowed it) see your fields."}
        if pts >= 4:
            return {"level": "high", "text": "High: together these public fields can tell who you are and where you live."}
        if pts >= 2:
            return {"level": "medium", "text": "Medium: somebody who knows you could recognise you from these fields."}
        return {"level": "low", "text": "Low: these public fields say little about who you are."}

    def view(self):
        """Own profile for the app: every field with value, level, price, precision and what others get."""
        with self.lock:
            out = []
            for fid, label, parts, steps, _ in FIELDS:
                f = self._f(fid)
                out.append({"id": fid, "label": label, "parts": list(parts), "value": f["value"], "who": f["who"],
                            "price": f["price"], "precision": f["precision"], "steps": list(steps),
                            "step_words": [PRECISION_WORDS[s] for s in steps], "shown": self.shown(fid, f) if fid != "picture" else ("your profile picture" if self._picture() else ""),
                            "consent": f.get("consent")})
            sales = sorted(self.sales.values(), key=lambda s: -s["t"])
            return {"fields": out, "risk": self.risk(), "consent_v": CONSENT_V, "default_price": default_price(),
                    "earned": str(sum(int(s["amount"]) for s in sales)), "views": len(sales), "sales": sales[:20],
                    "nickname": self._nickname(), "age": self._age()}

    # ---- served to others ------------------------------------------------------------------------------------------
    def _contact(self, sender, proven):
        n = self.node
        if not (proven and sender) or n.contact_book.is_blocked(sender):
            return False
        try:
            return bool(n.contact_book.is_accepted(sender) or sender in n.own.members() or n.identity_accepted(sender))
        except Exception:   # noqa: BLE001
            return False

    def offer(self, contact):
        """The list a visitor gets: free fields (and contacts fields for a contact) with their value, paid fields with
        their price only. Private fields and empty fields are not named at all."""
        out = []
        with self.lock:
            for fid, label, *_ in FIELDS:
                f = self._f(fid)
                shown = self.shown(fid, f)
                if not shown or f["who"] == "private" or (f["who"] == "contacts" and not contact):
                    continue
                e = {"id": fid, "label": label, "who": f["who"], "precision": PRECISION_WORDS[f["precision"]]}
                if f["who"] == "paid":
                    e["price"] = f["price"]
                else:
                    e["value"] = shown
                out.append(e)
        return out

    def serve(self, a, sender, proven):
        """The onion request `{kind: "profile"}` (the list) or `{kind: "profile", field, rid, secret}` (a paid field, after
        the payment with receipt id `rid` whose note carries tag_of(secret))."""
        n = self.node
        contact = self._contact(sender, proven)
        head = {"name": self._nickname(), "account": n.account.id, "fields": self.offer(contact), "contact": contact}
        fid = a.get("field")
        if not fid:
            return head
        fid = str(fid)
        if fid not in BY_ID:
            raise ValueError("Unknown profile field")
        f = self._f(fid)
        shown = self.shown(fid, f)
        if f["who"] == "private" or not shown or (f["who"] == "contacts" and not contact):
            raise ValueError("This field is no longer shared")
        if f["who"] != "paid":
            return dict(head, field=fid, value=shown)
        rid = str(a.get("rid") or "")
        led = n.ledger
        q = led.redeemed.get(rid) if led else None
        label = BY_ID[fid][1]
        if not q or q.get("to") != n.account.id or q.get("reference") != "note:" + NOTE + label + " · " + tag_of(a.get("secret")):
            raise ValueError("No payment for this field arrived here")
        if led.waiting_state(rid) != "secure":
            raise ValueError("Payment not confirmed yet: try again in a moment")
        with self.lock:
            sale = self.sales.get(rid)
            if sale is None:
                if int(q["amount"]) < f["price"]:
                    raise ValueError(f"The price is {units.fmt(f['price'])} BYTE now")
                sale = self.sales[rid] = {"t": time.time(), "field": fid, "label": label, "amount": int(q["amount"]),
                                          "account": q["from"], "name": n.account_name(q["from"])}
                while len(self.sales) > SALES_KEEP:
                    self.sales.pop(min(self.sales, key=lambda k: self.sales[k]["t"]))
                new = True
            else:
                if sale["field"] != fid:
                    raise ValueError("That payment was for another field")
                new = False
        if new:
            self.save()
            n.event("profile", f"Earned from profile views: {units.fmt(sale['amount'])} BYTE from {sale['name']} for «{label}»",
                    amount=sale["amount"], field=fid, rid=rid)
        return dict(head, field=fid, value=shown, paid=sale["amount"])

    # ---- other profiles --------------------------------------------------------------------------------------------
    def _device(self, to):
        n = self.node
        to = str(to or "").strip()
        if not to:
            raise ValueError("Type an @name or an address")
        if to.startswith("@"):
            return n.nick_device(to)
        if to in n.topo or to in n.known_offers:
            return to
        r = n.resolve(to)
        cards = r.get("cards") or []
        if r.get("status") == "unambiguous" and cards and cards[0].get("id"):
            return cards[0]["id"]
        raise ValueError(r.get("warning") or f"{to} is not known or not in reach right now")

    def _knows(self, dev):
        """Whether the owner of `dev` is my contact (or my own device): only then the request names my device."""
        n = self.node
        try:
            return bool(n.contact_book.is_accepted(dev) or dev in n.own.members() or n.identity_accepted(dev))
        except Exception:   # noqa: BLE001
            return False

    def _ask(self, dev, req, est=4096):
        n = self.node
        if dev == n.signing_key.id:
            head = self.serve(req, dev, True)
            return dict(head, ok=True, own=True)
        r = n.routes_for("send", {"type": "profile", "node": dev}, est)
        w = r.get("chosen")
        if not w:
            raise ValueError(((r.get("privacy") or {}).get("short") or r.get("note") or "No route to this device yet"))
        head, _raw, stat = n.request(w["hops"], 0, req, MAX_PIC * 2, time_limit=25, hide_sender=not self._knows(dev))
        if not head.get("ok"):
            raise ValueError(str(head.get("text") or "The device did not answer")[:200])
        head["cost"] = stat.get("cost", 0)
        return head

    def look(self, to):
        """The profile behind «@name», three words or a device: free fields, paid fields with their price, and the paid
        fields bought before (kept here)."""
        dev = self._device(to)
        head = self._ask(dev, {"kind": "profile"})
        fields = []
        with self.lock:
            for e in head.get("fields") or []:
                if not isinstance(e, dict) or e.get("id") not in BY_ID:
                    continue
                e = {k: e[k] for k in ("id", "label", "who", "precision", "price", "value") if k in e}
                b = self.bought.get(dev + "/" + e["id"])
                if e.get("who") == "paid" and b:
                    e.update(value=b["value"], bought=b["t"], paid=b["amount"])
                fields.append(e)
        return {"device": dev, "name": str(head.get("name") or "")[:40], "fields": fields, "own": bool(head.get("own")),
                "contact": bool(head.get("contact"))}

    def buy(self, to, fid, price):
        """«Show for X BYTE»: pays the owner the price the app showed (refused when it changed), then fetches the field
        with the receipt id. A payment that is not confirmed at once is asked again for a few seconds."""
        dev = self._device(to)
        if fid not in BY_ID:
            raise ValueError("Unknown profile field")
        key = dev + "/" + fid
        with self.lock:
            b = self.bought.get(key)
        head = self._ask(dev, {"kind": "profile"})
        if head.get("own"):
            raise ValueError("This is your own profile")
        e = next((x for x in head.get("fields") or [] if isinstance(x, dict) and x.get("id") == fid), None)
        if e is None:
            raise ValueError("This field is no longer shared")
        if e.get("who") != "paid":
            return {"field": fid, "value": e.get("value", ""), "paid": 0}
        now_price = int(e.get("price") or 0)
        if price is not None and now_price > int(price):
            raise ValueError(f"The price changed to {units.fmt(now_price)} BYTE")
        label = BY_ID[fid][1]
        rid = b.get("rid") if b else None
        secret = (b or {}).get("secret") if rid else None
        if not rid:
            secret = os.urandom(16).hex()
            out = self.node.pay(dev, now_price, note=NOTE + label + " · " + tag_of(secret), ref="pf-" + tag_of(secret))
            st = out.get("stat") or {}
            rid = st.get("rid")
            if not rid:
                raise ValueError(str((out.get("head") or {}).get("text") or "The payment did not go out")[:200])
        last = None
        for _ in range(8):
            try:
                h = self._ask(dev, {"kind": "profile", "field": fid, "rid": rid, "secret": secret})
                break
            except ValueError as ex:
                last = ex
                if "not confirmed yet" not in str(ex) and "No payment" not in str(ex):
                    raise
                time.sleep(2.5)
        else:
            with self.lock:   # the payment is out: remember it so a later tap fetches instead of paying again
                self.bought[key] = {"t": time.time(), "value": "", "amount": now_price, "rid": rid, "secret": secret,
                                    "name": head.get("name", "")}
            self.save()
            raise ValueError(f"Paid, the field did not come yet ({last}). Tap again to fetch it without paying again")
        with self.lock:
            self.bought[key] = {"t": time.time(), "value": h.get("value", ""), "amount": int(h.get("paid") or now_price),
                                "rid": rid, "secret": secret, "name": str(head.get("name") or "")[:40]}
            while len(self.bought) > BOUGHT_KEEP:
                self.bought.pop(min(self.bought, key=lambda k: self.bought[k]["t"]))
        self.save()
        return {"field": fid, "value": h.get("value", ""), "paid": int(h.get("paid") or now_price), "rid": rid}

    def api(self, method, path, d):
        if path == "/api/profile_fields" and method == "GET":
            return self.view()
        if path == "/api/profile_fields/set":
            return self.set_field(d)
        if path == "/api/profile_fields/private":
            return self.all_private()
        if path == "/api/profile_fields/look":
            return self.look(d.get("to"))
        if path == "/api/profile_fields/buy":
            return self.buy(d.get("to"), str(d.get("field") or ""), d.get("price"))
        raise ValueError("unknown profile call")
