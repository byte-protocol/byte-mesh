"""BYTE Seller mode (owner's idea 1.1.2027 15:45, task 6d91): a wallet says «I sell», a payment request names what is
paid for, and only who really paid may rate the seller, once per payment.

Three signed records, all public, all spread by gossip like name records, none of them moves money by itself:

- Seller card {op: seller, owner, on, t, sig}: the wallet's account key signs it («BYTE-seller|»). The newest card of an
  owner wins; `on` false switches the mode off again. Buyers see the badge «Seller» and the rating only while it is on.
- Payment request {v, s, n, a, i, r, t, sig}: seller account `s`, its @name `n` (display only; the buyer's node checks
  that the name's owner is `s`), amount `a` in units (0 = the buyer types the amount), item `i` (what is paid for, up to
  ITEM_MAX characters), a random id `r`, time `t`. The seller's account key signs it («BYTE-sale-request|»). It travels
  as a QR code / link `byte://pay/@name?a=…&i=…&r=…&t=…&s=…&sig=…` (the same first part as the plain Receive code
  «@name?amount=…» of the app draft, so a plain code still parses). A request may be paid many times (a price tag on a
  counter): every payment is its own receipt.
- The payment itself is an ordinary receipt (mesh/balance.py) whose `reference` is «sale:<r>»: the buyer's key signs
  it, so payer, payee, amount and the request id are bound together in the ledger every node holds.
- Rating {op: rating, rid, seller, rater, stars, text, item, t, receipt, sig}: the buyer's account key signs it
  («BYTE-rating|»), the receipt it rates is inside the signed body. A node counts it only when (1) the signature is the
  payer's (`rater` == receipt.from, the receipt's own signature holds), (2) the receipt went to the seller (`to` ==
  seller), (3) the payment is real here: the ledger holds this very receipt (same signature) or a checkpoint settled the
  payer's number already (base next > counter, so the number was spent: a second version of it would be a provable double
  spend that blocks the key), (4) the seller has a card. One rating per receipt (the newest of the same payer replaces
  it: an edit), never by the seller for itself. A rating whose receipt is not here yet waits in a bounded park (PARK_S)
  and is checked again as receipts arrive.

Why it is hard to fake: a rating needs a receipt the rater signed to the seller that the network recorded, so every fake
rating is a real payment to that seller from another wallet. Bought ratings over second devices cost the payments (they
come back to the same person) plus the relay fees; the profile therefore shows the number of DIFFERENT payers next to
the number of ratings, and the deals. A fee on a rating into the round reward (like a name fee) would make them cost for
real: that is the owner's decision (the report asks it), not built here (RATING_FEE = 0).

Honest limits: a device that joins after a checkpoint that settled old numbers can still check those ratings (settled
path); a rating for a payment the device never saw and that no checkpoint settled yet waits in the park and is not counted
until it arrives. The text of a rating is public like the note of a payment.
"""
import json
import os
import re
import threading
import time
import urllib.parse

from . import balance, units
from .crypto import canonical, random_bytes, verify

SELLER_CTX = b"BYTE-seller|"
REQUEST_CTX = b"BYTE-sale-request|"
RATING_CTX = b"BYTE-rating|"
REF_PREFIX = "sale:"
LINK_PREFIX = "byte://pay/"
ITEM_MAX = 80          # what is paid for, in the request and in the rating
TEXT_MAX = 140         # the words of a rating
STARS_MIN, STARS_MAX = 1, 5
CARDS_MAX = 20000      # seller cards kept (the oldest go first, never the own one)
RATINGS_MAX = 50000    # ratings kept in total
PER_SELLER_MAX = 2000  # ratings kept per seller (the newest stay)
PARK_MAX = 2000        # ratings waiting for their receipt (memory only)
PARK_S = 7 * 86400
FUTURE_S = 300         # a record dated further in the future than this is refused (clock skew guard)
SYNC_MAX = 400         # cards / ratings sent on a fresh link and in one reply
REQUEST_KEEP = 200     # own payment requests kept
RATING_FEE = 0         # units a rating costs into the round reward: 0 = none (owner's decision pending, see docstring)
RATING_MIN = None      # smallest payment that may carry a rating: None = the smallest receipt (units.MIN_RECEIPT)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_NICK = re.compile(r"^@[a-z0-9-]{1,32}$")


def _body(r):
    return {k: v for k, v in r.items() if k != "sig"}


def _text(s, n):
    """A field of free words: one line, at most n characters, no control characters."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or ""))
    return re.sub(r"\s+", " ", s).strip()[:n]


def _time_ok(t, now):
    return type(t) is int and 0 < t <= now + FUTURE_S


# ---------- seller card ----------
def make_card(account, on, t=None) -> dict:
    c = {"op": "seller", "owner": account.id, "on": bool(on), "t": int(t or time.time())}
    c["sig"] = account.sign(SELLER_CTX + canonical(_body(c)))
    return c


def card_ok(c, now=None) -> bool:
    now = now or time.time()
    try:
        return (isinstance(c, dict) and c.get("op") == "seller" and isinstance(c.get("on"), bool)
                and isinstance(c.get("owner"), str) and bool(_HEX64.match(c["owner"])) and _time_ok(c.get("t"), now)
                and set(c) == {"op", "owner", "on", "t", "sig"} and isinstance(c.get("sig"), str) and bool(_HEX128.match(c["sig"]))
                and verify(c["owner"], SELLER_CTX + canonical(_body(c)), c["sig"]))
    except (TypeError, ValueError):
        return False


# ---------- payment request ----------
def make_request(account, nick, amount, item, t=None) -> dict:
    """The seller's signed request: `amount` in units (0 = the buyer types it), `item` what is paid for."""
    nick = str(nick or "")
    if nick and not _NICK.match(nick):
        raise ValueError("Not a BYTE name")
    if type(amount) is not int or amount < 0:
        raise ValueError("Amount must be a whole number of units (0 = the buyer types it)")
    if amount and amount < units.MIN_RECEIPT:
        raise ValueError(f"The smallest amount is {units.fmt(units.MIN_RECEIPT)} BYTE")
    item = _text(item, ITEM_MAX)
    if not item:
        raise ValueError("Say what is paid for (the item)")
    r = {"v": 1, "s": account.id, "n": nick, "a": amount, "i": item, "r": random_bytes(8).hex(), "t": int(t or time.time())}
    r["sig"] = account.sign(REQUEST_CTX + canonical(_body(r)))
    return r


def request_check(r, now=None):
    """None when the request is well formed and signed by its seller, else the reason in plain words."""
    now = now or time.time()
    if not isinstance(r, dict) or r.get("v") != 1:
        return "Not a BYTE payment request"
    if set(r) != {"v", "s", "n", "a", "i", "r", "t", "sig"}:
        return "Not a BYTE payment request"
    if not (isinstance(r.get("s"), str) and _HEX64.match(r["s"])):
        return "The request names no seller account"
    if not (isinstance(r.get("n"), str) and (r["n"] == "" or _NICK.match(r["n"]))):
        return "The request carries no valid name"
    if type(r.get("a")) is not int or r["a"] < 0 or (r["a"] and r["a"] < units.MIN_RECEIPT):
        return "The request carries no valid amount"
    if not (isinstance(r.get("i"), str) and 0 < len(r["i"]) <= ITEM_MAX and r["i"] == _text(r["i"], ITEM_MAX)):
        return "The request says not what is paid for"
    if not (isinstance(r.get("r"), str) and _HEX16.match(r["r"])):
        return "The request has no id"
    if not _time_ok(r.get("t"), now):
        return "The request is dated in the future"
    if not (isinstance(r.get("sig"), str) and _HEX128.match(r["sig"]) and verify(r["s"], REQUEST_CTX + canonical(_body(r)), r["sig"])):
        return "The request is not signed by the seller"
    return None


def request_link(r) -> str:
    """The request as the text of a QR code / a link the camera opens: byte://pay/@name?a=…&i=…&r=…&t=…&s=…&sig=…"""
    q = urllib.parse.urlencode({"a": r["a"], "i": r["i"], "r": r["r"], "t": r["t"], "s": r["s"], "sig": r["sig"]}, quote_via=urllib.parse.quote)
    return f"{LINK_PREFIX}{r['n'] or '@'}?{q}"


def parse_link(text):
    """byte://pay/@name?… or @name?… -> {name, request | None, amount | None}. None when it is no payment text at all.
    A plain «@name» or «@name?amount=12» (the app's Receive code) parses to a name (and an amount in BYTE) without a
    signed request."""
    t = str(text or "").strip()
    if t.lower().startswith(LINK_PREFIX):
        t = t[len(LINK_PREFIX):]
    if not t.startswith("@"):
        return None
    name, _, query = t.partition("?")
    name = name.strip().lower()
    if name != "@" and not _NICK.match(name):
        return None
    p = {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}
    out = {"name": "" if name == "@" else name, "request": None, "amount": None}
    if "sig" in p:
        try:
            req = {"v": 1, "s": p.get("s", ""), "n": out["name"], "a": int(p.get("a", "0")), "i": p.get("i", ""),
                   "r": p.get("r", ""), "t": int(p.get("t", "0")), "sig": p.get("sig", "")}
        except (TypeError, ValueError):
            return out
        out["request"] = req
        return out
    if p.get("amount"):
        try:
            out["amount"] = units.to_units(p["amount"])
        except ValueError:
            pass
    elif p.get("a"):
        try:
            out["amount"] = units.parse_units(p["a"])
        except ValueError:
            pass
    return out


def reference(r) -> str:
    return REF_PREFIX + r["r"]


def rid_of_reference(ref) -> str:
    """The request id in a receipt's reference «sale:<id>», else ""."""
    s = str(ref or "")
    return s[len(REF_PREFIX):] if s.startswith(REF_PREFIX) and _HEX16.match(s[len(REF_PREFIX):] or "x") else ""


# ---------- rating ----------
def make_rating(account, receipt, stars, text="", item="", t=None) -> dict:
    if type(stars) is not int or not STARS_MIN <= stars <= STARS_MAX:
        raise ValueError(f"Stars are {STARS_MIN} to {STARS_MAX}")
    if not isinstance(receipt, dict) or receipt.get("from") != account.id:
        raise ValueError("Only the payer of this payment may rate it")
    r = {"op": "rating", "rid": balance.receipt_id(receipt), "seller": receipt["to"], "rater": account.id, "stars": stars,
         "text": _text(text, TEXT_MAX), "item": _text(item, ITEM_MAX), "t": int(t or time.time()), "receipt": receipt}
    r["sig"] = account.sign(RATING_CTX + canonical(_body(r)))
    return r


def rating_check(r, network=None, now=None):
    """None when the rating is well formed, signed by the payer and rates a receipt to the seller; else the reason.
    Whether the payment is real here is the ledger's part (receipt_proof)."""
    now = now or time.time()
    if not isinstance(r, dict) or r.get("op") != "rating":
        return "Not a rating"
    if set(r) != {"op", "rid", "seller", "rater", "stars", "text", "item", "t", "receipt", "sig"}:
        return "Not a rating"
    q = r.get("receipt")
    if not isinstance(q, dict) or not all(k in q for k in ("network", "from", "to", "amount", "counter", "reference", "chip", "sig")):
        return "The rating carries no receipt"
    if network is not None and q.get("network") != network:
        return "The payment is from another network"
    if type(r.get("stars")) is not int or not STARS_MIN <= r["stars"] <= STARS_MAX:
        return "Stars are 1 to 5"
    if not (isinstance(r.get("text"), str) and len(r["text"]) <= TEXT_MAX and r["text"] == _text(r["text"], TEXT_MAX)):
        return "The words are too long"
    if not (isinstance(r.get("item"), str) and len(r["item"]) <= ITEM_MAX and r["item"] == _text(r["item"], ITEM_MAX)):
        return "The item is too long"
    if not _time_ok(r.get("t"), now):
        return "The rating is dated in the future"
    if not (isinstance(q.get("from"), str) and _HEX64.match(q["from"]) and isinstance(q.get("to"), str) and _HEX64.match(q["to"])
            and type(q.get("counter")) is int and q["counter"] >= 0 and type(q.get("amount")) is int
            and isinstance(q.get("sig"), str) and _HEX128.match(q["sig"]) and isinstance(q.get("reference"), str)):
        return "The receipt is malformed"
    if q["amount"] < (RATING_MIN if RATING_MIN is not None else units.MIN_RECEIPT):
        return "The payment is too small to carry a rating"
    if r.get("rater") != q["from"] or r.get("seller") != q["to"]:
        return "Only the payer may rate, and only the payee is rated"
    if q["from"] == q["to"]:
        return "A seller cannot rate itself"
    if r.get("rid") != balance.receipt_id(q):
        return "The rating names another payment than it carries"
    try:
        if not verify(q["from"], balance.receipt_text(q), q["sig"]):
            return "The receipt is not signed by the payer"
    except (TypeError, ValueError):
        return "The receipt is malformed"
    if not (isinstance(r.get("sig"), str) and _HEX128.match(r["sig"]) and verify(r["rater"], RATING_CTX + canonical(_body(r)), r["sig"])):
        return "The rating is not signed by the payer"
    return None


def receipt_proof(ledger, q):
    """How this device knows the payment is real: «known» (this very receipt is in the ledger), «settled» (a checkpoint
    settled the payer's number already), «conflict» (the ledger holds ANOTHER version of that number: a double spend,
    never counted), None (not here yet)."""
    if ledger is None:
        return None
    have = ledger.redeemed.get(balance.receipt_id(q))
    if have is not None:
        return "known" if have.get("sig") == q.get("sig") else "conflict"
    nxt = (ledger.base.get(q["from"]) or [0, 0, 0])[2]
    return "settled" if q["counter"] < nxt else None


class Sellers:
    """Seller cards, ratings and the own payment requests this node knows; the fold into a seller's summary."""

    def __init__(self, path, network_fn, clock=time.time):
        self.path, self.network_fn, self.clock = path, network_fn, clock
        self.lock = threading.RLock()
        self.cards = {}       # owner account -> card (the newest)
        self.ratings = {}     # receipt id -> rating
        self.parked = {}      # receipt id -> (rating, time parked): waits for its receipt / the seller's card
        self.requests = {}    # own request id -> {request, link, t, paid: [receipt ids]}
        self._deals_cache = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        now = self.clock()
        for c in d.get("cards", []):
            if card_ok(c, now):
                self.cards[c["owner"]] = c
        for r in d.get("ratings", []):
            if rating_check(r, None, now) is None:
                self.ratings[r["rid"]] = r
        self.requests = {k: v for k, v in (d.get("requests") or {}).items() if isinstance(v, dict) and isinstance(v.get("request"), dict)}

    def _save(self):
        with self.lock:
            d = {"cards": list(self.cards.values()), "ratings": list(self.ratings.values()), "requests": self.requests}
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, self.path)

    # ---------- cards ----------
    def add_card(self, c, mine=None) -> str:
        """«new» (taken, spread it on), «old» (known or older than the one here), «bad»."""
        if not card_ok(c, self.clock()):
            return "bad"
        with self.lock:
            have = self.cards.get(c["owner"])
            if have is not None and (have["t"], have["sig"]) >= (c["t"], c["sig"]):
                return "old"
            self.cards[c["owner"]] = c
            while len(self.cards) > CARDS_MAX:
                oldest = min((k for k in self.cards if k != mine), key=lambda k: self.cards[k]["t"], default=None)
                if oldest is None:
                    break
                del self.cards[oldest]
            self._save()
        self.recheck(None)   # a parked rating may have waited for this card
        return "new"

    def is_seller(self, owner) -> bool:
        c = self.cards.get(owner)
        return bool(c and c["on"])

    def card(self, owner):
        return self.cards.get(owner)

    # ---------- own payment requests ----------
    def own_request(self, r) -> dict:
        with self.lock:
            e = {"request": r, "link": request_link(r), "t": r["t"], "paid": []}
            self.requests[r["r"]] = e
            if len(self.requests) > REQUEST_KEEP:
                for k in sorted(self.requests, key=lambda k: self.requests[k]["t"])[:len(self.requests) - REQUEST_KEEP]:
                    del self.requests[k]
            self._save()
        return e

    def note_paid(self, q) -> dict | None:
        """A receipt to me with «sale:<id>» of one of my requests: the request shows «paid». Returns the request entry."""
        rid = rid_of_reference(q.get("reference") if isinstance(q, dict) else "")
        with self.lock:
            e = self.requests.get(rid) if rid else None
            if e is None:
                return None
            k = balance.receipt_id(q)
            if k not in e["paid"]:
                e["paid"].append(k)
                self._save()
            return e

    def item_of(self, reference) -> str:
        """What one of MY requests was for, by a receipt's reference (the seller side knows the item, the buyer keeps it)."""
        e = self.requests.get(rid_of_reference(reference))
        return e["request"]["i"] if e else ""

    def my_requests(self, limit=50) -> list:
        with self.lock:
            return sorted(self.requests.values(), key=lambda e: -e["t"])[:limit]

    # ---------- ratings ----------
    def add_rating(self, r, ledger) -> str:
        """«new» (counted, spread it on), «old», «parked» (waits for its receipt or the seller's card), «conflict»,
        «bad: <reason>»."""
        why = rating_check(r, self.network_fn() or None, self.clock())
        if why:
            return "bad: " + why
        with self.lock:
            have = self.ratings.get(r["rid"])
            if have is not None and (have["t"], have["sig"]) >= (r["t"], r["sig"]):
                return "old"
            proof = receipt_proof(ledger, r["receipt"])
            if proof == "conflict":
                return "conflict"
            if proof is None or r["seller"] not in self.cards:
                if r["rid"] not in self.parked and len(self.parked) >= PARK_MAX:
                    oldest = min(self.parked, key=lambda k: self.parked[k][1])
                    del self.parked[oldest]
                self.parked[r["rid"]] = (r, self.clock())
                return "parked"
            self.parked.pop(r["rid"], None)
            self.ratings[r["rid"]] = r
            self._bound(r["seller"])
            self._deals_cache.pop(r["seller"], None)
            self._save()
        return "new"

    def _bound(self, seller):
        mine = [k for k, x in self.ratings.items() if x["seller"] == seller]
        if len(mine) > PER_SELLER_MAX:
            for k in sorted(mine, key=lambda k: self.ratings[k]["t"])[:len(mine) - PER_SELLER_MAX]:
                del self.ratings[k]
        if len(self.ratings) > RATINGS_MAX:
            for k in sorted(self.ratings, key=lambda k: self.ratings[k]["t"])[:len(self.ratings) - RATINGS_MAX]:
                del self.ratings[k]

    def recheck(self, ledger) -> list:
        """Parked ratings whose receipt (and seller card) arrived meanwhile: counted now; too old ones go. Returns the
        ratings that became new (for gossip)."""
        now = self.clock()
        new = []
        with self.lock:
            for k, (r, t0) in list(self.parked.items()):
                if now - t0 > PARK_S:
                    del self.parked[k]
                    continue
                proof = receipt_proof(ledger, r["receipt"]) if ledger is not None else None
                if proof == "conflict":
                    del self.parked[k]
                    continue
                if proof and r["seller"] in self.cards:
                    del self.parked[k]
                    have = self.ratings.get(k)
                    if have is None or (have["t"], have["sig"]) < (r["t"], r["sig"]):
                        self.ratings[k] = r
                        self._bound(r["seller"])
                        self._deals_cache.pop(r["seller"], None)
                        new.append(r)
            if new:
                self._save()
        return new

    def rating_for(self, rid):
        return self.ratings.get(rid)

    def ratings_of(self, seller, limit=20) -> list:
        with self.lock:
            rs = [r for r in self.ratings.values() if r["seller"] == seller]
        rs.sort(key=lambda r: -r["t"])
        return rs[:limit]

    def deals(self, seller, ledger) -> int:
        """Payments to the seller this device knows of: receipts with a «sale:» reference in the ledger, plus every rated
        receipt (a rating proves its payment). Cached per seller while the ledger has the same number of receipts."""
        n_led = len(ledger.redeemed) if ledger is not None else 0
        with self.lock:
            c = self._deals_cache.get(seller)
            if c and c[0] == n_led:
                return c[1]
            rids = {k for k, r in self.ratings.items() if r["seller"] == seller}
        if ledger is not None:
            for k, q in list(ledger.redeemed.items()):
                if q.get("to") == seller and rid_of_reference(q.get("reference")):
                    rids.add(k)
        with self.lock:
            self._deals_cache[seller] = (n_led, len(rids))
        return len(rids)

    def summary(self, seller, ledger=None, recent=5) -> dict:
        """{on, since, ratings, stars (average, one decimal), buyers (different payers), deals, recent: [...]}"""
        c = self.cards.get(seller)
        rs = self.ratings_of(seller, PER_SELLER_MAX)
        n = len(rs)
        avg = round(sum(r["stars"] for r in rs) / n, 1) if n else 0.0
        return {"account": seller, "on": bool(c and c["on"]), "since": c["t"] if c else None, "ratings": n, "stars": avg,
                "buyers": len({r["rater"] for r in rs}), "deals": self.deals(seller, ledger),
                "histogram": {str(s): sum(1 for r in rs if r["stars"] == s) for s in range(STARS_MIN, STARS_MAX + 1)},
                "recent": [{"stars": r["stars"], "text": r["text"], "item": r["item"], "t": r["t"], "rid": r["rid"],
                            "amount": r["receipt"]["amount"], "rater": r["rater"][:8]} for r in rs[:recent]]}

    # ---------- gossip ----------
    def sync_items(self) -> dict:
        """What a fresh neighbour gets: the newest cards and ratings (bounded)."""
        with self.lock:
            cards = sorted(self.cards.values(), key=lambda c: -c["t"])[:SYNC_MAX]
            ratings = sorted(self.ratings.values(), key=lambda r: -r["t"])[:SYNC_MAX]
        return {"cards": cards, "ratings": ratings}

    def items_of(self, owner) -> dict:
        """The answer to a query for one seller: its card and its ratings."""
        c = self.cards.get(owner)
        return {"cards": [c] if c else [], "ratings": self.ratings_of(owner, SYNC_MAX)}

    def take(self, d, ledger, mine=None) -> dict:
        """Cards and ratings from a neighbour: what is new here (to spread on)."""
        new_c, new_r = [], []
        for c in (d.get("cards") or [])[:SYNC_MAX]:
            if self.add_card(c, mine) == "new":
                new_c.append(c)
        for r in (d.get("ratings") or [])[:SYNC_MAX]:
            if self.add_rating(r, ledger) == "new":
                new_r.append(r)
        return {"cards": new_c, "ratings": new_r}
