"""BYTE Search pays for content, SIMULATION ONLY (no coin is created or paid anywhere).

Idea (the owner, 10.12.): a BYTE Search node finds pages that are hosted inside the BYTE network and downloads each
content once. That traffic is paid by BYTE Search, in BYTE coins, to the node/operator that serves the page. Page
operators therefore earn automatically, and putting pages into BYTE becomes worthwhile.

This module is the rule set plus a ledger in «simulation units», so the economics (and the attacks on them) can be
tested before anyone decides to connect real coins. Funding assumption: a fixed daily pool (emission by a fixed plan
or a fund), never more than the pool per day: cheating can dilute honest hosts, but not create coins.

Rules (each one answers an attack):
- Only pages that BYTE Search itself selected for reading are paid (search_select.py), not every download.
- Paid once per content version: (domain, fingerprint) is never paid twice; repeat downloads pay nothing.
- Duplicates pay nothing: content that is (nearly) like content already paid anywhere earns the first publisher only;
  a changed version pays only if it differs clearly from the previous one.
- Thin pages and text that does not look like language pay nothing (cheap garbage).
- Weight of a host = BASE + (1 - BASE) x link authority (links from many independent sites, see search.py), so new
  junk domains weigh little; payment per page is capped per domain and day, and a unit price cap holds when the pool is
  large and few pages exist.
- Signed receipts: the host signs what it delivered (url, fingerprint, time, who asked), the searcher signs that it
  received it. Without both signatures nothing counts.
- Spot checks: another search node fetches a sample of the same URLs by another route and compares fingerprints
  (cloaking = showing the searcher something different from what users get). Caught: day's credit lost, penalty,
  strikes, then excluded.
- Payout is held (HOLD_DAYS) so late-found fraud can still be taken back.
"""
import hashlib
import time
from collections import Counter

try:
    from .krypto import kanonisch as canonical, pruefen as verify
except ImportError:                    # pragma: no cover
    from .crypto import canonical, verify

from .search import STOP, _WORD, clean_url, domain_of, fingerprint, fold, registrable, similarity

FP_SIZE = 32
DUPLICATE = 0.8             # fingerprint overlap from here on: same content
SAME_ENOUGH = 0.5           # spot check: pages change between visits, half of the fingerprint must still match
MIN_FP = 8                  # fewer hashes = thin page
BASE_WEIGHT = 0.2
UNIT_CAP = 1.0              # most that one page can earn (simulation units)
DOMAIN_DAY_CAP = 50         # paid pages per domain and day
SAMPLE_RATE = 0.15
PENALTY = 10.0              # a caught cloaking costs this many unit prices
MAX_STRIKES = 3
HOLD_DAYS = 14


def looks_like_text(text):
    """Cheap language test: real text has a fair share of small function words and repeats words; random strings and
    keyword salad do not. (Not a spam filter in itself: one layer of several.)"""
    w = _WORD.findall(fold(text))
    if len(w) < 30:
        return False
    stop = sum(1 for x in w if x in STOP) / len(w)
    unique = len(set(w)) / len(w)
    return 0.08 <= stop <= 0.65 and unique <= 0.9


def _sign(key, body):
    return (getattr(key, "sign", None) or key.unterschreiben)(canonical(body))


def make_receipt(host_key, searcher_key, url, text, when=None):
    """The delivery receipt as it exists after both sides signed (in reality two messages)."""
    body = {"v": 1, "url": clean_url(url), "fp": fingerprint(text), "t": int(when or time.time()),
            "host": host_key.id, "searcher": searcher_key.id, "quality": looks_like_text(text)}
    host_sig = _sign(host_key, body)
    return dict(body, host_sig=host_sig, searcher_sig=_sign(searcher_key, dict(body, host_sig=host_sig)))


def receipt_valid(r):
    try:
        body = {k: r[k] for k in ("v", "url", "fp", "t", "host", "searcher", "quality")}
        return bool(body["url"] and domain_of(body["url"]) and len(body["fp"]) <= FP_SIZE and r["host"] != r["searcher"]
                    and verify(r["host"], canonical(body), r["host_sig"])
                    and verify(r["searcher"], canonical(dict(body, host_sig=r["host_sig"])), r["searcher_sig"]))
    except (KeyError, TypeError, AttributeError):
        return False


def sampled(r, rate=SAMPLE_RATE):
    """Decided by the signature: the host cannot know beforehand, cannot re-roll (changing it breaks the signature)."""
    return int(hashlib.sha256(r["host_sig"].encode()).hexdigest()[:8], 16) / 0xFFFFFFFF < rate


def spot_check(r, fetch_text):
    """True (matches), False (cloaking), None (not reachable: no verdict)."""
    text = fetch_text(r["url"])
    if text is None:
        return None
    return similarity(r["fp"], fingerprint(text)) >= SAME_ENOUGH


class PayLedger:
    def __init__(self, daily_pool, authority=lambda domain: 0.0, selected=lambda url: True,
                 sender="SIMULATION:byte-search-wallet"):
        self.pool, self.authority, self.selected = daily_pool, authority, selected
        self.sender = sender            # the payments come from their own BYTE Search wallet (created elsewhere);
        self.transfers = []             # here only entries {from, to, amount, simulated: True}, no real transfer
        self.paid_fp = []               # (domain, fingerprint) of everything paid: duplicate test
        self.paid_exact = set()
        self.day = {}                   # day -> list of accepted receipts
        self.balance, self.held, self.strikes = Counter(), [], Counter()   # held: (day, host, amount)
        self.reasons = Counter()

    def submit(self, r, day):
        """Returns "ok" or the reason why nothing is credited."""
        why = self._why_not(r, day)
        self.reasons[why] += 1
        if why == "ok":
            self.day.setdefault(day, []).append(r)
            self.paid_exact.add((domain_of(r["url"]), tuple(r["fp"])))
            self.paid_fp.append((registrable(domain_of(r["url"])), r["url"], r["fp"]))
        return why

    def _why_not(self, r, day):
        if not receipt_valid(r):
            return "invalid"
        host, dom = r["host"], domain_of(r["url"])
        if self.strikes[host] >= MAX_STRIKES:
            return "excluded"
        if not self.selected(r["url"]):
            return "not_selected"       # only what BYTE Search chose to read (search_select.Frontier) is paid
        if (dom, tuple(r["fp"])) in self.paid_exact:
            return "already_paid"
        if len(r["fp"]) < MIN_FP:
            return "thin"
        if not r["quality"]:
            return "not_text"
        for _, _, fp in self.paid_fp:
            if similarity(r["fp"], fp) >= DUPLICATE:
                return "duplicate"      # same URL, hardly changed, also counts: a new version must differ clearly
        if sum(1 for x in self.day.get(day, ()) if domain_of(x["url"]) == dom) >= DOMAIN_DAY_CAP:
            return "domain_cap"
        return "ok"

    def settle(self, day, fetch_text):
        """Distributes the pool of that day by weight, after the spot checks. Returns {host: amount} (held)."""
        rs = self.day.get(day, [])
        bad = {r["host"] for r in rs if sampled(r) and spot_check(r, fetch_text) is False}
        for h in bad:
            self.strikes[h] += 1
            self.balance[h] -= PENALTY * UNIT_CAP
        weights = [(r, BASE_WEIGHT + (1 - BASE_WEIGHT) * self.authority(domain_of(r["url"]))) for r in rs
                   if r["host"] not in bad]
        total = sum(w for _, w in weights) or 1
        paid = Counter()
        for r, w in weights:
            amount = min(UNIT_CAP, self.pool * w / total)
            paid[r["host"]] += amount
            self.held.append((day, r["host"], amount))
        return dict(paid)

    def release(self, today):
        """Pays out what has been held for HOLD_DAYS (day numbers). Returns the balances."""
        keep = []
        for day, host, amount in self.held:
            if today - day >= HOLD_DAYS and self.strikes[host] < MAX_STRIKES:
                self.balance[host] += amount
                self.transfers.append({"from": self.sender, "to": host, "amount": amount, "simulated": True})
            elif today - day < HOLD_DAYS:
                keep.append((day, host, amount))
        self.held = keep
        return dict(self.balance)
