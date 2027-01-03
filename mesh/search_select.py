"""BYTE Search: which pages get read, when, and how new ones are admitted. Clear, checkable rules.

Only pages that pass this selection are downloaded and (later) paid for (search_pay.py), so it is also the protection
against junk-page farms: a page must be reachable from the already indexed web, or be seen by real visitors
(anonymous counter), or be submitted and pass a sample, and then it still faces content tests and domain budgets.

1. Block: spam score >= SPAM_BLOCK, or the site is on the local block list -> never read.
2. Admission (a URL becomes a candidate only if one of these holds):
   a) at least MIN_INLINK_SITES different indexed SITES link to it (links from the same site count once);
   b) the anonymous popularity counter (popular.py: only domains with enough calls) names its domain;
   c) it was submitted (SUBMIT_PER_DAY per submitter) AND passes the sample: the first submission of a new site always
      (probation), later ones by a deterministic 1-in-SUBMIT_SAMPLE draw; a submitted page that nothing links to stays
      in probation with a tight budget until a real link or visit appears.
3. Content (checked after the read): looks like language, enough words, no near-duplicate (search_pay).
4. Budget: pages per domain and day = BUDGET_BASE + BUDGET_AUTH x authority; a site in probation gets PROBATION_BUDGET.
5. Order: priority = log(1 + linking sites) + 0.5 x log(1 + visits) + authority.
6. Refresh: re-read after an interval that follows the observed change rate (often changing = daily, hardly = monthly);
   an unchanged re-read is not paid again.
"""
import base64
import hashlib
import math
import time
from collections import Counter

try:
    from .krypto import kanonisch as canonical, pruefen as verify
except ImportError:                    # pragma: no cover
    from .crypto import canonical, verify
from .search import MIN_TOKENS, STUFFING_SHARE, clean_url, domain_of, fingerprint, registrable, similarity, tokens
from .search_pay import SAME_ENOUGH, looks_like_text

SPAM_BLOCK = 0.7
MIN_INLINK_SITES = 2
SUBMIT_PER_DAY = 5
SUBMIT_SAMPLE = 5
BUDGET_BASE, BUDGET_AUTH, PROBATION_BUDGET = 3, 12, 2
DAY = 86400


def spam_score(text, links=()):
    """0..1 from cheap, explainable signs: keyword stuffing, no language, many links for little text."""
    w = tokens(text)
    if len(w) < MIN_TOKENS:
        return 1.0 if len(links) > 10 else 0.5
    s = 0.0
    if Counter(w).most_common(1)[0][1] / len(w) > STUFFING_SHARE:
        s += 0.5
    if not looks_like_text(text):
        s += 0.4
    if len(links) > 40 and len(w) < 10 * len(links):
        s += 0.3
    return min(1.0, s)


def refresh_interval(fetches, changes):
    """Seconds until the next read, from how often the page changed at the previous visits."""
    if fetches < 2:
        return 7 * DAY
    rate = changes / (fetches - 1)
    return DAY if rate >= 0.5 else (7 * DAY if rate >= 0.1 else 30 * DAY)


class Frontier:
    """Decides what to read next. `authority(domain)` 0..1 and `visits(domain)` (anonymous count, 0 if unknown) are
    given; `index` is the search index (for the links of indexed pages)."""

    def __init__(self, index, authority=lambda d: 0.0, visits=lambda d: 0, now=time.time, blocked=()):
        self.index, self.visits, self.now = index, visits, now
        self.blocked = set(blocked)
        self.submitted = {}          # url -> (submitter, time)
        self.sub_count = Counter()   # (submitter, day) -> n
        self.known_sites = set()     # sites with at least one admitted page; all others are «new»
        self.history = {}            # url -> {fetches, changes, hash, time}
        self.spent = Counter()       # (site, day) -> pages read
        self.card_strikes = Counter()   # site -> cards that did not fit their content
        given = authority
        self.authority = lambda d: given(d) * 0.5 ** self.card_strikes[registrable(d)]

    def inlink_sites(self):
        """url -> number of different sites among the indexed pages that link to it."""
        c = {}
        for d in self.index.docs.values():
            src = registrable(d["domain"])
            for l in d["links"]:
                dd = domain_of(l)
                if dd and registrable(dd) != src:
                    c.setdefault(l, set()).add(src)
        return {u: len(s) for u, s in c.items()}

    def submit(self, url, submitter):
        """Returns "queued", "rate_limited", "bad_url", "blocked" or "sampled_out"."""
        url = clean_url(url)
        if not url:
            return "bad_url"
        site = registrable(domain_of(url))
        if site in self.blocked:
            return "blocked"
        day = int(self.now() // DAY)
        if self.sub_count[(submitter, day)] >= SUBMIT_PER_DAY:
            return "rate_limited"
        self.sub_count[(submitter, day)] += 1
        draw = int(hashlib.sha256(url.encode()).hexdigest()[:8], 16) % SUBMIT_SAMPLE == 0
        if site in self.known_sites and not draw:
            return "sampled_out"
        self.submitted[url] = (submitter, self.now())
        return "queued"

    def candidates(self):
        links = self.inlink_sites()
        out = {u: n for u, n in links.items() if n >= MIN_INLINK_SITES}
        for u in self.submitted:
            out.setdefault(u, links.get(u, 0))
        for u in self.history:
            out.setdefault(u, links.get(u, 0))
        return out

    def due(self, url):
        h = self.history.get(url)
        return h is None or self.now() - h["time"] >= refresh_interval(h["fetches"], h["changes"])

    def budget(self, domain, probation):
        return PROBATION_BUDGET if probation else BUDGET_BASE + int(BUDGET_AUTH * self.authority(domain))

    def next(self, n=10):
        """The next URLs to read, best first, within today's domain budgets."""
        day, picks = int(self.now() // DAY), []
        for u, nin in self.candidates().items():
            d = domain_of(u)
            site = registrable(d)
            if site in self.blocked or not self.due(u):
                continue
            visits = self.visits(d)
            probation = nin < MIN_INLINK_SITES and visits <= 0 and site not in self.known_sites
            pr = math.log(1 + nin) + 0.5 * math.log(1 + visits) + self.authority(d)
            picks.append((-pr, u, d, probation))
        picks.sort()
        out = []
        for _, u, d, probation in picks:
            site = registrable(d)                          # the budget counts per site: subdomains do not multiply it
            if self.spent[(site, day)] >= self.budget(d, probation):
                continue
            self.spent[(site, day)] += 1
            out.append(u)
            if len(out) >= n:
                break
        return out

    def record(self, url, text, links=()):
        """After a read: True if the content is new and worth indexing (and paying), else False."""
        site = registrable(domain_of(url))
        if spam_score(text, links) >= SPAM_BLOCK:
            self.blocked.add(site)
            return False
        h = content_hash(text)
        old = self.history.get(url, {"fetches": 0, "changes": 0, "hash": None})
        self.history[url] = {"fetches": old["fetches"] + 1,
                             "changes": old["changes"] + (1 if old["hash"] not in (None, h) else 0),
                             "hash": h, "time": self.now()}
        self.known_sites.add(site)
        return old["hash"] != h


    def consider_card(self, card):
        """Decision on a site card, before any paid download: "read", or the reason not to: "bad_card", "blocked",
        "unchanged" (same hash as at the last read: nothing is downloaded or paid), "thin", "spam", "duplicate"."""
        if not card_valid(card):
            return "bad_card"
        url = card["url"]
        if registrable(domain_of(url)) in self.blocked:
            return "blocked"
        h = self.history.get(url)
        if h and h["hash"] == card["hash"]:
            return "unchanged"
        if card["size"] < 400:
            return "thin"
        if spam_score(card["title"] + " " + card["desc"] + " " + " ".join(card["topics"]), ()) >= SPAM_BLOCK and card["size"] < 2000:
            return "spam"
        for u, d in self.index.docs.items():
            if u != url and len(card["fp"]) >= 4 and similarity(card["fp"], d.get("fp8", [])) >= DUPLICATE_CARD:
                return "duplicate"
        return "read"

    def after_read(self, card, text, links=()):
        """After the full read: a card that does not fit the content is a lie; authority halves per strike, the third
        strike blocks the site."""
        if card_matches(card, text, links):
            return True
        site = registrable(domain_of(card["url"]))
        self.card_strikes[site] += 1
        if self.card_strikes[site] >= 3:
            self.blocked.add(site)
        return False

# ---------- Site card: a look before the full download ----------
CARD_FP = 8                  # hashes in the card: short, still enough to spot duplicates
CARD_MAX_BYTES = 2400       # with the optional 1 kB icon (base64)
ICON_MAX = 1024
ICON_SIZE = 32


def _sign(key, body):
    return (getattr(key, "sign", None) or key.unterschreiben)(canonical(body))


def links_hash(links):
    return hashlib.sha1("\n".join(sorted({clean_url(l) or "" for l in links})).encode()).hexdigest()[:16]


def content_hash(text):
    return hashlib.sha1(" ".join(tokens(text)).encode()).hexdigest()[:16]


def make_card(key, url, title, description, text, links=(), lang="", topics=(), modified=None, pages=1, icon=None):
    """The signed site card a page publishes (a few hundred bytes). `text` is only used to compute the hashes."""
    body = {"v": 1, "url": clean_url(url), "title": title[:120], "desc": description[:200], "lang": lang[:8],
            "topics": [t[:24] for t in list(topics)[:6]], "size": len(text.encode()), "pages": int(pages),
            "hash": content_hash(text), "fp": fingerprint(text)[:CARD_FP], "links": links_hash(links),
            "modified": int(modified or time.time()), "host": key.id}
    if icon:
        body["icon"] = base64.b64encode(icon).decode()
    return dict(body, sig=_sign(key, body))


def card_valid(c):
    try:
        body = {k: c[k] for k in ("v", "url", "title", "desc", "lang", "topics", "size", "pages", "hash", "fp",
                                  "links", "modified", "host")}
        if "icon" in c:
            body["icon"] = c["icon"]
            if not icon_ok(base64.b64decode(c["icon"], validate=True)):
                return False
        return bool(body["url"] and domain_of(body["url"]) and len(canonical(c)) <= CARD_MAX_BYTES
                    and verify(c["host"], canonical(body), c["sig"]))
    except (KeyError, TypeError, AttributeError, ValueError):
        return False


def icon_ok(raw):
    """The page icon is only a picture: PNG (exactly 32x32, ordinary chunks only) or WebP, at most ICON_MAX bytes.
    Anything else (SVG, scripts, other sizes, trailing data) is refused; the node never renders it as anything but <img>."""
    if not isinstance(raw, bytes) or not 20 < len(raw) <= ICON_MAX:
        return False
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        if raw[12:16] != b"IHDR" or int.from_bytes(raw[16:20], "big") != ICON_SIZE or int.from_bytes(raw[20:24], "big") != ICON_SIZE:
            return False
        pos = 8
        while pos + 8 <= len(raw):                       # only the standard chunks, ending exactly at IEND
            n, kind = int.from_bytes(raw[pos:pos + 4], "big"), raw[pos + 4:pos + 8]
            if kind not in (b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND", b"sRGB", b"gAMA", b"pHYs"):
                return False
            pos += 12 + n
            if kind == b"IEND":
                return pos == len(raw)
        return False
    return raw[:4] == b"RIFF" and raw[8:12] == b"WEBP" and int.from_bytes(raw[4:8], "little") + 8 == len(raw)


def index_page(search, card, text, links=()):
    """Puts a page into the index from its card (snippet and icon from the card) once the read content fits the card.
    Returns the index answer, or "card_mismatch"."""
    if not card_valid(card) or not card_matches(card, text, links):
        return "card_mismatch"
    icon = card.get("icon") if "icon" in card else None
    return search.index.add(card["url"], card["title"], text, links, snippet=card["desc"], icon=icon)


def card_matches(c, text, links=()):
    """The page as really delivered must fit its card (hash of the text, or at least a clearly overlapping fingerprint
    when it has changed a little since; the links hash must match unless the text hash does not either)."""
    if content_hash(text) == c["hash"] and links_hash(links) == c["links"]:
        return True
    return similarity(c["fp"], fingerprint(text)[:CARD_FP]) >= SAME_ENOUGH and c["hash"] != content_hash(text) \
        and abs(len(text.encode()) - c["size"]) <= 0.5 * max(1, c["size"])


DUPLICATE_CARD = 0.8


def fallback_probe(fetch, url, kb=4):
    """No card: ask for the first few kB (Range) and judge by that, before paying for the whole page. Returns the text
    seen, or None when the host cannot do ranges (then the budget rules alone decide)."""
    status, _, raw, _ = fetch(url, kb * 1024)
    return raw.decode("utf-8", "replace") if status in (200, 206) else None
