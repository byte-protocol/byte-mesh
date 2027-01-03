"""ByteSearch as a service in the BYTE network, not a part of the app (owner 15.12.2026 16:51, task 9c78).

A search is a node like any other that switches «search_service» on: its crawler reads the hosted sites of the network,
it answers search requests over the BYTE data channel and it takes submissions. ByteSearch is the first one: it runs on
its own account «ByteSearch» that buys its name @bytesearch like everybody else (owner 16:52: no special right, no
special fee) and shows its web site at bytesearch.byte. Anybody can run a search of their own (decentral, no monopoly);
it is a service on top of the relay and ledger layers (docs/LAYERS.md), never a part of the core.

The browser of every device (client side, `Engines`):
- keeps a list of searches in the node config (`search_engines`): ByteSearch is in it and selected from the start, like
  Google in an ordinary browser; more are added by picking from a list (searches found in the network, ordinary internet
  searches like Google that open through a gateway) and the selected one can be switched or removed;
- every search goes to the selected search over BYTE and is paid like every delivery: the relays their rate, the search
  its rate for the bytes of the answer (owner 16:56: «every search fetches the hit list from the chosen search service over
  BYTE and pays the (few) bytes for it»). Before 0.55 the browser searched only the local index of its own node:
  nothing went over the network and nothing was paid;
- a search that is the own node answers locally for nothing; a search nobody can reach says so honestly and shows what
  this device itself knows (published cards it holds), marked as such.

Getting found: wait until the crawler of the search finds the site by itself, or submit it (faster). A submission pays
the search as many BYTE as the site has bytes (1 BYTE per byte, at least 1 BYTE), so that the search can fetch and read
the site; the search reads it at once and says how many pages it took in. docs/SEARCH-SERVICE.md.
"""
import base64
import html
import json
import re
import os
import threading
import time
import urllib.parse

from . import names
from . import shares as sharesmod
from . import units
from .balance import Rejected


def _cost_units(stat) -> int:
    """The route's `cost` (node.browse, BYTE as a float) as whole units for the API: every API field counts units,
    units.UNITS_PER_BYTE per BYTE (task 909d: `int(cost)` cut 0.83 BYTE to 0 and the app read whole BYTE as units, showing 1/100)."""
    try:
        return units.to_units(float((stat or {}).get("cost", 0) or 0))
    except (TypeError, ValueError):
        return 0

DEFAULT_ID = "bytesearch"
DEFAULT_HANDLE = "@bytesearch"
DEFAULT_ENGINE = {"id": DEFAULT_ID, "name": "ByteSearch", "kind": "byte", "handle": DEFAULT_HANDLE}
# ordinary internet searches: opened as a page through a gateway (never this device's own internet)
# Web searches run THROUGH A GATEWAY (decision of 15.12.2026, «also Google through a gateway»): the requesting node asks a
# gateway for the engine's hits (form «hits», since 0.74: the gateway reads its result page itself and sends back only the
# list, a few kB instead of the page; an older gateway: form «source», the page without scripts, read here by web_hits) and
# shows them like any BYTE search, with the gateway and the cost. Only searches that really answer are offered (decision of
# 16.12.2026: «make Google work or do not offer it, no empty page»): measured 16.12. (tasks f6a4, 10b2), Google, and
# Startpage which shows Google's results, answer every client without JavaScript with «enablejs» or a proof-of-work page,
# whatever the browser name; Mojeek answers a gateway with a captcha page (0 hits with every browser name); a Google or
# Mojeek already in a list is dropped (REMOVED). Bing answers a desktop browser name with its full list (10 hits, the
# addresses inside bing.com/ck/a links) and a phone/bot name with a short odd one (0-5): the gateway asks it as a desktop
# browser (`ua`). DuckDuckGo (html version) answers plain HTML.
DESKTOP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
WEB_ENGINES = {
    "duckduckgo": {"name": "DuckDuckGo", "url": "https://html.duckduckgo.com/html/?q={q}"},
    "bing": {"name": "Bing", "url": "https://www.bing.com/search?q={q}&setlang=en", "ua": DESKTOP_UA},
}
REMOVED = {"google", "mojeek"}   # engines that cannot answer through a gateway: never offered, dropped from saved lists
WEB_MAX_RESPONSE = 400_000   # bytes a web search may cost at most with form «source» (promised to the gateway and the relays)
HITS_MAX_RESPONSE = 48_000   # form «hits»: the list alone, gzip (30 hits are 4-8 kB); the promise and the balance it needs shrink 8x
HITS_KEEP = 30


def engine_of(url: str):
    """The web engine a result-page address belongs to (the gateway picks the parser and the browser name by it), or None."""
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except ValueError:
        return None
    for k, w in WEB_ENGINES.items():
        if (urllib.parse.urlparse(w["url"]).hostname or "").lower() == host:
            return k
    return None


def gateway_hits(url: str, page: str) -> dict:
    """Form «hits» at the gateway: the hits of an engine's result page as a small list (web_hits), never the page."""
    k = engine_of(url)
    if not k:
        raise ValueError("Not a search engine this gateway reads")
    r = web_hits(k, page)
    return {"engine": k, "hits": r["hits"][:HITS_KEEP], "total": len(r["hits"]), "note": r["note"]}


NO_RESULTS_NOTE = "Bing says it has no results for this search."
NO_RESULTS_TWICE = "Bing said «no results» twice in a row: try again in a moment or search with another engine."
CHALLENGE_NOTE = "The search engine asks for a captcha: it does not answer the gateway right now."


def no_results_page(engine: str, page: str) -> bool:
    """Bing's own «There are no results for …» page (`<li class="b_no">`): it comes for a cookieless desktop browser
    about every fourth time for any query (measured 25.12.2026, task 2e51), the next answer is the full list."""
    return engine == "bing" and 'class="b_no"' in (page or "")


def ask_again(engine: str, page: str, r: dict) -> bool:
    """Should the gateway fetch the engine's page once more? Only Bing's «no results» page without a single hit; a
    captcha page, a JavaScript-only page or a real list are final answers."""
    return not (r or {}).get("hits") and no_results_page(engine, page)


def _clean(t: str) -> str:
    t = re.sub(r"(?s)<[^>]+>", " ", t or "")
    return re.sub(r"\s+", " ", html.unescape(t)).strip()


def _ddg_url(href: str) -> str:
    """//duckduckgo.com/l/?uddg=https%3A%2F%2F… -> the real address."""
    h = html.unescape(href or "")
    m = re.search(r"[?&]uddg=([^&]+)", h)
    if m:
        return urllib.parse.unquote(m.group(1))
    if h.startswith("//"):
        return "https:" + h
    return h


def _bing_url(href: str) -> str:
    """https://www.bing.com/ck/a?…&u=a1aHR0cHM6Ly9… (what Bing gives desktop browsers) -> the real address."""
    h = html.unescape(href or "")
    m = re.search(r"[?&]u=a1([A-Za-z0-9_-]+)", h)
    if m and "bing.com/ck/" in h:
        try:
            return base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return h
    return h


def _hit(url: str, title: str, text: str):
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")) or not title:
        return None
    try:
        dom = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        dom = ""
    return {"url": url, "title": title[:200], "text": text[:300], "domain": dom, "source": "web", "kind": "page"}


def web_hits(engine: str, page: str) -> dict:
    """The hits in an engine's result page (form «source»): {hits: [{url, title, text, domain}], note}. Reads only the
    engine's own markup; a captcha or a «JavaScript required» page gives no hits and a note that says so."""
    page = page or ""
    hits = []
    low = page[:6000].lower()
    if engine == "duckduckgo":
        for m in re.finditer(r'(?s)<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>(.*?)(?=<a[^>]+class="result__a"|<div class="nav-link"|</body)', page):
            sn = re.search(r'(?s)<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', m.group(3))
            h = _hit(_ddg_url(m.group(1)), _clean(m.group(2)), _clean(sn.group(1)) if sn else "")
            if h and "duckduckgo.com" not in h["domain"]:
                hits.append(h)
    elif engine == "bing":
        for m in re.finditer(r'(?s)<li class="b_algo"[^>]*>(.*?)(?=<li class="b_algo"|</ol>|</body)', page):
            block = m.group(1)
            a = re.search(r'(?s)<h2[^>]*>\s*<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', block)
            if a:
                url, title = _bing_url(a.group(1)), a.group(2)
            else:   # the newer layout: the address sits in the site line above, the title alone in <h2>
                u = re.search(r'<a[^>]+href="(https?://(?!www\.bing\.com)[^"]+)"', block)
                t = re.search(r'(?s)<h2[^>]*>(.*?)</h2>', block)
                if not (u and t):
                    continue
                url, title = u.group(1), t.group(1)
            sn = re.search(r'(?s)<div class="b_caption"[^>]*>.*?<p[^>]*>(.*?)</p>', block) or re.search(r'(?s)<p class="b_lineclamp[^"]*"[^>]*>(.*?)</p>', block)
            h = _hit(_bing_url(url), _clean(title), _clean(re.sub(r'(?s)<a[^>]*class="b_algoReadMore".*?</a>', "", sn.group(1))) if sn else "")
            if h and "bing.com" not in h["domain"]:
                hits.append(h)
    elif engine == "mojeek":
        for m in re.finditer(r'(?s)<a[^>]+class="title"[^>]+href="([^"]+)"[^>]*>(.*?)</a>(.*?)(?=<a[^>]+class="title"|</ul>|</body)', page):
            sn = re.search(r'(?s)<p class="s"[^>]*>(.*?)</p>', m.group(3))
            h = _hit(html.unescape(m.group(1)), _clean(m.group(2)), _clean(sn.group(1)) if sn else "")
            if h:
                hits.append(h)
    elif engine == "google":
        for m in re.finditer(r'(?s)<a[^>]+href="/url\?q=([^&"]+)[^"]*"[^>]*>(.*?)</a>', page):
            h = _hit(urllib.parse.unquote(html.unescape(m.group(1))), _clean(m.group(2)), "")
            if h and "google." not in h["domain"]:
                hits.append(h)
    seen, out = set(), []
    for h in hits:
        if h["url"] not in seen:
            seen.add(h["url"])
            out.append(h)
    note = None
    if not out:
        title = _clean((re.search(r"(?is)<title[^>]*>(.*?)</title>", page) or [None, ""])[1]).lower()
        if ("captcha" in title or "captcha" in low[:3000] or "complete this challenge" in low
                or "complete the following challenge" in low or "bots use duckduckgo too" in low):
            # DuckDuckGo (html) answers a busy address with HTTP 202 «Unfortunately, bots use DuckDuckGo too. Please complete
            # the following challenge» (every request but the first from the PC's mobile uplink, 25.12.2026, task 2e51)
            note = CHALLENGE_NOTE
        elif no_results_page(engine, page):
            note = NO_RESULTS_NOTE   # Bing's own «no results» page: the gateway asks once more (internet_exit.prepare)
        elif "update your browser" in low or "enable javascript" in low or "enablejs" in low or len(page) < 3000:
            note = "The search engine answers only browsers with JavaScript: nothing readable through a gateway."
        else:
            note = "No results on the engine's page."
    return {"hits": out, "note": note}
MAX_ENGINES = 8
NAME_ASK_S = 60       # a handle this device does not know: the neighbours are asked about it at most once a minute
SUBMIT_REF = "search_submit:"
ANSWER_MAX = 256 * 1024          # a list of hits (20 with a short text each is about 6 kB)
SUBMIT_WAIT_S = 25               # the submitter waits this long for «read, N pages»; a slower read goes on in the background
HIT_TEXT = 200


def submit_price(size):
    """What a submission costs: 1 BYTE for every byte of the site (owner 15.12. 16:51), at least the smallest receipt."""
    return max(units.MIN_RECEIPT, int(size) * units.UNITS_PER_BYTE)


def submit_reference(sid, nonce):
    return SUBMIT_REF + str(sid)[:16] + ":" + str(nonce)[:24]


def one_per_site(hits, aliases):
    """A read site shows its pages; its card (the published site itself, same title) is not listed beside them a second
    time (owner 15.12. 16:56 saw «Garden World» twice: the card and the read front page)."""
    read = {str(h.get("domain") or "").lower() for h in hits if h.get("source") != "share"}
    out = []
    for h in hits:
        if h.get("source") == "share" and h.get("kind") == "page":
            sid = str(h.get("id", ""))
            dom = aliases.get(sid) or aliases.get(sid[:16]) or ""
            if dom and dom.lower() in read:
                continue
        out.append(h)
    return out


class SearchService:
    """Server side: this node is a search (cfg "search_service": {"on", "title", "handle"})."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "search_service.json")
        self.lock = threading.Lock()
        self.used = {}        # receipt id -> {sid, t}: one submission per receipt
        self.log = []         # the last submissions (shown to the owner)
        self.stats = {"queries": 0, "answer_bytes": 0, "submissions": 0, "submitted_bytes": 0}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    d = json.load(f)
                self.used, self.log = d.get("used", {}), d.get("log", [])[-50:]
                self.stats.update(d.get("stats", {}))
            except (OSError, ValueError):
                pass

    @property
    def cfg(self):
        return self.node.cfg.get("search_service") or {}

    @property
    def on(self):
        return self.cfg.get("on") is True

    def title(self):
        return str(self.cfg.get("title") or "ByteSearch")[:40]

    def handle(self):
        h = str(self.cfg.get("handle") or DEFAULT_HANDLE).strip().lower()
        return h if h.startswith(names.NICK) else names.NICK + h

    def offer(self):
        """The part of the signed offer: «I am a search», my rate for answers, what a submission costs per byte."""
        if not self.on:
            return None
        return {"title": self.title(), "handle": self.handle(), "rate": self.node.host_rate(), "submit": units.UNITS_PER_BYTE}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"used": self.used, "log": self.log[-50:], "stats": self.stats}, f)
        os.replace(tmp, self.path)

    # ---------- answering searches
    def answer(self, a):
        """A search request from the network: the hits of my index (pages under .byte and published content)."""
        if not self.on:
            raise ValueError("This device runs no search")
        q = str(a.get("q", ""))[:200]
        filt = str(a.get("filter", "all"))
        n = max(1, min(int(a.get("n", 20)), 50))
        off = max(0, int(a.get("offset", 0)))
        r = self.node.finder.find(q, filt, n, off, 0)
        kept = one_per_site(r["hits"], self._aliases())
        r["total"] = max(len(kept), int(r.get("total", 0)) - (len(r["hits"]) - len(kept)))
        r["hits"] = [dict(h, text=(h.get("text") or "")[:HIT_TEXT]) for h in kept]
        r["engine"] = {"title": self.title(), "handle": self.handle()}
        raw = json.dumps(r, ensure_ascii=False).encode("utf-8")
        while len(raw) > ANSWER_MAX and r["hits"]:
            r["hits"] = r["hits"][:-1]
            raw = json.dumps(r, ensure_ascii=False).encode("utf-8")
        with self.lock:
            self.stats["queries"] += 1
            self.stats["answer_bytes"] += len(raw)
        return raw

    def _aliases(self):
        try:
            return self.node.names.aliases()
        except Exception:   # noqa: BLE001
            return {}

    # ---------- submissions
    def take_submit(self, a):
        """A site owner (or anybody) pays me to read a site now. The request carries the signed site card and the receipt
        of 1 BYTE per byte of the site, bound to this site and this request."""
        if not self.on:
            raise ValueError("This device runs no search")
        nd = self.node
        card = a.get("card")
        sid = str(a.get("sid", ""))
        if not isinstance(card, dict) or not sharesmod.card_ok(card) or sharesmod.card_share_id(card) != sid:
            raise ValueError("The site card is missing or not valid")
        price = submit_price(card.get("size", 0))
        q, nonce = a.get("fee"), str(a.get("nonce", ""))[:24]
        ok = (isinstance(q, dict) and nd.ledger and q.get("to") == nd.account.id and isinstance(q.get("amount"), int)
              and q.get("reference") == submit_reference(sid, nonce) and nonce)
        if not ok:
            raise ValueError("The submission fee is missing or not for this site")
        if q["amount"] < price:
            raise ValueError(f"Submitting this site costs {units.fmt(price)} BYTE (1 BYTE per byte)")
        rid = f"{q['from']}:{q['counter']}"
        with self.lock:
            again = rid in self.used
        state = "secure"
        if not again:
            try:
                nd.ledger.accept(q, nd.online)
                state = "secure" if q.get("chip") or nd._receipt_secure(rid) else "offline"
            except Rejected as e:
                if e.reason != "offline":
                    raise ValueError(f"The submission fee was not accepted: {e}") from e
                if not nd._fee_covered(q):
                    # an offline fee must be covered by the payer's money in the list (security audit 6373, A6; task 3812):
                    # until 0.129 an empty key filled the search's waiting queue and got its site read for nothing
                    raise ValueError("The submission fee is not covered by the payer's balance")
                state = "offline"     # an offline payment: taken like a friend request fee, shown as unconfirmed
            nd.save_ledger()
            with self.lock:
                self.used[rid] = {"sid": sid[:16], "t": int(time.time())}
                self.stats["submissions"] += 1
                self.stats["submitted_bytes"] += int(card.get("size", 0))
            nd.event("received", f"Site submitted to {self.title()}: {units.fmt(q['amount'])} for "
                                 f"{str(card.get('title', ''))[:40]} ({card.get('size', 0)} B)", amount=q["amount"])
        nd.shares.store.add_card(card)
        box = {}

        def read():
            box["r"] = nd.crawler.read_now(sid, card)
        t = threading.Thread(target=read, daemon=True, name="search-submit")
        t.start()
        t.join(SUBMIT_WAIT_S)
        r = box.get("r")
        entry = {"t": int(time.time()), "sid": sid[:16], "title": str(card.get("title", ""))[:60], "size": int(card.get("size", 0)),
                 "amount": q["amount"], "state": state, "pages": (r or {}).get("pages"), "again": again}
        with self.lock:
            self.log.append(entry)
            self._save()
        out = {"accepted": True, "price": price, "payment": state, "again": again}
        if r is None:
            out.update(reading=True, text=f"{self.title()} is reading the site now")
        else:
            out.update(pages=r["pages"], error=r.get("error"), domain=r.get("domain", ""),
                       text=(f"{self.title()} read {r['pages']} page{'s' if r['pages'] != 1 else ''} of the site"
                             if r["pages"] else f"{self.title()} could not read the site yet: {r.get('error') or 'no page to index'}"))
        return out

    def state(self):
        with self.lock:
            return {"on": self.on, "title": self.title(), "handle": self.handle(), "stats": dict(self.stats),
                    "submissions": list(self.log[-10:]), "crawler": self.node.crawler.state() if self.on else None}


def _old_gateway(x) -> bool:
    """A gateway before 0.74 answers form «hits» with an error about the form (KeyError 'hits' or «unknown form»)."""
    t = str(x)
    return "'hits'" in t or "hits" in t.lower() and "form" in t.lower()


def _short(x) -> str:
    """An error for people: «Balance is not enough … (no credit): up to 404521.16 BYTE promised …» -> the first clause."""
    t = str(x)
    if "Balance is not enough" in t:
        return "not enough BYTE for this search"
    return t[:120]


class Engines:
    """Client side: the searches of this device's browser (cfg "search_engines": {"list": [...], "selected": id})."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "search_submits.json")
        self.lock = threading.Lock()
        self.pending = {}     # "engine node:sid" -> {fee, nonce, t}: a paid submission that did not arrive is sent again
        self._asked = {}      # handle -> time the neighbours were last asked about it (NAME_ASK_S)
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.pending = json.load(f).get("pending", {})
            except (OSError, ValueError):
                self.pending = {}

    def _cfg(self):
        c = self.node.cfg.get("search_engines")
        if not isinstance(c, dict) or not isinstance(c.get("list"), list) or not c["list"]:
            c = {"list": [dict(DEFAULT_ENGINE)], "selected": DEFAULT_ID}
        if any(e.get("id") in REMOVED for e in c["list"]):   # a Google/Mojeek saved before 0.74: gone, the next search is selected
            lst = [e for e in c["list"] if e.get("id") not in REMOVED] or [dict(DEFAULT_ENGINE)]
            c = {"list": lst, "selected": c.get("selected") if any(e["id"] == c.get("selected") for e in lst) else lst[0]["id"]}
        return c

    def _store(self, c):
        self.node.cfg["search_engines"] = c
        self.node.save_cfg()

    def selected(self):
        c = self._cfg()
        return next((e for e in c["list"] if e["id"] == c.get("selected")), c["list"][0])

    # ---------- what is out there
    def network(self):
        """Searches other nodes run (their signed offer says «search»), and my own if I run one."""
        nd = self.node
        topo = dict(nd.topo)
        topo[nd.signing_key.id] = nd.offer()
        out = []
        for kid, a in topo.items():
            s = a.get("search") if isinstance(a, dict) else None
            if isinstance(s, dict):
                out.append({"node": kid, "title": str(s.get("title", ""))[:40] or "Search", "handle": str(s.get("handle", ""))[:40],
                            "rate": int(s.get("rate", 0) or 0), "own": kid == nd.signing_key.id, "name": nd.name_of(kid)})
        return out

    def _wait_for(self, handle, ask):
        """How long a name lookup may wait for the neighbours: 0 (only what this device knows) unless asked for, and then
        once per NAME_ASK_S and handle. A handle nobody holds took 2.2 s for every lookup and the list of searches made
        several of them: «Search with» opened after 4.5 s, a switch took 9-18 s (measured 16.12.2026, task f6a4)."""
        if not ask:
            return 0
        now_ = time.time()
        with self.lock:
            if now_ - self._asked.get(handle, 0) < NAME_ASK_S:
                return 0
            self._asked[handle] = now_
        return 2.0

    def _ask_later(self, handles):
        """Ask the neighbours about handles this device does not know, in the background (the list shows at once; the next
        look has the answer)."""
        todo = [h for h in handles if h and self._wait_for(h, True)]
        if not todo:
            return

        def run():
            for h in todo:
                try:
                    self.node.nick_devices(h, 2.0)
                except Exception:   # noqa: BLE001
                    pass
        threading.Thread(target=run, daemon=True, name="search-names").start()

    def node_of(self, e, ask=True):
        """The device that answers for a search of kind byte: by its handle (the name says which device; a device that only
        claims the handle in its offer is not trusted), or by the device id of a search picked from the list. ask=False:
        only what this device knows (the list of searches never waits for the network)."""
        nd = self.node
        runs = {x["node"]: x for x in self.network()}
        if e.get("node"):
            return e["node"] if e["node"] in runs else None
        h = e.get("handle") or ""
        if nd.search_service.on and nd.search_service.handle() == h:
            mine = nd.names.state(h)
            if mine.get("owner") == nd.account.id or mine.get("status") == "free":
                return nd.signing_key.id
        try:
            devs = nd.nick_devices(h, self._wait_for(h, ask))
        except Exception:   # noqa: BLE001
            devs = []
        devs = [d for d in devs if d in runs]
        if not devs and not ask:
            self._ask_later([h])
        return devs[0] if devs else None

    def state(self):
        c = self._cfg()
        nets = self.network()
        handles = {e.get("handle") for e in c["list"] if e.get("handle")}
        nodes = {e.get("node") for e in c["list"] if e.get("node")}
        out = []
        for e in c["list"]:
            x = dict(e, selected=e["id"] == c.get("selected"))
            if e["kind"] == "byte":
                n = self.node_of(e, ask=False)
                x["reachable"] = bool(n)
                x["own"] = n == self.node.signing_key.id
                if n:
                    s = next((s for s in nets if s["node"] == n), {})
                    x["rate"] = s.get("rate", 0)
            out.append(x)
        choices = []
        for s in nets:
            named = bool(s["handle"]) and (s["own"] or self._owns(s["handle"], s["node"]))
            if s["node"] in nodes or (named and s["handle"] in handles):
                continue
            if named:
                choices.append({"id": s["handle"].lstrip(names.NICK), "name": s["title"], "kind": "byte", "handle": s["handle"],
                                "where": s["handle"][1:] + ".byte", "rate": s["rate"]})
            else:   # a search without a name of its own: by its (anonymous) device name
                choices.append({"id": "node-" + s["node"][:12], "name": s["title"], "kind": "byte", "node": s["node"],
                                "where": s["name"], "rate": s["rate"]})
        for k, w in WEB_ENGINES.items():
            if k not in {e["id"] for e in c["list"]}:
                choices.append(dict({"id": k, "name": w["name"], "kind": "web", "url": w["url"], "where": "Internet · through a gateway"},
                                    **({"blocked": w["blocked"]} if w.get("blocked") else {})))
        for e in out:
            if e.get("kind") == "web" and (WEB_ENGINES.get(e.get("id")) or {}).get("blocked"):
                e["blocked"] = WEB_ENGINES[e["id"]]["blocked"]
        self._ask_later([s["handle"] for s in nets if s["handle"] and not s["own"]])   # names learnt for the next look
        return {"list": out, "selected": c.get("selected"), "choices": choices, "own": self.node.search_service.state()}

    def _owns(self, handle, dev):
        try:
            return dev in self.node.nick_devices(handle, 0)
        except Exception:   # noqa: BLE001
            return False

    # ---------- changing the list (choose, never type)
    def change(self, d):
        c = self._cfg()
        lst = [dict(e) for e in c["list"]]
        sel = c.get("selected")
        if d.get("add"):
            ch = next((x for x in self.state()["choices"] if x["id"] == d["add"]), None)
            if ch is None:
                raise ValueError("This search is not in the list of searches you can add")
            if len(lst) >= MAX_ENGINES:
                raise ValueError(f"At most {MAX_ENGINES} searches")
            lst.append({k: ch[k] for k in ("id", "name", "kind", "handle", "node", "url", "blocked") if ch.get(k)})
            if d.get("select", True):
                sel = ch["id"]
        if d.get("remove"):
            lst = [e for e in lst if e["id"] != d["remove"]]
            if not lst:
                lst = [dict(DEFAULT_ENGINE)]
            if sel == d["remove"]:
                sel = lst[0]["id"]
        if d.get("select") and isinstance(d.get("select"), str):
            if not any(e["id"] == d["select"] for e in lst):
                raise ValueError("Unknown search")
            sel = d["select"]
        if d.get("reset"):
            lst, sel = [dict(DEFAULT_ENGINE)], DEFAULT_ID
        self._store({"list": lst, "selected": sel})
        return self.state()

    # ---------- searching
    def find(self, q, filt="all", n=20, offset=0, engine=None, relays=None):
        """The hits of the selected search, fetched over BYTE and paid. Web searches: the address to open (the app opens it
        through a gateway). Not reachable: what this device itself knows, said so."""
        c = self._cfg()
        e = next((x for x in c["list"] if x["id"] == engine), None) if engine else None
        e = e or self.selected()
        info = {"id": e["id"], "name": e["name"], "kind": e["kind"]}
        if e["kind"] == "web":
            return self._find_web(e, info, q, n, offset, relays)
        nd = self.node
        dev = self.node_of(e)
        if dev == nd.signing_key.id:
            r = nd.finder.find(q, filt, n, offset, 0)
            return dict(r, engine=dict(info, own=True), cost=0, bytes=0)
        why = f"{e['name']} is not in reach right now"
        privacy = None
        if dev:
            req = {"kind": "search", "q": q[:200], "filter": filt, "n": n, "offset": offset}
            try:
                res = nd.browse({"type": "search", "node": dev, "bytes": 2000, "max_response": ANSWER_MAX + 4096}, "", "app", req=req,
                                relays=relays)
                r = json.loads(res["raw"].decode("utf-8"))
                st = res["stat"]
                r.update(engine=dict(info, node=dev[:16], title=(r.get("engine") or {}).get("title", e["name"])),
                         cost=_cost_units(st), bytes=int(st.get("bytes", 0) or 0), route=st.get("route", []),
                         ms=st.get("duration_ms"))
                return r
            except Exception as x:   # noqa: BLE001
                why = f"{e['name']} did not answer: {str(x)[:120]}"
                try:   # too few relays for the Relays setting: the app offers «Search with X relays» once (owner 14.12. 18:19)
                    pv = nd.routes_for("browse", {"type": "search", "node": dev}, 2000, relays).get("privacy") or {}
                    if pv.get("fallback") == "too_few" and pv.get("possible"):
                        privacy = {k: pv.get(k) for k in ("fallback", "possible", "options", "short", "why")}
                except Exception:   # noqa: BLE001
                    pass
        r = nd.finder.find(q, filt, n, offset, 0)   # honest fallback: only what this device holds, never pretending
        out = dict(r, engine=dict(info, unreachable=True), fallback=True, note=why, cost=0, bytes=0)
        if privacy:
            out["privacy"] = privacy
        return out

    def _find_web(self, e, info, q, n, offset, relays):
        """A web search engine, read through a gateway (Internet over BYTE), the hits read out of its page (web_hits). The
        answer looks like a BYTE search: hits, the gateway, bytes, cost, route. Honest when it cannot: engine blocked (Google),
        Internet over BYTE off, no gateway/relays (with «Search with X relays» once), captcha."""
        nd = self.node
        web_url = e["url"].replace("{q}", urllib.parse.quote_plus(q)) if q else ""
        base = {"engine": info, "web_url": web_url, "hits": [], "total": 0, "q": q, "cost": 0, "bytes": 0}
        blocked = e.get("blocked") or (WEB_ENGINES.get(e["id"]) or {}).get("blocked")
        if blocked:
            return dict(base, engine=dict(info, blocked=blocked), note=blocked, blocked=True)
        if not q:
            return base
        # every gateway in reach, cheapest first (node.routes_for lists a route per exit); the next one when one fails (16.12.:
        # the Phone A phone's exit answered «[Errno -3] Try again» for every name, the PC's exit right behind it worked)
        gateways = []
        try:
            for c in (nd.routes_for("browse", {"type": "web"}, 2000, relays).get("list") or []):
                g = (c.get("hops") or [None])[-1]
                if g and g not in gateways:
                    gateways.append(g)
        except Exception:   # noqa: BLE001
            pass
        res, errors, form = None, [], "hits"
        for g in gateways[:4] or [None]:
            # form «hits» first (the gateway reads the page, a few kB come back); a gateway before 0.74 does not know it
            # and says so: then the page itself (form «source», read here)
            for form in ("hits", "source"):
                target = {"type": "web", "bytes": 2000, "max_response": HITS_MAX_RESPONSE if form == "hits" else WEB_MAX_RESPONSE}
                if g:
                    target["node"] = g
                try:
                    res = nd.browse(target, web_url, form, relays=relays)
                    break
                except Exception as x:   # noqa: BLE001
                    if form == "hits" and _old_gateway(x):
                        continue
                    errors.append(f"{nd.name_of(g) if g and hasattr(nd, 'name_of') else 'gateway'}: {_short(x)}")
                    break
            if res is not None:
                break
        if res is None:
            reasons = {x.split(": ", 1)[-1] for x in errors}   # the same reason from every gateway: said once, then who
            if not errors:
                why = f"{e['name']} did not answer"
            elif len(reasons) == 1 and len(errors) > 1:
                one = next(iter(reasons))
                why = one[:1].upper() + one[1:] + " · " + ", ".join(x.split(": ", 1)[0] for x in errors)
            else:
                why = " · ".join(errors)[:300]
            out = dict(base, engine=dict(info, unreachable=True), fallback=True, note=why)
            try:   # too few relays for the Relays setting: the app offers «Search with X relays» once (owner 14.12. 18:19)
                pv = nd.routes_for("browse", {"type": "web"}, 2000, relays).get("privacy") or {}
                if pv.get("fallback") == "too_few" and pv.get("possible"):
                    out["privacy"] = {k: pv.get(k) for k in ("fallback", "possible", "options", "short", "why")}
                    # the chain is the problem, not a gateway: ONE line with the best that is possible over any gateway
                    # (23.12.2026: the phone listed four gateways, «Only 1 of 3», «No relay available», «Only 2 of 3»)
                    out["note"] = " ".join(x for x in (pv.get("short"), pv.get("why")) if x) or why
            except Exception:   # noqa: BLE001
                pass
            return out
        st = res.get("stat") or {}
        if form == "hits":
            try:
                r = json.loads(res.get("html") or "{}")
            except ValueError:
                r = {"hits": [], "note": "The gateway sent no readable list."}
            r["hits"] = [h for h in (_hit(x.get("url"), x.get("title", ""), x.get("text", "")) for x in r.get("hits") or []
                                     if isinstance(x, dict)) if h]   # checked again here: only http(s) hits with a title
        else:
            r = web_hits(e["id"], res.get("html") or "")
        hits = r["hits"][offset:offset + n]
        route = st.get("route") or []
        return dict(base, hits=hits, total=len(r["hits"]), note=r.get("note"), cost=_cost_units(st),
                    bytes=int(st.get("bytes", 0) or 0), route=route, ms=st.get("duration_ms"),
                    gateway=route[-1] if route else None, engine=dict(info, title=e["name"], via="gateway"))

    # ---------- submitting a site
    def _site(self, site):
        """sid of a site from its id or its name (word.byte, @word)."""
        nd = self.node
        s = str(site or "").strip().lower()
        if s.startswith("https://"):
            s = s[8:].split("/")[0]
        items = nd.shares.store.items
        if s in items:
            return s
        if s.startswith(names.NICK):
            s = s[1:] + ".byte"
        if s.endswith(".byte"):
            r = nd.names_resolve(s)
            for t in r.get("targets") or []:
                if t.get("kind") == "content":
                    sid = next((k for k in items if k.startswith(t["value"]) or t["value"].startswith(k[:16])), None)
                    if sid:
                        return sid
        sid = next((k for k in items if k.startswith(s)), None) if len(s) >= 16 else None
        if sid:
            return sid
        raise ValueError("Unknown site: choose one of your published sites")

    def quote(self, site, engine=None):
        nd = self.node
        sid = self._site(site)
        card = (nd.shares.store.items.get(sid) or {}).get("card") or {}
        e = next((x for x in self._cfg()["list"] if x["id"] == engine), None) if engine else self.selected()
        if not e or e["kind"] != "byte":
            raise ValueError("Choose a BYTE search to submit to")
        dev = self.node_of(e)
        size = int(card.get("size", 0))
        own = dev == nd.signing_key.id
        return {"sid": sid, "title": card.get("title", ""), "size": size, "price": 0 if own else submit_price(size),
                "engine": {"id": e["id"], "name": e["name"], "reachable": bool(dev), "own": own},
                "balance": nd._spendable()}

    def submit(self, site, engine=None):
        nd = self.node
        qt = self.quote(site, engine)
        sid = qt["sid"]
        it = nd.shares.store.items.get(sid) or {}
        card = it.get("card")
        if not card:
            raise ValueError("This site has no public card: publish it public first")
        e = next((x for x in self._cfg()["list"] if x["id"] == qt["engine"]["id"]))
        dev = self.node_of(e)
        if not dev:
            raise ValueError(f"{e['name']} is not in reach right now: nothing was paid")
        if dev == nd.signing_key.id:   # my own search: it reads my site now, nothing to pay
            r = nd.crawler.read_now(sid, card)
            return {"accepted": True, "price": 0, "pages": r["pages"], "error": r.get("error"), "own": True,
                    "text": f"Your own search read {r['pages']} page{'s' if r['pages'] != 1 else ''}"}
        acct = (nd.topo.get(dev) or {}).get("account")
        if not nd.ledger or not acct:
            raise ValueError(f"{e['name']} takes no BYTE right now: nothing was paid")
        key = dev[:16] + ":" + sid[:16]
        with self.lock:
            p = self.pending.get(key)
        if p and p.get("price") == qt["price"]:
            q, nonce = p["fee"], p["nonce"]   # paid before, the answer got lost: the same receipt again, never twice
        else:
            nonce = os.urandom(8).hex()
            try:
                q = nd.ledger.pay(acct, qt["price"], submit_reference(sid, nonce))
            except Rejected as x:
                raise ValueError(f"Submitting costs {units.fmt(qt['price'])} BYTE: {x}") from x
            nd.save_ledger()
            nd.event("sent", f"Site submitted to {e['name']}: {units.fmt(qt['price'])} for {qt['title'][:40]} "
                             f"({qt['size']} B, 1 BYTE per byte)", amount=qt["price"])
            with self.lock:
                self.pending[key] = {"fee": q, "nonce": nonce, "price": qt["price"], "t": int(time.time())}
                self._save()
        req = {"kind": "search_submit", "sid": sid, "card": card, "fee": q, "nonce": nonce}
        res = nd.browse({"type": "search", "node": dev, "bytes": len(json.dumps(card)) + 1500, "max_response": 64 * 1024},
                        "", "app", req=req)
        out = json.loads(res["raw"].decode("utf-8"))
        with self.lock:
            self.pending.pop(key, None)
            self._save()
        out.update(engine=e["name"], cost=_cost_units(res["stat"]))
        return out

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"pending": self.pending}, f)
        os.replace(tmp, self.path)
