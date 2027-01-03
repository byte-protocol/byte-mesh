"""BYTE Search (stage 1): a small search in every node, the Google principle without tracking.

Parts (each small, each replaceable):
- Index: inverted index with BM25 (relevance), title weighted higher; kept in a JSON file on the node.
- Link authority: domain rank from a signed ranking bundle (e.g. Common Crawl harmonic centrality) combined with a
  local PageRank over the links this node has crawled itself.
- Search: relevance (BM25, normalised) x (1 + AUTHORITY_WEIGHT x authority), at most PER_DOMAIN hits per domain,
  plus «similar» pages (TF-IDF cosine to the best hits, optional embedding hook).
- Without a query: the top pages by authority (honest label: «rank», or «starter» for the hand-picked fallback list).
- Crawler: polite (robots.txt, crawl delay, size and page caps, a gate for power/Wi-Fi), runs only when asked.
- Mesh: merging of answers of other nodes (reciprocal rank fusion, authority always computed locally) and
  rendezvous hashing for «which node crawls which domain».

Privacy: the index holds public pages only. Queries are never stored, logged or counted; nothing here knows a user.
The product name is only BRAND (changeable in one place).
"""
import gzip
import hashlib
import html
import json
import math
import os
import re
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
import urllib.robotparser
from collections import Counter
from html.parser import HTMLParser

try:                                   # the package is called netz (German) or mesh (English), depending on the checkout
    from .krypto import kanonisch as canonical, pruefen as verify
except ImportError:                    # pragma: no cover
    from .crypto import canonical, verify

BRAND = "BYTE Search"
UA = "BYTE-Search/0.1 (polite crawler; robots.txt respected)"

K1, B = 1.2, 0.75                 # BM25
TITLE_BOOST = 3                   # a title word counts as often as this many body words
AUTHORITY_WEIGHT = 1.5            # final = relevance x (1 + weight x authority), authority in 0..1
PER_DOMAIN = 2                    # at most this many hits per domain in one result list (variety, spam)
MAX_PAGES_PER_DOMAIN = 200        # one site cannot flood the index
MIN_TOKENS = 20                   # thinner pages are not indexed
STUFFING_SHARE = 0.3              # a single word making up more than this share = keyword stuffing, hit penalised
MAX_LINKS = 60                    # outgoing links kept per page
SNIPPET = 200
TOP_DEFAULT = 12
RRF_K = 60

# Hand-picked fallback for the empty search as long as the node has neither ranking data nor an index. Never shown
# as «ranked»: the answer says source = "starter".
STARTER = [
    ("wikipedia.org", "Wikipedia", "The free encyclopedia"),
    ("archive.org", "Internet Archive", "Books, websites, music, video"),
    ("openstreetmap.org", "OpenStreetMap", "Free world map"),
    ("gutenberg.org", "Project Gutenberg", "Free e-books"),
    ("wikimedia.org", "Wikimedia", "Wikipedia's sister projects, free media"),
    ("kiwix.org", "Kiwix", "Offline Wikipedia and more"),
]

STOP = set("""a an and are as at be but by for from has have he her his i if in into is it its of on or she so that the
their them they this to was we were will with you your der die das den dem des ein eine einer eines einem einen und oder
aber ist sind war waren wird werden nicht mit von zu im am auf aus bei für auch wie als dass es er sie wir ihr
""".split())
_WORD = re.compile(r"[^\W_]{2,40}", re.UNICODE)
_DOMAIN = re.compile(r"^(?=.{4,100}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")


def fold(s):
    """Lowercase, accents removed (so «café» finds «cafe», «K\u00f6ln» finds «koln»)."""
    return "".join(c for c in unicodedata.normalize("NFKD", s.lower()) if not unicodedata.combining(c))


def tokens(text):
    return [w for w in _WORD.findall(fold(text)) if w not in STOP and not w.isdigit()]


def domain_of(url):
    try:
        h = (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if h.startswith("www."):
        h = h[4:]
    return h if _DOMAIN.match(h) and not re.fullmatch(r"[0-9.]+", h) else None


def registrable(domain):
    """Rough «site» of a host name: last two labels (three for co.uk-like endings). Good enough for a link graph."""
    p = domain.split(".")
    if len(p) >= 3 and p[-2] in ("co", "com", "org", "net", "ac", "gov") and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def clean_url(url, base=None):
    """http(s) only, no fragment, no login data, no overlong or tracking-laden URLs; None if unusable."""
    try:
        u = urllib.parse.urldefrag(urllib.parse.urljoin(base, url) if base else url)[0]
        p = urllib.parse.urlparse(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or p.username or p.password or len(u) > 300 or not domain_of(u):
        return None
    q = [x for x in urllib.parse.parse_qsl(p.query) if not x[0].lower().startswith(("utm_", "fbclid", "gclid", "sid"))]
    if len(q) > 2:
        return None
    return urllib.parse.urlunparse((p.scheme, p.netloc.lower(), p.path or "/", "", urllib.parse.urlencode(q), ""))


# ---------- Page text ----------
class _Page(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "form", "iframe", "template", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.text, self.links = "", [], []
        self.noindex = self.nofollow = False
        self._skip, self._title = 0, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._title = True
        if tag == "meta" and (a.get("name") or "").lower() in ("robots", "byte-search"):
            c = (a.get("content") or "").lower()
            self.noindex |= "noindex" in c or "none" in c
            self.nofollow |= "nofollow" in c or "none" in c
        if tag in self.SKIP and tag != "head":
            self._skip += 1
        if tag == "a" and a.get("href") and "nofollow" not in (a.get("rel") or "").lower():
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._title = False
        if tag in self.SKIP and tag != "head" and self._skip:
            self._skip -= 1

    def handle_data(self, d):
        if self._title:
            self.title += d
        elif not self._skip:
            self.text.append(d)


def parse_page(raw_html):
    p = _Page()
    try:
        p.feed(raw_html)
    except Exception:   # noqa: BLE001 (broken HTML: take what is there)
        pass
    text = re.sub(r"\s+", " ", " ".join(p.text)).strip()
    return {"title": re.sub(r"\s+", " ", html.unescape(p.title)).strip()[:160], "text": text,
            "links": p.links, "noindex": p.noindex, "nofollow": p.nofollow}


def fingerprint(text):
    """Bottom-k hashes of word triples: a short content fingerprint, two similar pages share most of it."""
    w = tokens(text)
    sh = {hashlib.sha1(" ".join(w[i:i + 3]).encode()).hexdigest()[:12] for i in range(max(1, len(w) - 2))}
    return sorted(sh)[:32]


def similarity(a, b):
    a, b = set(a), set(b)
    return len(a & b) / max(1, min(len(a), len(b)))


# ---------- Index ----------
class Index:
    def __init__(self, path=None):
        self.path = path
        self.docs = {}        # url -> {title, snippet, tf (term -> n), n (length), links (urls), domain, hash, time}
        self.post = {}        # term -> {url: tf}
        self.lock = threading.RLock()
        if path and os.path.exists(path):
            try:
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    self.docs = json.load(f)
                for u, d in self.docs.items():
                    for t, n in d["tf"].items():
                        self.post.setdefault(t, {})[u] = n
            except (OSError, ValueError, KeyError):
                self.docs, self.post = {}, {}

    def save(self):
        if not self.path:
            return
        with self.lock:
            tmp = self.path + ".tmp"
            with gzip.open(tmp, "wt", encoding="utf-8") as f:
                json.dump(self.docs, f, ensure_ascii=False)
            os.replace(tmp, self.path)

    def __len__(self):
        return len(self.docs)

    def clear(self):
        """Forget every indexed page (the data dir changed its network, task 383a). Returns the number dropped."""
        with self.lock:
            n = len(self.docs)
            self.docs, self.post = {}, {}
            if n:
                self.save()
        return n

    def per_domain(self, domain):
        return sum(1 for d in self.docs.values() if d["domain"] == domain)

    def remove(self, url):
        with self.lock:
            d = self.docs.pop(url, None)
            if d:
                for t in d["tf"]:
                    p = self.post.get(t)
                    if p:
                        p.pop(url, None)
                        if not p:
                            del self.post[t]

    def add(self, url, title, text, links=(), snippet=None, icon=None):
        """Returns "added", "updated" or the reason for rejection: "thin", "duplicate", "domain_full", "bad_url"."""
        url = clean_url(url)
        dom = domain_of(url) if url else None
        if not dom:
            return "bad_url"
        body = tokens(text)
        if len(body) < MIN_TOKENS:
            return "thin"
        digest = hashlib.sha1(" ".join(body[:400]).encode()).hexdigest()
        with self.lock:
            if any(d.get("hash") == digest and u != url for u, d in self.docs.items()):
                return "duplicate"
            if url not in self.docs and self.per_domain(dom) >= MAX_PAGES_PER_DOMAIN:
                return "domain_full"
            state = "updated" if url in self.docs else "added"
            self.remove(url)
            tf = Counter(body)
            for w in tokens(title):
                tf[w] += TITLE_BOOST
            out = []
            for l in links:
                c = clean_url(l, url)
                if c and c not in out:
                    out.append(c)
                if len(out) >= MAX_LINKS:
                    break
            self.docs[url] = {"title": title or dom, "snippet": (snippet or text)[:SNIPPET], "icon": icon, "tf": dict(tf), "n": len(body),
                              "links": out, "domain": dom, "hash": digest, "fp8": fingerprint(text)[:8], "time": int(time.time())}
            for t, n in tf.items():
                self.post.setdefault(t, {})[url] = n
            return state

    # --- relevance
    def idf(self, term):
        n, df = len(self.docs), len(self.post.get(term, ()))
        return math.log(1 + (n - df + 0.5) / (df + 0.5))

    def bm25(self, terms):
        """{url: score} for documents that contain at least one query word (OR), better with more of them."""
        scores = {}
        with self.lock:
            if not self.docs:
                return scores
            avg = sum(d["n"] for d in self.docs.values()) / len(self.docs)
            for t in set(terms):
                idf = self.idf(t)
                for u, tf in self.post.get(t, {}).items():
                    d = self.docs[u]
                    s = idf * tf * (K1 + 1) / (tf + K1 * (1 - B + B * d["n"] / avg))
                    scores[u] = scores.get(u, 0) + s
            for u in scores:
                d = self.docs[u]
                top = max(d["tf"].values())
                if top / max(1, d["n"]) > STUFFING_SHARE and d["n"] >= MIN_TOKENS:
                    scores[u] *= 0.3
        return scores

    # --- similarity
    def vector(self, url):
        d = self.docs[url]
        v = {t: (1 + math.log(n)) * self.idf(t) for t, n in d["tf"].items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1
        return {t: x / norm for t, x in v.items()}

    def similar(self, urls, exclude, n=5, embed=None):
        """Pages most like the given ones (centroid of their TF-IDF vectors), not among `exclude`."""
        with self.lock:
            urls = [u for u in urls if u in self.docs]
            if not urls:
                return []
            cen = Counter()
            for u in urls:
                for t, x in self.vector(u).items():
                    cen[t] += x / len(urls)
            keys = [t for t, _ in cen.most_common(25)]
            cand = {u for t in keys for u in self.post.get(t, {})} - set(exclude)
            out = []
            for u in cand:
                v = self.vector(u)
                s = sum(x * v.get(t, 0) for t, x in cen.items())
                out.append((s, u))
            if embed:                                   # optional: semantic similarity from a local embedding model
                c = embed(" ".join(self.docs[u]["title"] + " " + self.docs[u]["snippet"] for u in urls))
                out = [(0.5 * s + 0.5 * _cos(c, embed(self.docs[u]["title"] + " " + self.docs[u]["snippet"])), u)
                       for s, u in out]
            out.sort(key=lambda x: (-x[0], x[1]))
            return [(u, round(s, 4)) for s, u in out[:n] if s > 0.05]


def _cos(a, b):
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b)) / (na * nb) if na and nb else 0.0


# ---------- Link authority ----------
def pagerank(edges, damping=0.85, rounds=40):
    """edges: iterable of (source, target) between sites. Every pair counts once (a link farm gains nothing by
    repeating links); self links do not count. Returns {site: rank}, sum 1."""
    out = {}
    for a, b in set(edges):
        if a != b:
            out.setdefault(a, set()).add(b)
    nodes = set(out) | {b for s in out.values() for b in s}
    if not nodes:
        return {}
    n = len(nodes)
    r = {x: 1 / n for x in nodes}
    for _ in range(rounds):
        dangling = sum(r[x] for x in nodes if x not in out)
        new = {x: (1 - damping) / n + damping * dangling / n for x in nodes}
        for a, targets in out.items():
            share = damping * r[a] / len(targets)
            for b in targets:
                new[b] += share
        r = new
    return r


def read_commoncrawl_ranks(path):
    """Common Crawl host/domain graph ranks (tsv, optionally .gz): columns #harmonicc_pos #harmonicc_val #pr_pos
    #pr_val #host_rev #n_hosts. Returns {domain: position by harmonic centrality}. Harmonic centrality is used rather
    than PageRank: it is harder to inflate with link farms."""
    op = gzip.open if path.endswith(".gz") else open
    ranks = {}
    with op(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            c = line.rstrip("\n").split("\t")
            if len(c) < 5:
                continue
            try:
                pos = int(c[0])
            except ValueError:
                continue
            dom = ".".join(reversed(c[4].split(".")))
            if _DOMAIN.match(dom):
                ranks[dom] = pos
    return ranks


def authority_from_positions(ranks, total=None):
    """Position 1 = best -> 1.0, logarithmic down to 0 (the step between #1 and #10 matters more than 10^6 to 10^6+10)."""
    total = total or max(ranks.values(), default=1)
    lt = math.log(total + 1) or 1
    return {d: round(max(0.0, 1 - math.log(p) / lt), 4) for d, p in ranks.items()}


def sign_ranks(entries, key, source, issued=None):
    """entries {domain: authority 0..1}. Bundle signed with a node key (needs .sign() and .id)."""
    body = {"v": 1, "kind": "ranks", "source": source, "issued": int(time.time() if issued is None else issued),
            "entries": {d: round(float(a), 4) for d, a in sorted(entries.items())}}
    return dict(body, signer=key.id, sig=_sign(key, body))


def _sign(key, body):
    f = getattr(key, "sign", None) or key.unterschreiben
    return f(canonical(body))


def check_ranks(bundle, trusted):
    """True only for a well-formed bundle from a trusted signer with a valid signature."""
    try:
        if bundle["v"] != 1 or bundle["kind"] != "ranks" or bundle["signer"] not in trusted:
            return False
        body = {k: bundle[k] for k in ("v", "kind", "source", "issued", "entries")}
        if not all(_DOMAIN.match(d) and isinstance(a, (int, float)) and not isinstance(a, bool) and 0 <= a <= 1
                   for d, a in body["entries"].items()):
            return False
        return bool(verify(bundle["signer"], canonical(body), bundle["sig"]))
    except (KeyError, TypeError, AttributeError):
        return False


class Authority:
    """Authority of a site 0..1: median of the trusted signers' bundles (one lying signer does not move it),
    blended with the local PageRank of what this node has crawled."""

    LOCAL_SHARE = 0.3

    def __init__(self, trusted=()):
        self.trusted = set(trusted)
        self.bundles = {}     # signer -> bundle (the newest only)
        self.local = {}       # site -> 0..1

    def add_bundle(self, bundle):
        if not check_ranks(bundle, self.trusted):
            return False
        old = self.bundles.get(bundle["signer"])
        if old and old["issued"] >= bundle["issued"]:
            return False
        self.bundles[bundle["signer"]] = bundle
        return True

    def set_local(self, pr):
        """pr: {site: pagerank}; turned into 0..1 by rank percentile (log) so the scale does not depend on graph size."""
        order = sorted(pr, key=lambda s: (-pr[s], s))
        n = max(1, len(order))
        self.local = {s: round(1 - math.log(i + 1) / math.log(n + 1), 4) if n > 1 else 1.0 for i, s in enumerate(order)}

    def external(self, site):
        v = sorted(b["entries"][site] for b in self.bundles.values() if site in b["entries"])
        return v[len(v) // 2] if v else None

    def get(self, domain):
        site = registrable(domain)
        ext, loc = self.external(site), self.local.get(site)
        if ext is not None and loc is not None:
            return (1 - self.LOCAL_SHARE) * ext + self.LOCAL_SHARE * loc
        return ext if ext is not None else (loc if loc is not None else 0.0)

    def top_sites(self, n):
        sites = {s for b in self.bundles.values() for s in b["entries"]} | set(self.local)
        return sorted(((self.get(s), s) for s in sites), key=lambda x: (-x[0], x[1]))[:n]


# ---------- The search ----------
class Search:
    def __init__(self, folder=None, trusted=(), embed=None):
        self.folder = folder
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.index = Index(os.path.join(folder, "index.json.gz") if folder else None)
        self.auth = Authority(trusted)
        self.embed = embed
        self._graph_size = -1
        self._load_bundles()

    def _load_bundles(self):
        p = self.folder and os.path.join(self.folder, "ranks.json")
        if p and os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    for b in json.load(f):
                        self.auth.add_bundle(b)
            except (OSError, ValueError):
                pass

    def add_ranks(self, bundle):
        ok = self.auth.add_bundle(bundle)
        if ok and self.folder:
            with open(os.path.join(self.folder, "ranks.json"), "w", encoding="utf-8") as f:
                json.dump(list(self.auth.bundles.values()), f)
        return ok

    def refresh_graph(self):
        """Local PageRank over the crawled links, only when the index has changed."""
        if len(self.index) == self._graph_size:
            return
        edges = [(registrable(d["domain"]), registrable(domain_of(l)))
                 for d in self.index.docs.values() for l in d["links"] if domain_of(l)]
        self.auth.set_local(pagerank(edges))
        self._graph_size = len(self.index)

    def _hit(self, url, **extra):
        d = self.index.docs[url]
        return dict({"url": url, "title": d["title"], "text": d["snippet"], "domain": d["domain"], "icon": d.get("icon")}, **extra)

    def search(self, query, n=10, similar=5):
        """{hits: [...], similar: [...], source: "index"|"none"}. Without a query use top()."""
        terms = tokens(query)
        if not terms:
            hits = self.top(n)
            return {"hits": hits, "similar": [], "source": hits[0]["source"] if hits else "starter",
                    "indexed": len(self.index), "ranked_sites": len(self.auth.top_sites(10 ** 6))}
        self.refresh_graph()
        rel = self.index.bm25(terms)
        if not rel:
            return {"hits": [], "similar": [], "source": "index", "indexed": len(self.index)}
        best = max(rel.values())
        scored = []
        for u, s in rel.items():
            a = self.auth.get(self.index.docs[u]["domain"])
            scored.append((s / best * (1 + AUTHORITY_WEIGHT * a), u, s / best, a))
        scored.sort(key=lambda x: (-x[0], x[1]))
        hits, per = [], Counter()
        for sc, u, r, a in scored:
            dom = self.index.docs[u]["domain"]
            if per[dom] >= PER_DOMAIN:
                continue
            per[dom] += 1
            hits.append(self._hit(u, relevance=round(r, 3), authority=round(a, 3), score=round(sc, 3)))
            if len(hits) >= n:
                break
        sim = self.index.similar([h["url"] for h in hits[:3]], {h["url"] for h in hits}, similar, self.embed)
        return {"hits": hits, "similar": [self._hit(u, similarity=s) for u, s in sim], "source": "index",
                "indexed": len(self.index)}

    def directory(self, n=500):
        """The list of all domains the node knows, each with its approximate content: title of its best page, the five
        most typical words (topics), a short snippet, number of pages, authority, when it was last read. Sorted by
        authority, then by number of pages. Only what the index keeps (no full copies)."""
        self.refresh_graph()
        by = {}
        for u, d in self.index.docs.items():
            by.setdefault(d["domain"], []).append(u)
        out = []
        for dom, urls in by.items():
            tf = Counter()
            for u in urls:
                tf.update(self.index.docs[u]["tf"])
            df = {t: len(self.index.post.get(t, {})) for t in tf}
            total = max(1, len(self.index.docs))
            score = {t: c * math.log(1 + total / max(1, df[t])) for t, c in tf.items() if len(t) > 3}
            topics = [t for t, _ in sorted(score.items(), key=lambda x: (-x[1], x[0]))[:5]]
            best = min(urls, key=lambda x: (len(x), x))
            d = self.index.docs[best]
            out.append({"domain": dom, "url": best, "title": d["title"], "text": d["snippet"][:SNIPPET], "topics": topics,
                        "pages": len(urls), "icon": d.get("icon"), "authority": round(self.auth.get(registrable(dom)), 3),
                        "read": max(self.index.docs[u].get("time", 0) for u in urls)})
        out.sort(key=lambda x: (-x["authority"], -x["pages"], x["domain"]))
        return out[:n]

    def top(self, n=TOP_DEFAULT):
        """Empty search: the best pages by link authority. One page per site (the one many other sites link to,
        else the shortest URL). Falls back to the hand-picked starter list, labelled as such."""
        self.refresh_graph()
        sites = {}
        for u, d in self.index.docs.items():
            sites.setdefault(registrable(d["domain"]), []).append(u)
        inlinks = Counter()                              # page -> links from other sites
        for d in self.index.docs.values():
            for l in set(d["links"]):
                if domain_of(l) and registrable(domain_of(l)) != registrable(d["domain"]):
                    inlinks[l] += 1
        out = []
        for a, site in self.auth.top_sites(n * 3):
            if a <= 0:
                continue
            if site in sites:
                u = max(sites[site], key=lambda x: (inlinks[x], -len(x), x))
                out.append(dict(self._hit(u), authority=round(a, 3), source="rank"))
            else:                                       # known only from the ranking data: show the site itself
                out.append({"url": "https://" + site + "/", "title": site, "text": "", "domain": site,
                            "authority": round(a, 3), "source": "rank"})
            if len(out) >= n:
                break
        if out:
            return out
        if self.index.docs:               # pages are known but nothing links them yet: list them, newest first, not «ranked»
            seen = set()
            for u, d in sorted(self.index.docs.items(), key=lambda x: (-x[1].get("time", 0), x[0])):
                if d["domain"] not in seen:            # one page per host: services of one node are different hosts
                    seen.add(d["domain"])
                    out.append(dict(self._hit(u), authority=0.0, source="known"))
                if len(out) >= n:
                    break
            return out
        return [{"url": "https://" + d + "/", "title": t, "text": s, "domain": d, "authority": None, "source": "starter"}
                for d, t, s in STARTER[:n]]


# ---------- Mesh: merging answers, who crawls what ----------
def answer_for_peer(search, query, n=8):
    """What this node tells a neighbour: ordered hits without scores (the receiver judges by itself)."""
    r = search.search(query, n, similar=0)
    return [{"url": h["url"], "title": h["title"][:160], "text": h["text"][:SNIPPET]} for h in r["hits"] if "relevance" in h]


def merge(local_hits, peer_lists, authority, n=10, per_peer=10):
    """Reciprocal rank fusion of the local list and the lists of other nodes, then x (1 + weight x authority) with the
    authority computed HERE. Peers' scores are not trusted (and not even asked for). Each peer can contribute at most
    `per_peer` entries; malformed entries and URLs that do not parse are dropped; a URL named by several independent
    peers rises, but a single peer cannot repeat itself (one list = one vote per URL)."""
    votes, info = Counter(), {}
    lists = [[h for h in local_hits]] + [p[:per_peer] for p in peer_lists if isinstance(p, list)]
    for lst in lists:
        seen = set()
        for rank, h in enumerate(lst):
            try:
                u = clean_url(h["url"])
                title, text = str(h.get("title", ""))[:160], str(h.get("text", ""))[:SNIPPET]
            except (KeyError, TypeError, AttributeError):
                continue
            if not u or u in seen:
                continue
            seen.add(u)
            votes[u] += 1 / (RRF_K + rank + 1)
            info.setdefault(u, {"url": u, "title": title or domain_of(u), "text": text, "domain": domain_of(u)})
    ranked = sorted(((v * (1 + AUTHORITY_WEIGHT * authority(info[u]["domain"])), u) for u, v in votes.items()),
                    key=lambda x: (-x[0], x[1]))
    out, per = [], Counter()
    for sc, u in ranked:
        if per[info[u]["domain"]] >= PER_DOMAIN:
            continue
        per[info[u]["domain"]] += 1
        out.append(dict(info[u], authority=round(authority(info[u]["domain"]), 3)))
        if len(out) >= n:
            break
    return out


def responsible(domain, node_ids, me, replicas=2):
    """Rendezvous hashing: of all known nodes, the `replicas` with the highest hash(domain, node) crawl the domain.
    When nodes come or go, only few domains move. True if `me` is one of them."""
    ranked = sorted(node_ids, key=lambda n: hashlib.sha256(f"{domain}|{n}".encode()).digest(), reverse=True)
    return me in ranked[:replicas]


# ---------- Device state (for the crawler's gate) ----------
def power_ok():
    """True when the device is on mains power or has no battery. Best effort without extra packages: Windows
    (GetSystemPowerStatus), Linux/Android (/sys/class/power_supply). Unknown = False on a device with a battery."""
    try:
        if os.name == "nt":
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("pct", ctypes.c_ubyte), ("r", ctypes.c_ubyte),
                            ("a", ctypes.c_ulong), ("b", ctypes.c_ulong)]
            st = Status()
            ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st))
            return st.ac == 1 or st.flag == 128          # on AC, or «no system battery»
        base = "/sys/class/power_supply"
        if not os.path.isdir(base):
            return True
        has_battery = False
        for d in os.listdir(base):
            kind = open(os.path.join(base, d, "type")).read().strip() if os.path.exists(os.path.join(base, d, "type")) else ""
            if kind == "Battery":
                has_battery = True
                p = os.path.join(base, d, "status")
                if os.path.exists(p) and open(p).read().strip() in ("Charging", "Full"):
                    return True
            elif kind in ("Mains", "USB") and os.path.exists(os.path.join(base, d, "online"))                     and open(os.path.join(base, d, "online")).read().strip() == "1":
                return True
        return not has_battery
    except Exception:   # noqa: BLE001
        return False


# ---------- Crawler ----------
def http_fetch(url, limit=1_000_000):
    """(status, content type, bytes, final URL); never raises."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read(limit + 1)[:limit]
            if r.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            return r.status, r.headers.get_content_type(), raw, r.geturl()
    except Exception:   # noqa: BLE001
        return 0, "", b"", url


class Crawler:
    """Polite crawler. Does nothing on its own: `run()` is called by the user's choice and returns when its budget is
    used up. `gate()` is asked before every request («on power and Wi-Fi»); False ends the run at once."""

    def __init__(self, search, fetch=http_fetch, gate=lambda: True, delay=5.0, sleep=time.sleep, clock=time.time,
                 mine=lambda domain: True):
        self.search, self.fetch, self.gate = search, fetch, gate
        self.delay, self.sleep, self.clock, self.mine = delay, sleep, clock, mine
        self.robots, self.last = {}, {}
        self.stats = Counter()

    def _robots(self, url):
        p = urllib.parse.urlparse(url)
        key = p.scheme + "://" + p.netloc
        if key not in self.robots:
            rp = urllib.robotparser.RobotFileParser()
            status, _, raw, _ = self.fetch(key + "/robots.txt")
            if status == 200:
                rp.parse(raw.decode("utf-8", "replace").splitlines())
            elif status in (401, 403):
                rp.disallow_all = True                       # forbidden = keep out
            else:
                rp.parse([])                                 # none = allowed
            self.robots[key] = rp
            self.last[p.netloc] = self.clock()
        return self.robots[key]

    def _wait(self, url, rp):
        host = urllib.parse.urlparse(url).netloc
        d = max(self.delay, float(rp.crawl_delay(UA) or rp.crawl_delay("*") or 0))
        wait = self.last.get(host, 0) + d - self.clock()
        if wait > 0:
            self.sleep(wait)
        self.last[host] = self.clock()

    def run(self, seeds, max_pages=20, max_seconds=None):
        frontier, seen, t0 = [u for u in (clean_url(s) for s in seeds) if u], set(), self.clock()
        while frontier and self.stats["fetched"] < max_pages:
            if not self.gate():
                self.stats["stopped_gate"] += 1
                break
            if max_seconds and self.clock() - t0 > max_seconds:
                break
            url = frontier.pop(0)
            if url in seen or not self.mine(domain_of(url)):
                continue
            seen.add(url)
            rp = self._robots(url)
            if not rp.can_fetch(UA, url):
                self.stats["robots_blocked"] += 1
                continue
            self._wait(url, rp)
            status, ctype, raw, final = self.fetch(url)
            self.stats["fetched"] += 1
            if status != 200 or "html" not in ctype:
                self.stats["skipped"] += 1
                continue
            page = parse_page(raw.decode("utf-8", "replace"))
            if page["noindex"]:
                self.stats["noindex"] += 1
            else:
                self.stats[self.search.index.add(final, page["title"], page["text"], page["links"])] += 1
            if not page["nofollow"]:
                for l in page["links"]:
                    c = clean_url(l, final)
                    if c and c not in seen and c not in frontier:
                        frontier.append(c)
        self.search.index.save()
        return dict(self.stats)
