"""BYTE Search «finder»: one question, pages and Shares together, with filters, suggestions while typing and a ranking that
is hard to cheat. Lives in the node (no account, no query log); the app only draws the answer.

Sources
- pages: the BYTE Search index (search.py: BM25 + link authority, read from the page services of the network),
- Shares: the public cards of the Shares store (own, saved, feed); the cards reach every node by gossip, so a Share put into
  the network on one node is found on any other node without asking anybody.

Ranking (per hit, all parts are visible in `why` for tests and for the doc)
  score = relevance x (1 + AUTH x authority + POP x popularity + FRESH x freshness) x spam
  relevance   BM25 over title (x3), text, file names, topics; exact title / all words in title / phrase get a bonus
  authority   link authority of the site (pages only, signed ranking bundles + own PageRank)
  popularity  Reshare signal (see Reshares): log-damped, from receipts of *delivered* copies, weighted by age and
              reliability of both nodes (100 new fake nodes count about 0)
  freshness   1 for today, halves every 60 days
  spam        keyword stuffing, empty text, reported Shares, exact duplicates (same owner + title) lose; at most
              PER_OWNER hits per owner in one list
Reshare receipts: a node that downloaded a Share completely signs {share, seeder, fetcher, bytes}; receipts travel to all
neighbours (flooded once), anybody checks the signature. A receipt counts only with a weight that depends on how long
this node has known the two nodes and on how many *different* fetchers vouch (rings of newcomers vouching for each
other are cut: mutual receipts count a fifth, one seeder's fetchers saturate).
"""
import difflib
import math
import os
import re
import threading
import time
from collections import Counter

from . import rank_guard as RG
from . import search as S
from . import search_select as SEL
from . import shares as SH

KINDS = ("all", "page", "image", "video", "audio", "file")      # the filters of the app (page = «Pages», audio = «Music»)
AUTH, POP, FRESH = 1.5, 0.8, 0.35
PER_OWNER = 6
HALF_LIFE_DAYS = 60
FULL_WEIGHT_DAYS = 14               # a node known this long counts fully (new nodes fade in)
RECEIPT_MAX = 400                   # receipts kept per Share
WEAK_BELOW, WEAK_CAP = 0.25, 0.5       # receivers weaker than this are one crowd that counts at most this much per seeder
DECAY_DAYS = RG.HALF_LIFE_DAYS      # a delivered copy counts half after this many days (a dead Share leaves the top)
NEW_NODE_WEIGHT = 0.04              # a node seen for the first time counts about nothing
SUGGEST_MAX = 8


def short_owner(node_id):
    return (node_id or "?")[:8]


def share_kind(card):
    for t in card.get("topics", []):
        if isinstance(t, str) and t.startswith("kind:"):
            k = t[5:]
            return k if k in ("image", "video", "audio", "page") else "file"
    return "file"


def edit_close(word, vocab):
    m = difflib.get_close_matches(word, vocab, n=1, cutoff=0.72) if len(word) >= 4 else []
    return m[0] if m else None


class Reshares:
    """Receipts for delivered copies and the popularity weight computed from them (Sybil-damped)."""

    def __init__(self, path, now=time.time):
        self.path, self.now = path, now
        self.lock = threading.RLock()
        self.rec = {}            # share id -> {fetcher id: receipt}
        self.seen = {}           # node id -> first time this node saw it
        self.seeds = set()       # trust anchors (own node + configured old nodes); empty = trust walk off (age only)
        self.copies = {}         # original share id -> ids of identical republications (set by the Finder)
        self._tw = None          # cache: node id -> trust weight 0..1, dropped whenever a receipt arrives
        if path and os.path.exists(path):
            try:
                import json
                with open(path, encoding="utf-8") as f:
                    d = json.load(f)
                self.rec, self.seen = d.get("rec", {}), d.get("seen", {})
            except (OSError, ValueError):
                pass

    def save(self):
        if not self.path:
            return
        import json
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"rec": self.rec, "seen": self.seen}, f)
            os.replace(tmp, self.path)

    def see(self, node_id):
        if node_id and node_id not in self.seen:
            self.seen[node_id] = self.now()

    def trust_weights(self):
        """Receiver weight from the trust walk over ALL receipts (who really delivered to whom), started at the seeds.
        Age alone is not enough: aged fakes that only deliver to each other are not connected to the seeds (rank_guard)."""
        if not self.seeds:
            return None
        with self.lock:
            if self._tw is None:
                edges = {}
                for d in self.rec.values():
                    for r in d.values():
                        k = (r["seeder"], r["fetcher"])
                        edges[k] = edges.get(k, 0) + 1
                self._tw = RG.receiver_weights(RG.trust(edges, self.seeds), self.seeds, edges)
            return self._tw

    def node_weight(self, node_id):
        t = self.seen.get(node_id)
        if t is None:
            base = NEW_NODE_WEIGHT
        else:
            days = max(0.0, (self.now() - t) / 86400)
            base = NEW_NODE_WEIGHT + (1 - NEW_NODE_WEIGHT) * min(1.0, days / FULL_WEIGHT_DAYS)
        tw = self.trust_weights()
        if tw is not None and node_id not in self.seeds:
            base = min(base, tw.get(node_id, 0.0))
        return base

    @staticmethod
    def body(r):
        return {k: r[k] for k in ("v", "share", "seeder", "fetcher", "bytes", "time")}

    @staticmethod
    def make(key, share, seeder, nbytes, now=None):
        body = {"v": 1, "share": share, "seeder": seeder, "fetcher": key.id, "bytes": int(nbytes), "time": int(now or time.time())}
        return dict(body, sig=SH._sign(key, body))

    def add(self, r):
        """True when the receipt is new and valid (signature of the fetcher, sane fields, seeder is not the fetcher)."""
        try:
            b = self.body(r)
            if (not re.fullmatch(r"[0-9a-f]{64}", b["share"]) or b["seeder"] == b["fetcher"] or b["bytes"] <= 0
                    or abs(b["time"] - self.now()) > 86400 * 30 or not SH.verify(b["fetcher"], SH.canonical(b), r["sig"])):
                return False
        except (KeyError, TypeError, ValueError):
            return False
        with self.lock:
            d = self.rec.setdefault(b["share"], {})
            if b["fetcher"] in d or len(d) >= RECEIPT_MAX:
                return False
            d[b["fetcher"]] = dict(b, sig=r["sig"])
            self._tw = None
            self.see(b["seeder"]); self.see(b["fetcher"])
            self.save()
        return True

    def _recs(self, sid):
        """Receipts of a Share plus those of its identical copies (one per fetcher): a copy counts for the original."""
        merged = {}
        for s in (sid, *self.copies.get(sid, ())):
            for f, r in self.rec.get(s, {}).items():
                merged.setdefault(f, r)
        return list(merged.values())

    def score(self, sid):
        """Popularity 0..~1 of a Share from the net flow per node: copies a node delivered (out, each weighted by the
        reliability of the receiving node) minus the one copy it received itself (in). Real spreading makes nodes with a clearly
        positive net (1 in, 5 out: branching); chains and rings give every node net ~0; a star of fresh fakes is weighted by the
        near-zero weight of its receivers. Sum over nodes of weight(node) x positive net, then log damping."""
        with self.lock:
            rs = self._recs(sid)
            if not rs:
                return 0.0
            out_w, weak, got = Counter(), Counter(), set()
            for r in rs:
                w = self.node_weight(r["fetcher"])
                fade = 0.5 ** (max(0.0, self.now() - r["time"]) / 86400 / DECAY_DAYS)
                if w >= WEAK_BELOW:
                    out_w[r["seeder"]] += w * fade
                else:
                    weak[r["seeder"]] += w * fade           # hundreds of fresh receivers together count at most WEAK_CAP
                got.add(r["fetcher"])
            for sd, w in weak.items():
                out_w[sd] += min(w, WEAK_CAP)
            total = 0.0
            for n, o in out_w.items():
                net = o - (1.0 if n in got else 0.0)
                if net > 0:
                    total += self.node_weight(n) * math.log2(1 + net)   # one hub that feeds many only gets log credit
        return math.log1p(total) / math.log(1 + 10)       # ~1 when about 10 reliable independent copies were delivered by reliable nodes

    def count(self, sid):
        """The number shown next to the result: copies delivered to independent fetchers (weight >= 0.5 each, rounded)."""
        with self.lock:
            return int(sum(1 for r in self._recs(sid) if self.node_weight(r["fetcher"]) >= 0.5
                           and self.node_weight(r["seeder"]) >= 0.5))


class Finder:
    def __init__(self, node):
        self.node = node
        self.search = S.Search(os.path.join(node.data_dir, "search"), node.cfg.get("search_trusted", []))
        self.frontier = SEL.Frontier(self.search.index, authority=self.search.auth.get)
        self.reshares = Reshares(os.path.join(node.data_dir, "reshares.json"))
        self.reshares.seeds = {node.signing_key.id, *node.cfg.get("search_seeds", [])}
        self.seen_q = {}         # query id -> (time, link): loop protection only, never the words
        self.answers = {}        # own query id -> lists of the neighbours
        self.paid = {}

    # ---------- the unified query ----------
    def _share_docs(self):
        sh = getattr(self.node, "shares", None)
        out = []
        if not sh:
            return out
        st = sh.store
        with st.lock:
            for sid, it in st.items.items():
                card = it.get("card")
                if not card or it.get("blocked") or len(st.reports.get(sid, {})) >= SH.REPORT_LIMIT:
                    continue
                if it.get("manifest") and it["manifest"].get("vis") != "public":
                    continue
                out.append((sid, it, card))
        return self._originals(out)

    def _originals(self, docs):
        """Identical content (same content key in the signed card) is ONE entry: the first one this node learned of is the
        original (ties: older claimed time, then id); the others are republications: they raise the original, have no own
        rank and no own authorship. Slightly changed copies are not detected here (rank_guard.cluster_files does that)."""
        groups = {}
        for d in docs:
            h = d[2].get("hash", "")
            if h.startswith("c:"):
                groups.setdefault(h, []).append(d)
        drop, copies = set(), {}
        for g in groups.values():
            g.sort(key=lambda d: (d[1].get("added", 0), d[2].get("modified", 0), d[0]))
            copies[g[0][0]] = [d[0] for d in g[1:]]
            drop.update(d[0] for d in g[1:])
        self.reshares.copies = copies
        return [d for d in docs if d[0] not in drop]

    @staticmethod
    def _tok(text):
        return S.tokens(text)

    def _share_hits(self, terms, kind):
        docs = self._share_docs()
        if not docs:
            return []
        prepared, df = [], Counter()
        for sid, it, card in docs:
            k = share_kind(card)
            if kind not in ("all", k) and not (kind == "file" and k == "file"):
                continue
            meta = it.get("meta") or {}
            names = " ".join(f["name"] for f in meta.get("files", []))
            title = self._tok(card["title"])
            body = self._tok(card["desc"] + " " + names + " " + " ".join(t for t in card.get("topics", []) if not t.startswith(("kind:", "price:"))))
            tf = Counter(body)
            for w in title:
                tf[w] += S.TITLE_BOOST
            n = max(1, len(body) + len(title))
            prepared.append((sid, it, card, k, tf, n, title))
            for w in tf:
                df[w] += 1
        if not prepared:
            return []
        N, avg = len(prepared), sum(p[5] for p in prepared) / len(prepared)
        hits = []
        for sid, it, card, k, tf, n, title in prepared:
            s = 0.0
            hit_terms = 0
            for t in set(terms):
                f = tf.get(t, 0)
                if not f:
                    # prefix match: «gard» finds «garden» (typing in progress), with a smaller weight
                    f = max((c for w, c in tf.items() if len(t) >= 3 and w.startswith(t)), default=0) * 0.6
                if f:
                    hit_terms += 1
                    idf = math.log(1 + (N - df.get(t, 0) + 0.5) / (df.get(t, 0) + 0.5))
                    s += idf * f * (S.K1 + 1) / (f + S.K1 * (1 - S.B + S.B * n / avg))
            if s <= 0:
                continue
            s *= (hit_terms / max(1, len(set(terms)))) ** 2          # documents that contain all words beat those with some
            tw = set(title)
            if terms and all(t in tw for t in terms):
                s *= 1.5                                   # all words in the title
            if terms and " ".join(terms) == " ".join(title):
                s *= 1.5                                   # the title is exactly the query
            hits.append(self._share_hit(sid, it, card, k, s, tf, n))
        return hits

    def _share_hit(self, sid, it, card, k, rel, tf, n):
        meta = it.get("meta") or {}
        top = max(tf.values()) if tf else 0
        spam = 0.3 if n >= S.MIN_TOKENS and top / max(1, n) > S.STUFFING_SHARE else 1.0
        if n >= S.MIN_TOKENS and len(tf) / max(1, n) < 0.3:
            spam = min(spam, 0.25)                         # the same few words repeated again and again
        if len(self._tok(card["title"])) >= 6:
            spam *= 0.5                                    # a title that is a list of search words
        if len(card["desc"]) < 8 and not meta.get("files"):
            spam *= 0.8                                    # nothing to read: shown further down
        return {"id": sid, "url": "byte-share:" + sid, "title": card["title"], "text": card["desc"], "kind": k, "owner": card["host"],
                "domain": short_owner(card["host"]) + ".share.byte", "icon": card.get("icon"), "size": card.get("size", 0),
                "time": card.get("modified", 0), "source": "share", "price": SH.card_price(card), "mine": it["state"] == "own", "saved": it["state"] == "saved",
                "_rel": rel, "_spam": spam, "_title": self._tok(card["title"])}

    def _page_hits(self, terms, n):
        rel = self.search.index.bm25(terms)
        if not rel:
            return []
        self.search.refresh_graph()
        out = []
        for u, s in rel.items():
            d = self.search.index.docs[u]
            s *= (sum(1 for t in set(terms) if t in d["tf"]) / max(1, len(set(terms)))) ** 2
            out.append({"id": u, "url": u, "title": d["title"], "text": d["snippet"], "kind": "page", "owner": None, "domain": d["domain"],
                        "icon": d.get("icon"), "size": 0, "time": d.get("time", 0), "source": "page", "_rel": s,
                        "authority": round(self.search.auth.get(d["domain"]), 3), "_spam": 1.0,
                        "_title": self._tok(d["title"])})
        return out

    def find(self, q, kind="all", n=20, offset=0, wait=1.0):
        q = (q or "").strip()[:200]
        kind = kind if kind in KINDS else "all"
        terms = self._tok(q)
        if not terms:
            return self.start(kind, n)
        shown_q, corrected = q, None
        hits = self._collect(terms, kind)
        vocab = sorted(set(self.search.index.post) | {w for _, _, c in self._share_docs() for w in self._tok(c["title"] + " " + c["desc"])})
        known = lambda t: t in vocab or any(w.startswith(t) for w in vocab)        # noqa: E731  (a half-typed word is known)
        if len(hits) < 3 or not all(known(t) for t in terms):                        # a word nobody has: probably a typo
            fixed = [t if known(t) else (edit_close(t, vocab) or t) for t in terms]
            if fixed != terms:
                more = self._collect(fixed, kind)
                if more and (len(more) >= len(hits) or not hits):
                    hits, corrected, terms = more, " ".join(fixed), fixed
        peers = self._ask_peers(q, wait) if kind in ("all", "page") and len(hits) < n else []
        if peers:
            have = {h["url"] for h in hits}
            for rank, p in enumerate(peers):
                if p["url"] not in have:
                    hits.append(dict(p, kind="page", source="peer", id=p["url"], icon=None, size=0, time=0, authority=0.0,
                                     _rel=0.0, _spam=1.0, _peer=rank))
        ranked = self._rank(hits, terms)
        total = len(ranked)
        page = ranked[offset:offset + n]
        counts = Counter(h["kind"] for h in ranked)
        return {"hits": [self._out(h) for h in page], "total": total, "counts": dict(counts), "q": q, "corrected": corrected,
                "kind": kind, "indexed": len(self.search.index), "shares": len(self._share_docs()), "source": "finder"}

    def _collect(self, terms, kind):
        hits = []
        if kind in ("all", "page"):
            hits += self._page_hits(terms, 100)
        hits += self._share_hits(terms, kind)          # a published web site is a Share of kind «page»: the filter is inside
        return hits

    def _rank(self, hits, terms):
        if not hits:
            return []
        by_src = {"page": 0.0, "share": 0.0, "peer": 0.0}
        for h in hits:
            by_src[h["source"]] = max(by_src[h["source"]], h["_rel"])
        now = time.time()
        for h in hits:
            rel = h["_rel"] / by_src[h["source"]] if by_src[h["source"]] else 0.0
            if h["source"] == "peer":                      # neighbours' lists: rank order only, never their numbers
                rel = 0.35 / (1 + h["_peer"] * 0.4)
            tw = set(h.get("_title") or [])
            if terms and all(t in tw for t in terms):
                rel = min(1.3, rel * 1.25)             # every word of the query is in the title (same bonus for pages and Shares)
            age = max(0.0, (now - h["time"]) / 86400) if h["time"] else 3650
            fresh = 0.5 ** (age / HALF_LIFE_DAYS) * (0.5 if h["source"] == "page" else 1.0)   # a page's time is only when it was read
            pop = self.reshares.score(h["id"]) if h["source"] == "share" else 0.0
            h["reshares"] = self.reshares.count(h["id"]) if h["source"] == "share" else 0
            h["_pop"] = pop
            auth = h.get("authority") or 0.0
            h["score"] = round(rel * (1 + AUTH * auth + POP * pop + FRESH * fresh) * h["_spam"], 4)
        hits.sort(key=lambda h: (-h["score"], h["title"].lower(), h["url"]))
        out, per, seen_dup, per_dom = [], Counter(), set(), Counter()
        newest = {}
        for h in hits:                                      # «Title» and «Title (copy)» from anybody: only the newest is shown
            k = re.sub(r"\s*[\(\[].*?[\)\]]", "", h["title"]).strip().lower()
            if h["source"] == "share" and (k not in newest or h["time"] > newest[k]["time"]):
                newest[k] = h
        hits = [h for h in hits if h["source"] != "share" or newest[re.sub(r"\s*[\(\[].*?[\)\]]", "", h["title"]).strip().lower()] is h]
        for h in hits:
            key = (h.get("owner") or h["domain"], h["title"].strip().lower())
            if key in seen_dup:
                continue                                    # the same title from the same owner/site: shown once
            seen_dup.add(key)
            owner = h.get("owner") or h["domain"]
            cap = PER_OWNER if h["source"] == "share" else S.PER_DOMAIN
            if per[owner] >= cap:
                continue
            per[owner] += 1
            out.append(h)
        return out

    @staticmethod
    def _out(h):
        d = {k: v for k, v in h.items() if not k.startswith("_")}
        d["why"] = {"relevance": round(h["_rel"], 3), "popularity": round(h.get("_pop", 0.0), 3), "spam": h["_spam"]}
        d["text"] = (d.get("text") or "")[:240]
        return d

    # ---------- empty field ----------
    def start(self, kind="all", n=20):
        """Empty search: Top = pages by link authority and the newest + most reshared public Shares, each as far as the filter says."""
        out = []
        now = time.time()
        if kind in ("all", "page"):
            r = self.search.search("", n)
            for h in r["hits"]:
                out.append(dict(h, id=h["url"], kind="page", owner=None, size=0, time=h.get("time", 0), source="page",
                                score=h.get("authority") or 0.0, reshares=0))
        sh = []
        for sid, it, card in self._share_docs():
            k = share_kind(card)
            if kind not in ("all", k):
                continue
            age = max(0.0, (now - card.get("modified", 0)) / 86400)
            s = 0.5 ** (age / HALF_LIFE_DAYS) + 1.2 * self.reshares.score(sid)
            h = self._share_hit(sid, it, card, k, 1.0, Counter(), 0)
            h.update(score=round(s, 4), reshares=self.reshares.count(sid))
            sh.append(h)
        sh.sort(key=lambda h: (-h["score"], h["title"].lower()))
        per = Counter()
        for h in sh:
            if per[h["owner"]] < PER_OWNER:
                per[h["owner"]] += 1
                out.append(h)
        shares_first = [h for h in out if h["source"] == "share"]
        pages = [h for h in out if h["source"] == "page"]
        mixed = shares_first[: n // 2 + 1] + pages
        mixed += [h for h in shares_first if h not in mixed]
        counts = Counter(h["kind"] for h in mixed)
        starter = bool(pages) and pages[0].get("source") == "starter"
        return {"hits": [self._out(dict(h, _rel=0.0, _spam=1.0)) for h in mixed[:n]], "total": len(mixed), "counts": dict(counts), "q": "",
                "kind": kind, "indexed": len(self.search.index), "shares": len(self._share_docs()), "source": "start", "starter": starter,
                "corrected": None}

    # ---------- suggestions while typing ----------
    def suggest(self, prefix, n=SUGGEST_MAX):
        """Completions for the text typed so far: titles of Shares and pages that contain it, then words of the index
        (the last word is completed). Nothing is stored; the answer is built from what this node already knows."""
        prefix = re.sub(r"\s+", " ", (prefix or "").strip().lower())[:80]
        if len(prefix) < 2:
            return []
        out, seen = [], set()

        def add(text, kind):
            t = text.strip()
            if t and t.lower() not in seen and len(out) < n:
                seen.add(t.lower())
                out.append({"text": t, "kind": kind})
        titles = [(c["title"], share_kind(c), self.reshares.score(sid)) for sid, _, c in self._share_docs()]
        titles += [(d["title"], "page", self.search.auth.get(d["domain"])) for d in self.search.index.docs.values()]
        pw = [fold_s(x) for x in prefix.split()]

        def matches(title):
            """every typed word starts a word of the title (the last one is the word being typed); a title that starts with
            the text comes first."""
            tw = [fold_s(x) for x in self._tok(title)]
            return all(any(w.startswith(x) for w in tw) for x in pw)
        t_hit = [(w, k, p) for w, k, p in titles if matches(w)]
        t_hit.sort(key=lambda x: (not fold_s(x[0]).startswith(fold_s(prefix)), -x[2], len(x[0])))
        for w, k, _ in t_hit[:4]:
            add(w[:70], k)
        head, _, last = prefix.rpartition(" ")
        if last:
            vocab = self.search.index.post
            for t in self._share_docs():
                pass
            words = sorted((w for w in vocab if w.startswith(S.fold(last)) and w != S.fold(last)),
                           key=lambda w: (-len(vocab[w]), len(w), w))[:5]
            sw = Counter(w for _, _, c in self._share_docs() for w in self._tok(c["title"] + " " + c["desc"]) if w.startswith(S.fold(last)) and w != S.fold(last))
            words = [w for w, _ in sw.most_common(5)] + [w for w in words if w not in sw]
            for w in words:
                add((head + " " + w).strip(), "word")
        for w, k, _ in t_hit[4:8]:
            add(w[:70], k)
        return out[:n]

    # ---------- neighbours (pages only: Shares travel as cards) ----------
    def on_message(self, l, header):
        t = header.get("type")
        if t == "search_query":
            rid, q = header.get("rid"), header.get("q")
            if (not rid or not isinstance(q, str) or len(q) > 200 or rid in self.seen_q or len(self.seen_q) > 2000
                    or not self.node.cfg.get("search_peers", True)):
                return
            self.seen_q[rid] = (time.time(), l)             # the words are not kept
            hits = S.answer_for_peer(self.search, q)
            if hits:
                l.send({"type": "search_reply", "rid": rid, "hits": hits})
            if header.get("ttl", 0) > 1:
                for x in list(self.node.links.values()):
                    if x.id != l.id:
                        try:
                            x.send({"type": "search_query", "rid": rid, "q": q, "ttl": header["ttl"] - 1})
                        except OSError:
                            pass
        elif t == "search_reply":
            rid = header.get("rid")
            if rid in self.answers:
                self.answers[rid].append(header.get("hits", [])[:10])
                return
            back = self.seen_q.get(rid)
            if back and back[1].open:
                back[1].send({"type": "search_reply", "rid": rid, "hits": header.get("hits", [])[:10]})
        elif t == "sh_receipt":
            if self.reshares.add(header.get("r") or {}):
                for x in list(self.node.links.values()):
                    if x.id != l.id:
                        try:
                            x.send({"type": "sh_receipt", "r": header["r"]})
                        except OSError:
                            pass

    def _ask_peers(self, q, wait):
        if not self.node.cfg.get("search_peers", True) or not self.node.links or wait <= 0:
            return []
        rid = os.urandom(8).hex()
        self.answers[rid] = []
        for x in list(self.node.links.values()):
            try:
                x.send({"type": "search_query", "rid": rid, "q": q, "ttl": int(self.node.cfg.get("search_ttl", 2))})
            except OSError:
                pass
        time.sleep(wait)
        lists = self.answers.pop(rid, [])
        merged = S.merge([], lists, self.search.auth.get, 12)
        return [{"url": m["url"], "title": m["title"], "text": m["text"], "domain": m["domain"]} for m in merged]


def fold_s(s):
    return S.fold(s)
