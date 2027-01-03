"""BYTE Search as a crawler (owner 12.12.2026: "Byte search could scan the whole network like Google ... That way
bytes go to everyone who relays data and to those who host it. In the end it is always the same, data transfer.").

Nobody registers a site by hand. Every hosted site (a Share of kind "page", usually with a name like gartenwelt.byte)
travels as a small signed card through the whole network (sh_karten, mesh/shares.py); every node that hosts sites names
them in its signed offer ("host": {"rate", "sites"}). The crawler of a node:
- sees every site card it knows (its own, republished copies, cards it heard of), finds the hosts in the offers,
- reads the pages of each new or changed site over the BYTE data channel, exactly like the browser: the request goes
  as an onion over the cheapest route, every relay on the way earns its rate (1:1 plus its markup, or free) and the host
  earns its host rate for the bytes it delivers (cfg "host": {"markup", "free"}, standard 1:1), paid by the crawling node,
- indexes the full text under the site's readable address (https://gartenwelt.byte/...) in the local BYTE Search index,
  links inside the site are followed (at most PAGES_PER_SITE html files), unchanged sites are not read again,
- page services of other nodes (cfg services) are read in the same run (node.search_network).
Runs every `every_s` seconds (cfg crawler, standard 600) and soon after a new site card arrived. GET /api/status
"crawler" shows what it did; POST /api/search/crawl runs it now. docs/SEARCH.md section 12.
Since 0.55 (owner 15.12.2026 16:51) only a node that runs a search (cfg "search_service" on, mesh/search_service.py)
crawls: ByteSearch is a service in the network, the browsers of all other devices ask it over BYTE. A paid submission
reads one site at once (`read_now`).
"""
import json
import os
import threading
import time
import urllib.parse

from . import pricing
from . import search as searchmod
from . import shares as sharesmod

FAIR_HOST_MARKUP = 1000   # a host asking more than 1:1 + 1000 % per byte is left out of the host list (the bound every node had until 0.181)

EVERY_S = 600
SITES_PER_RUN = 40
PAGES_PER_SITE = 12
PAGE_MAX = 512 * 1024
SOON_S = 8                  # a new site card: crawl after this many seconds (more cards may follow)
HOST_WAIT_S = 15            # read_now: how long a submitted site may wait for its host's offer
MAX_COST_RUN = 20_000       # BYTE one run may spend at most (cfg crawler.max_cost_run); the rest waits for the next run


def is_site(card):
    return isinstance(card, dict) and "kind:page" in (card.get("topics") or [])


class Crawler:
    def __init__(self, node):
        self.node = node
        self.cfg = node.cfg.get("crawler") or {}
        self.path = os.path.join(node.data_dir, "crawler.json")
        self.lock = threading.Lock()
        self.done = {}            # site id -> {"modified", "pages", "t", "host", "domain"}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.done = json.load(f).get("done", {})
            except (OSError, ValueError):
                self.done = {}
        self.wake_at = None
        self.last = {}
        self.totals = {"runs": 0, "pages": 0, "bytes": 0, "cost": 0}
        self.running = False

    @property
    def on(self):
        """Only a search crawls (cfg search_service on); cfg crawler.on true/false overrides that."""
        c = self.cfg.get("on")
        if c is None:
            return bool((self.node.cfg.get("search_service") or {}).get("on"))
        return c is not False

    # ---------- what is out there
    def sites(self):
        """[(site id, card)] of every public site card this node knows (own, republished, heard of)."""
        out = []
        for sid, it in list(self.node.shares.store.items.items()):
            c = it.get("card")
            if is_site(c) and not it.get("blocked") and sharesmod.card_ok(c):
                out.append((sid, c))
        return out

    def domains(self):
        """site id -> readable name (gartenwelt.byte) from the name records."""
        out = {}
        try:
            for value, dom in self.node.names.aliases().items():
                out[value] = dom
        except Exception:   # noqa: BLE001
            pass
        return out

    def hosts(self, sid, card):
        """Nodes that serve this site: the publisher first, then every node that names it in its offer."""
        me = self.node.signing_key.id
        out = []
        it = self.node.shares.store.items.get(sid) or {}
        if it.get("state") in ("own", "saved") and self.node.shares.store.progress(sid).get("done"):
            out.append(me)
        top = pricing.rate_bp(pricing.BP + FAIR_HOST_MARKUP * pricing.BP_PER_PERCENT)   # the fairness line of a host's rate stays 1:1 + 1000 % (0.182 lowered the OWN markup bound to 100 %, not what others may ask)
        for kid, a in list(self.node.topo.items()):
            h = a.get("host") or {}
            try:
                fair = 0 <= int(h.get("rate", 0)) <= top
            except (TypeError, ValueError):
                fair = False
            if kid != me and fair and sid[:16] in (h.get("sites") or []):   # a host asking more than any markup allows is skipped
                out.append(kid)
        if card.get("host") in out:
            out.remove(card["host"])
            out.insert(1 if out and out[0] == me else 0, card["host"])
        return out

    # ---------- reading
    def fetch(self, host, sid, path):
        """(html text, head, stat): own copy read locally (no transfer, nothing to pay), else over the BYTE channel."""
        if host == self.node.signing_key.id:
            head, raw = self.node.site_file(sid, path)
            return raw.decode("utf-8", "replace"), head, {"bytes": 0, "cost": 0, "route": [self.node.name]}
        r = self.node.browse({"type": "site", "node": host, "sid": sid, "max_response": PAGE_MAX}, path, "raw")
        return r["html"], r["head"], r["stat"]

    def crawl_site(self, sid, card, domain):
        base = f"https://{domain}/" if domain else card["url"].rsplit("/", 1)[0] + "/"
        st = {"pages": 0, "bytes": 0, "cost": 0, "host": None, "error": None, "skipped": {}, "urls": []}
        for host in self.hosts(sid, card):
            try:
                html, head, stat = self.fetch(host, sid, "index.html")
            except Exception as e:   # noqa: BLE001
                st["error"] = str(e)[:160]
                continue
            st["host"] = host
            files = [f for f in head.get("files", []) if f.lower().endswith((".html", ".htm"))]
            queue, seen = ["index.html"], set()
            pages = {"index.html": (html, stat)}
            while queue and len(seen) < PAGES_PER_SITE:   # every fetched page counts, also thin or duplicate ones
                p = queue.pop(0)
                if p in seen:
                    continue
                seen.add(p)
                if p not in pages:
                    try:
                        pages[p] = self.fetch(host, sid, p)[0::2]
                    except Exception as e:   # noqa: BLE001
                        st["error"] = str(e)[:160]
                        continue
                text, stat = pages[p]
                st["bytes"] += int(stat.get("bytes", 0))
                st["cost"] += int(stat.get("cost", 0) or 0)
                pg = searchmod.parse_page(text)
                url = base + ("" if p == "index.html" else p)
                links = [urllib.parse.urljoin(url, x) for x in pg["links"]]
                if pg["noindex"]:
                    st["skipped"]["noindex"] = st["skipped"].get("noindex", 0) + 1
                else:
                    why = self.node.finder.search.index.add(url, pg["title"] or card.get("title", ""), pg["text"], links)
                    if why in ("added", "updated"):
                        st["pages"] += 1
                        st["urls"].append(url)
                    else:   # thin, duplicate, domain_full: the card of the site still shows it
                        st["skipped"][why] = st["skipped"].get(why, 0) + 1
                for x in links:   # links inside the same site, to files the host has
                    if searchmod.domain_of(x) == searchmod.domain_of(url):
                        q = urllib.parse.urlparse(x).path.lstrip("/") or "index.html"
                        if q in files and q not in seen:
                            queue.append(q)
            return st
        st["error"] = st["error"] or "no host of this site is reachable"
        return st

    def read_now(self, sid, card):
        """A submitted site (paid): read it now, whatever the schedule says; the old addresses of the site go first."""
        doms = self.domains()
        dom = doms.get(sid) or doms.get(sid[:16]) or ""
        prev = self.done.get(sid)
        end = time.time() + HOST_WAIT_S   # a site published a moment ago: the host's offer naming it may still be on its way
        while not self.hosts(sid, card) and time.time() < end:
            time.sleep(0.5)
        for u in (prev or {}).get("urls", []):
            self.node.finder.search.index.remove(u)
        st = self.crawl_site(sid, card, dom)
        if st["host"]:
            with self.lock:
                self.done[sid] = {"modified": card.get("modified") or card.get("t") or 0, "pages": st["pages"],
                                  "urls": st["urls"][:PAGES_PER_SITE], "t": int(time.time()), "host": (st["host"] or "")[:16],
                                  "domain": dom, "submitted": True}
                self._save()
        self.node.finder.search.index.save()
        with self.lock:
            for k in ("pages", "bytes", "cost"):
                self.totals[k] += st[k]
        return {"pages": st["pages"], "bytes": st["bytes"], "cost": st["cost"], "error": None if st["pages"] else st["error"],
                "domain": dom}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"done": self.done}, f)
        os.replace(tmp, self.path)

    def run_once(self):
        """One pass over every known site (new or changed ones are read) and the page services of other nodes."""
        if not self.on:
            return {"on": False}
        t0 = time.time()
        res = {"t": int(t0), "sites": 0, "read": 0, "unchanged": 0, "pages": 0, "bytes": 0, "cost": 0, "errors": {}}
        doms = self.domains()
        budget = float(self.cfg.get("max_cost_run", MAX_COST_RUN))
        for sid, card in self.sites()[:SITES_PER_RUN]:
            if res["cost"] >= budget:
                res["budget_reached"] = True
                break
            res["sites"] += 1
            prev = self.done.get(sid)
            mod = card.get("modified") or card.get("t") or 0
            if prev and prev.get("modified") == mod:   # read before (also when every page was thin or a duplicate)
                res["unchanged"] += 1
                continue
            for u in (prev or {}).get("urls", []):   # changed card or a new name: the old addresses go, the new text comes
                self.node.finder.search.index.remove(u)
            st = self.crawl_site(sid, card, doms.get(sid) or doms.get(sid[:16]))
            for k, v in st["skipped"].items():
                res.setdefault("skipped", {})[k] = res.get("skipped", {}).get(k, 0) + v
            if st["pages"]:
                res["read"] += 1
            if st["host"]:   # it was read: not again until the card changes, nothing is paid twice
                self.done[sid] = {"modified": mod, "pages": st["pages"], "urls": st["urls"][:PAGES_PER_SITE], "t": int(time.time()),
                                  "host": (st["host"] or "")[:16],
                                  "domain": doms.get(sid) or doms.get(sid[:16]) or ""}
            elif st["error"]:
                res["errors"][(doms.get(sid) or sid[:12])] = st["error"]
            for k in ("pages", "bytes", "cost"):
                res[k] += st[k]
        try:
            svc = self.node.search_network({"pages": 20})
            res["services"] = {k: svc.get(k) for k in ("services", "indexed", "bytes_full")}
        except Exception as e:   # noqa: BLE001
            res["services"] = {"error": str(e)[:120]}
        self.node.finder.search.index.save()
        with self.lock:
            self.totals["runs"] += 1
            for k in ("pages", "bytes", "cost"):
                self.totals[k] += res[k]
            self._save()
        res["ms"] = round((time.time() - t0) * 1000)
        self.last = res
        if res["read"]:
            self.node.event("search", f"BYTE Search read {res['read']} site{'s' if res['read'] != 1 else ''} "
                            f"({res['pages']} pages, {res['bytes']} B, cost {res['cost']})")
        return res

    # ---------- background
    def wake(self):
        """A new site card arrived: crawl soon."""
        self.wake_at = time.time() + SOON_S

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._loop, daemon=True, name="crawler").start()

    def _loop(self):
        every = max(30, int(self.cfg.get("every_s", EVERY_S)))
        nxt = time.time() + float(self.cfg.get("first_s", 60))
        while self.running and getattr(self.node, "running", True):
            t = time.time()
            if self.on and (t >= nxt or (self.wake_at and t >= self.wake_at)):
                self.wake_at = None
                try:
                    self.run_once()
                except Exception as e:   # noqa: BLE001
                    self.last = {"t": int(t), "error": str(e)[:200]}
                nxt = time.time() + every
            time.sleep(1)

    def state(self):
        return {"on": self.on, "known": len(self.sites()), "indexed": len(self.done), "last": self.last,
                "totals": dict(self.totals)}
