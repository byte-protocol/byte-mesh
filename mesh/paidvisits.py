"""Paid visits of BYTE sites, as far as THIS device can prove them, and the Browse start page built from them.

The Browse page of the app shows «Popular in BYTE» (sites ranked by paid visits, not by stars) and «New in BYTE» (the newest
real sites). Only real published sites appear: the public site cards of the network (finder._share_docs: hosted web sites
with an index page, blocked or reported ones and republished copies left out). Nothing is made up, no sample sites.

What counts as a paid visit (one per site and UTC day on each side, kept DAYS days):
  visitor  this device fetched a page of the site over the paid way and paid for it (node.site_fetch: cost > 0, not from
           the visit cache, not an own copy), or the owner paid this device its visit reward («Visitors get paid»: the
           claim was granted for a ticket the owner put into a page it really delivered, mesh/visitpay.py)
  host     this device delivered a page of a site it hosts and the visitor's promise paid its price (request kind «site»
           with a promise > 0), or it paid a visitor its visit reward for such a ticket (visitpay.paid, once per visitor)
A page opened for free (own site, cache, a free host reached directly) is no paid visit: anyone can click for nothing,
paying costs real BYTE, so the count is hard to push up.

HONEST LIMIT: there is no network-wide count of visits yet. Relays carry sealed layers and cannot see which site a page
belongs to, and visits are not gossiped. So this is what this one device saw: its own paid visits plus the paid
deliveries of the sites it hosts. Two devices may rank differently. A network-wide count would need signed visit
receipts that travel like the reshare receipts of finder.py; that is not built. Service level only: no consensus,
round or mint rule is touched.
"""
import json
import os
import threading
import time

DAYS = 30            # the window of the count
LIST_MAX = 12        # rows per list on the start page
HTML = (".html", ".htm")


def day(t=None):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if t is None else t))


def of(node):
    """The node's PaidVisits (created on first use, so node.py needs no init line)."""
    pv = getattr(node, "_paid_visits", None)
    if pv is None:
        pv = node._paid_visits = PaidVisits(getattr(node, "data_dir", None))
    return pv


class PaidVisits:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "paid_visits.json") if data_dir else None
        self.lock = threading.Lock()
        self.seen = {}     # "sid16|day" -> number of paid visits this device saw (visitor side: at most 1)
        self.host = {}     # "sid16|day" -> paid deliveries of a hosted site (host side)
        self.pages = {}    # "sid16|day" -> start or sub pages delivered over the site way, paid or free (the owner's «Visits»)
        self.earn = {}     # "sid16|day" -> units the visitors' promises paid for those deliveries (the owner's «Earned»)
        if self.path and os.path.exists(self.path):
            try:
                d = json.load(open(self.path, encoding="utf-8"))
                self.seen = {str(k): int(v) for k, v in (d.get("seen") or {}).items()}
                self.host = {str(k): int(v) for k, v in (d.get("host") or {}).items()}
                self.pages = {str(k): int(v) for k, v in (d.get("pages") or {}).items()}
                self.earn = {str(k): int(v) for k, v in (d.get("earn") or {}).items()}
            except (OSError, ValueError, TypeError, AttributeError):
                self.seen, self.host, self.pages, self.earn = {}, {}, {}, {}

    def _prune(self):
        keep = {day(time.time() - 86400 * i) for i in range(DAYS)}
        self.seen = {k: v for k, v in self.seen.items() if k.rsplit("|", 1)[-1] in keep}
        self.host = {k: v for k, v in self.host.items() if k.rsplit("|", 1)[-1] in keep}
        self.pages = {k: v for k, v in self.pages.items() if k.rsplit("|", 1)[-1] in keep}
        self.earn = {k: v for k, v in self.earn.items() if k.rsplit("|", 1)[-1] in keep}

    def save(self):
        if not self.path:
            return
        with self.lock:
            self._prune()
            d = {"seen": self.seen, "host": self.host, "pages": self.pages, "earn": self.earn}
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    # ---------- recording (called by the node) ----------
    def visited(self, sid, stat):
        """Visitor: node.site_fetch loaded a page of `sid`; counts once a day when it was really paid."""
        stat = stat or {}
        try:
            paid = float(stat.get("cost") or 0) > 0
        except (TypeError, ValueError):
            paid = False
        if not paid or stat.get("cached") or stat.get("own"):
            return False
        k = f"{str(sid)[:16]}|{day()}"
        with self.lock:
            if self.seen.get(k):
                return False
            self.seen[k] = 1
        self.save()
        return True

    def served(self, sid, path, promise):
        """Host: this device delivered page `path` of the hosted site `sid` and the promise paid its price."""
        try:
            units = int(promise or 0)
        except (TypeError, ValueError):
            units = 0
        p = str(path or "index.html").lower()
        if not sid or not (p.endswith(HTML) or p.endswith("/")):
            # a picture or style of a page: no extra visit, but what it paid is the owner's earning from that site
            if sid and units > 0:
                k = f"{str(sid)[:16]}|{day()}"
                with self.lock:
                    self.earn[k] = self.earn.get(k, 0) + units
                self.save()
            return False
        k = f"{str(sid)[:16]}|{day()}"
        with self.lock:
            self.pages[k] = self.pages.get(k, 0) + 1
            if units > 0:
                self.host[k] = self.host.get(k, 0) + 1
                self.earn[k] = self.earn.get(k, 0) + units
        self.save()
        return units > 0

    def _rewards(self, node):
        """The visit rewards of «Visitors get paid» as paid visits: ({"sid16|day": n} as owner, {"sid16|day": 1} as
        visitor). Owner: visitpay.paid holds two keys (account and device) per paid visitor; visitor: visitpay.asked
        with a granted claim."""
        vp = getattr(node, "visitpay", None)
        owner, visitor = {}, {}
        if vp is None:
            return owner, visitor
        try:
            with vp.lock:
                paid, asked = dict(vp.paid), dict(vp.asked)
        except Exception:   # noqa: BLE001 - an older visitpay: no rewards
            return owner, visitor
        per = {}
        for k in paid:
            parts = k.split("|")
            if len(parts) == 3:
                per.setdefault(f"{parts[0]}|{parts[2]}", set()).add(parts[1])
        for k, who in per.items():
            owner[k] = max(1, (len(who) + 1) // 2)
        for k, v in asked.items():
            if isinstance(v, dict) and v.get("state") in ("asked", "paid"):
                visitor[k] = 1
        return owner, visitor

    def counts(self, node=None):
        """{sid16: paid visits in the last DAYS days} as this device saw them. Per site and day: the own visit (paid way
        or reward, the same visit counts once) plus the host side (paid deliveries or rewards paid, the larger one: a
        rewarded visitor also fetched a page, so the two are not added)."""
        keep = {day(time.time() - 86400 * i) for i in range(DAYS)}
        owner, visitor = self._rewards(node) if node is not None else ({}, {})
        with self.lock:
            out = {}
            for k in set(self.seen) | set(self.host) | set(owner) | set(visitor):
                sid, d = k.rsplit("|", 1)
                if d not in keep:
                    continue
                n = max(self.seen.get(k, 0), visitor.get(k, 0)) + max(self.host.get(k, 0), owner.get(k, 0))
                if n > 0:
                    out[sid] = out.get(sid, 0) + n
        return out


def mine(node):
    """What the owner sees on «My sites»: {sid16: {"visits": pages delivered over the site way in the last DAYS days,
    "paid": of them paid, "earned": units the visitors' promises paid, "today": pages today}} for the sites this device
    served. Visits are what THIS device delivered (the honest limit above): a page read from a free copy elsewhere is not in it."""
    pv = of(node)
    keep = {day(time.time() - 86400 * i) for i in range(DAYS)}
    today = day()
    out = {}
    with pv.lock:
        for k in set(pv.pages) | set(pv.host) | set(pv.earn):
            sid, d = k.rsplit("|", 1)
            if d not in keep:
                continue
            o = out.setdefault(sid, {"visits": 0, "paid": 0, "earned": 0, "today": 0})
            n = max(pv.pages.get(k, 0), pv.host.get(k, 0))
            o["visits"] += n
            o["paid"] += pv.host.get(k, 0)
            o["earned"] += pv.earn.get(k, 0)
            if d == today:
                o["today"] += n
    return {"sites": out, "days": DAYS}


def home(node, n=LIST_MAX):
    """The Browse start page: {"popular": [...], "new": [...], "sites": total, "counted": what the numbers mean}.
    popular = sites with at least one paid visit, most paid visits first (ties: newer first); new = the newest sites that
    are not already in popular. Each hit is the finder's row (id, title, text, time, host ...) plus `visits`."""
    fd = getattr(node, "finder", None)
    sites = []
    if fd is not None:
        try:
            r = fd.start("page", 500)
            sites = [h for h in r.get("hits", []) if h.get("source") == "share" and h.get("kind") == "page"]
        except Exception:   # noqa: BLE001 - no index yet: no sites
            sites = []
    c = of(node).counts(node)
    for h in sites:
        h["visits"] = int(c.get(str(h.get("id", ""))[:16], 0))
    pop = sorted([h for h in sites if h["visits"] > 0], key=lambda h: (-h["visits"], -int(h.get("time") or 0), h.get("title", "")))[:n]
    shown = {h["id"] for h in pop}
    new = sorted([h for h in sites if h["id"] not in shown], key=lambda h: (-int(h.get("time") or 0), h.get("title", "")))[:n]
    return {"popular": pop, "new": new, "sites": len(sites), "days": DAYS,
            "counted": "paid visits this device saw in the last 30 days (its own paid visits and paid deliveries of the sites it hosts)"}
