"""BYTE pages and BYTE Search for guests of the own hotspot who have no app (owner 23.12.2026, task e3d3).

The welcome page (mesh/welcome.py) is what a guest without the app sees on the hotspot. Besides the app download it
shows what this device itself holds, read straight from the device, and a search over this device's own index. Nothing
goes out to the mesh and nothing to the internet for such a guest:
- A site is readable without the app only when this device may give it away: its OWN sites (the owner decides what a
  guest on the owner's hotspot sees), or every hosted site while the host's rate is free (cfg host.free). A copy of
  somebody else's site that the host sells at a rate is never handed out: a guest without the app has no account to pay
  from, so that page comes only through the app, paid per byte (byte-exact receipts, relay wages) like on any device.
- A page that is NOT held here is never fetched for the guest over the mesh: that would be the host paying for the
  guest. The page says so and points to the app.
- Search: the device's own index and its Shares (Finder.find with wait 0: nobody is asked). Hits that are readable
  here open on the device, all others say «in the app».
Guests WITH the app use none of this: they are links of the node and fetch pages over the mesh like every device.
"""
import mimetypes
import re

SID_PREFIX = 16   # a site is addressed by the first 16 characters of its publish id, like in the host offer
GUEST_COUNTERS = ("guest_pages", "guest_bytes")


def _hosted(node):
    try:
        return list(node.hosted_sites(500))
    except Exception:   # noqa: BLE001
        return []


def readable(node):
    """[{sid, id, title, own, name}] sites a guest without the app may read here (see the module text)."""
    try:
        free = int(node.host_rate()) == 0
    except Exception:   # noqa: BLE001
        free = False
    try:
        alias = dict(node.names.aliases())
    except Exception:   # noqa: BLE001
        alias = {}
    out = []
    for sid in _hosted(node):
        try:
            it = node.shares.store.items[sid]
            view = node.shares.store.view(sid, it)
        except Exception:   # noqa: BLE001
            continue
        own = it.get("state") == "own"
        if not (own or free):
            continue
        name = next((t for v, t in alias.items() if str(v) and (sid.startswith(str(v)) or str(v).startswith(sid[:SID_PREFIX]))), "")
        out.append({"sid": sid[:SID_PREFIX], "id": sid, "title": view.get("title") or name or sid[:8], "own": own, "name": name})
    out.sort(key=lambda s: (not s["own"], s["title"].lower()))
    return out


def sid_of(node, prefix):
    """The readable site with this id prefix, or None."""
    p = (prefix or "")[:SID_PREFIX]
    return next((s for s in readable(node) if p and s["sid"] == p), None)


def name_target(node, host):
    """«word.byte» -> (kind, site-or-None, path): `known` = the name points at a site; the site is set when it is
    readable here. Only what this device already knows: nobody is asked."""
    host = (host or "").lower().strip(".")
    if not host.endswith(".byte"):
        return None
    try:
        r = node.names.resolve(host)
    except Exception:   # noqa: BLE001
        return None
    targets = [t for t in (r.get("targets") or []) if isinstance(t, dict) and t.get("kind") == "content"]
    if r.get("status") in ("free", "invalid") or not targets:
        return {"known": False, "site": None, "path": ""}
    value = str(targets[0].get("value", ""))
    site = next((s for s in readable(node) if value.startswith(s["sid"]) or s["id"].startswith(value[:SID_PREFIX])), None)
    return {"known": True, "site": site, "path": r.get("path") or ""}


def mime_of(path):
    m = mimetypes.guess_type(path)[0] or "application/octet-stream"
    return m + ("; charset=utf-8" if m.startswith("text/") or m in ("application/javascript", "application/json", "image/svg+xml") else "")


def read(node, site, path):
    """(content type, bytes) of one file of a readable site; ValueError when there is no such file. Counted."""
    head, raw = node.site_file(site["id"], path)
    c = getattr(node, "counters", None)
    if isinstance(c, dict):
        c["guest_pages"] = c.get("guest_pages", 0) + 1
        c["guest_bytes"] = c.get("guest_bytes", 0) + len(raw)
    return mime_of(head["path"]), raw


# A site's HTML is somebody else's code: it may use its own files and nothing else (no request leaves the page), and it
# runs in an opaque origin, so one site cannot read another one's pages from the same hotspot address.
CSP = ("sandbox allow-scripts allow-forms; default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; "
       "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")


def search(node, q, n=20):
    """[{title, text, site (readable site or None), url}] from the device's own index and Shares; nobody is asked."""
    q = (q or "").strip()[:100]
    if not q:
        return []
    try:
        hits = node.finder.find(q, "all", n, 0, 0)["hits"]
    except Exception:   # noqa: BLE001
        return []
    by_id = {s["id"]: s for s in readable(node)}
    out = []
    for h in hits:
        sid = str(h.get("id", ""))
        site = by_id.get(sid) if h.get("source") == "share" else None
        out.append({"title": str(h.get("title", ""))[:120], "text": str(h.get("text", ""))[:200], "site": site,
                    "domain": re.sub(r"[^a-z0-9.\-]", "", str(h.get("domain", "")).lower())[:80]})
    return out
