"""BYTE Shares: own content (song, video, picture, document, folder) put into the BYTE network.

Words (one place, the UI and the docs read the same names): a published piece of content is a «Share», handing it on to
other people is «Forward». Change NAMES and the texts follow; nothing else in the code depends on the words.

How it works
- Content addressing: every file is cut into CHUNK-sized pieces, each piece is named by its SHA-256. The manifest lists
  the pieces per file; the Share id is the SHA-256 of the signed part of the manifest (a Merkle-style root: one hash
  over all piece hashes). Every piece is checked on arrival, so no relay can alter anything.
- Visibility: public (announced in the feed with a signed card), contacts / private link (all pieces and the title are
  sealed with a random key that only travels in the link; relays and seeders only ever see ciphertext).
- Distribution: every node that has pieces serves them (owner, everybody who saved the Share = seeder, and relays that
  cache what passes by). Requests are asked of the neighbours and passed on with a time-to-live; pieces come back along
  the same way. Works over every link of the node (Wi-Fi, Bluetooth PAN, cable), also without internet.
- Resume: downloaded pieces stay on disk; an interrupted download continues with the missing ones only.
- Offline hand-over: `export_bundle` / `import_bundle` pack a Share into one file (stick, Bluetooth file transfer).
- Card: a public Share publishes the same signed card as a web page (search_select.make_card, BYTE Search), so BYTE Search
  finds Shares and the simulated credit for the creator uses the same receipt code (see `simulate_credit`).
- Rights: only own or permitted content; every Share can be reported (hidden locally at once, hidden for everybody
  once REPORT_LIMIT different nodes reported it).
"""
import base64
import hashlib
import json
import mimetypes
import os
import re
import threading
import time
import zipfile
from collections import Counter

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import units

try:                                   # the package is called netz (German) or mesh (English), depending on the checkout
    from .krypto import kanonisch as canonical, pruefen as verify, zufall as random_bytes
except ImportError:                    # pragma: no cover
    from .crypto import canonical, verify, random_bytes

try:                                   # envelope for the buyer (priced Shares), English tree only
    from .crypto import seal as seal_to
    from .balance import Rejected
except ImportError:                    # pragma: no cover
    seal_to = Rejected = None

try:                                   # the shared signed card (BYTE Search); without it Shares work, just no feed
    from . import search_select as sel
except ImportError:                    # pragma: no cover
    sel = None

NAMES = {"share": "Share", "shares": "Shares", "forward": "Forward", "report": "Report"}
NOTICE = ("Only share content that is yours or that you are allowed to share. "
          "Anybody can report a Share; reported Shares are hidden.")

CHUNK = 256 * 1024
MAX_SHARE_BYTES = 8 * 1024 ** 3
MAX_FILES = 2000
SITE_FILES = 500                      # a whole web site (topic «site:<name>»): the same bounds as Publish in the app (hosting.js
SITE_MAX_BYTES = 25 * 1024 ** 2       # SITE_FILES / SITE_MAX); until 1.1.2027 only the app checked them, the node took up to 8 GB
VISIBILITIES = ("public", "contacts", "private", "paid")
# Price in ledger units (mesh/units.py: the unit of the network, 10^8 or 100 per BYTE). Until 14.12.2026 this said 1000 units per BYTE while the
# ledger paid the number as whole BYTE: a «0.10 BYTE» page charged 100 BYTE (W23, report 333a). The steps are 1 / 5 / 10 BYTE
# since a receipt is at least 1.00 BYTE (units.MIN_RECEIPT): no price under 1 BYTE, the app offers a custom amount from 1 up.


@units.on_change
def _rescale():
    """The price constants follow the unit of the network (units.apply, task 44bc)."""
    global UNITS_PER_BYTE, PRICE_STEPS, MIN_PRICE, MAX_PRICE
    UNITS_PER_BYTE = units.UNITS_PER_BYTE
    PRICE_STEPS = (0, 1 * UNITS_PER_BYTE, 5 * UNITS_PER_BYTE, 10 * UNITS_PER_BYTE)   # Free / 1 / 5 / 10 BYTE
    MIN_PRICE = units.MIN_RECEIPT
    MAX_PRICE = 1000 * UNITS_PER_BYTE


UNLOCK_TTL = 3
LINK_RE = re.compile(r"byte-share:([0-9a-f]{64})(?:#([A-Za-z0-9_-]{43}))?")
FEED_MAX = 500
REPORT_LIMIT = 3
CACHE_MB_DEFAULT = 256
PARALLEL = 4
TTL = 3


class ShareError(Exception):
    pass


def link_send(l, head, raw=b""):
    """The node's link class is called senden/send, offen/open depending on the checkout (German or English)."""
    (getattr(l, "send", None) or l.senden)(head, raw)


def link_open(l):
    return getattr(l, "open", None) if hasattr(l, "open") else l.offen


def kind_of(mime):
    m = (mime or "").split("/")[0]
    return m if m in ("audio", "video", "image", "text") else "file"


def guess_mime(name):
    t = mimetypes.guess_type(name)[0]
    if t:
        return t
    return {".md": "text/markdown", ".flac": "audio/flac", ".opus": "audio/ogg", ".m4a": "audio/mp4"}.get(os.path.splitext(name)[1].lower(), "application/octet-stream")


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _nonce(fi, ci):
    return fi.to_bytes(4, "big") + ci.to_bytes(8, "big")


def _sign(key, body):
    return (getattr(key, "sign", None) or key.unterschreiben)(canonical(body))


def make_link(sid, key=None):
    return f"byte-share:{sid}" + (f"#{b64u(key)}" if key else "")


def parse_link(text):
    """(id, key or None) from a link in any text, or None."""
    m = LINK_RE.search(text or "")
    return (m.group(1), unb64u(m.group(2)) if m.group(2) else None) if m else None


def files_from_path(path):
    """[(relative name, absolute path)] for a file or a whole folder (names keep the folder structure, «/»)."""
    path = os.path.abspath(path)
    if os.path.isfile(path):
        return [(os.path.basename(path), path)]
    base, out = os.path.dirname(path), []
    for root, _, names in os.walk(path):
        for n in sorted(names):
            p = os.path.join(root, n)
            out.append((os.path.relpath(p, base).replace(os.sep, "/"), p))
    return sorted(out)


def check_icon(raw):
    """Optional 32x32 picture, at most 1 KB (the same test as the card icon of BYTE Search)."""
    if sel is None:
        return len(raw) <= 1024
    return sel.icon_ok(raw)


def valid_manifest(m, sid=None):
    """Well-formed, signed by its owner, and (if given) matching the id that was asked for."""
    try:
        body = {k: m[k] for k in ("v", "owner", "created", "vis", "files", "meta")}
        if m["v"] != 1 or body["vis"] not in VISIBILITIES or not isinstance(body["files"], list):
            return False
        if not 0 < len(body["files"]) <= MAX_FILES or sum(f["size"] for f in body["files"]) > MAX_SHARE_BYTES:
            return False
        sealed = body["vis"] != "public"
        if body["vis"] == "paid":
            pr = body["meta"]
            if not (isinstance(pr.get("price"), int) and MIN_PRICE <= pr["price"] <= MAX_PRICE
                    and re.fullmatch(r"[0-9a-f]{64}", str(pr.get("pay_to", "")))):
                return False
        for f in body["files"]:
            per = CHUNK + (16 if sealed else 0)
            if not isinstance(f["size"], int) or f["size"] < 0 or len(f["chunks"]) != -(-f["size"] // CHUNK):
                return False
            if not all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in f["chunks"]) or per < 1:
                return False
        if sid and sha(canonical(body)) != sid:
            return False
        return bool(verify(body["owner"], canonical(body), m["sig"]))
    except (KeyError, TypeError, AttributeError):
        return False


def manifest_id(m):
    return sha(canonical({k: m[k] for k in ("v", "owner", "created", "vis", "files", "meta")}))


def content_key(m):
    """Hash of the CONTENT of a Share (the chunk hashes of its files, names and texts ignored): the same files published
    again, by anybody, give the same key. Used so a copy counts for the original, not as a new entry."""
    return "c:" + sha(canonical(sorted(f["chunks"] for f in m["files"])))


def total_size(m):
    return sum(f["size"] for f in m["files"])


def chunk_count(m):
    return sum(len(f["chunks"]) for f in m["files"])


def _seal(key, data):
    n = random_bytes(12)
    return n + ChaCha20Poly1305(key).encrypt(n, data, b"BYTE-share-meta")


def _unseal(key, blob):
    return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], b"BYTE-share-meta")


def make_share_card(key, share_id, meta, total, count, content=None):
    """The signed card of a public Share: exactly the site card of BYTE Search (search_select.make_card), with the real
    size of the content, the Share id in the address and the file names in the text it is computed from."""
    if sel is None:
        raise ShareError("card module (BYTE Search) is not installed")
    text = card_text(meta)
    url = f"https://{share_id[:20]}.share.byte/{share_id}"
    kinds = Counter(kind_of(f["mime"]) for f in meta.get("files", []))
    kind = max(kinds, key=lambda k: (k in ("video", "audio", "image"), kinds[k])) if kinds else "file"   # a clip with a cover stays a clip
    if any(f["name"].lower().rsplit("/", 1)[-1] == "index.html" for f in meta.get("files", [])):
        kind = "page"                                       # a whole web site: published and republished like any other files
    tags = ["kind:" + kind] + (["price:%d" % meta["price"]] if meta.get("price") else [])   # the price tag is signed with the card
    c = sel.make_card(key, url, meta["title"], meta["text"], text, links=(), lang=meta.get("lang", ""),
                      topics=tags + [x for x in meta.get("topics", ()) if not str(x).startswith(("kind:", "price:"))], modified=meta.get("created"), pages=count,
                      icon=base64.b64decode(meta["icon"]) if meta.get("icon") else None)
    body = {k: v for k, v in c.items() if k != "sig"}
    body["size"] = int(total)
    if content:
        body["hash"] = content                              # signed field of the card: here the content key of the files
    return dict(body, sig=_sign(key, body))


def card_price(card):
    """Price tag of a card in units (0 = free), read from the signed topics."""
    for t in (card or {}).get("topics", []):
        if str(t).startswith("price:") and str(t)[6:].isdigit():
            return int(t[6:])
    return 0


def card_text(meta):
    return " ".join([meta["title"], meta["text"]] + [f["name"] for f in meta["files"]])


def card_share_id(card):
    m = re.fullmatch(r"https://[a-z0-9]+\.share\.byte/([0-9a-f]{64})", card.get("url", ""))
    return m.group(1) if m else None


def site_of(card):
    """The site name a card stands for (signed topic «site:<name>», set by Publish in the app), or None."""
    for t in (card or {}).get("topics", []) or []:
        if isinstance(t, str) and t.startswith("site:") and len(t) > 5:
            return t[5:]
    return None


def card_ok(card):
    return bool(sel and card_share_id(card) and sel.card_valid(card))


def simulate_credit(ledger, host_key, searcher_key, card, text):
    """SIMULATION ONLY: BYTE Search read the Share's card (and text): the creator gets a receipt in the BYTE Search
    pay ledger (search_pay.PayLedger); nothing real is paid or created."""
    from . import search_pay
    return ledger.submit(search_pay.make_receipt(host_key, searcher_key, card["url"], text), int(time.time() // 86400))


class Builder:
    """Collects a Share piece by piece (also for uploads from the app in parts)."""

    def __init__(self, store, vis, key=None, price=0, pay_to=None):
        if vis not in VISIBILITIES:
            raise ShareError("unknown visibility")
        if vis == "paid" and not (isinstance(price, int) and MIN_PRICE <= price <= MAX_PRICE and pay_to):
            raise ShareError("a price between %s and %d BYTE is needed (in units of 0.01: %d to %d)"
                             % (units.fmt(MIN_PRICE), MAX_PRICE // UNITS_PER_BYTE, MIN_PRICE, MAX_PRICE))
        self.store, self.vis, self.price, self.pay_to = store, vis, price, pay_to
        self.key = (key or random_bytes(32)) if vis != "public" else None
        self.files, self.names, self.mimes = [], [], []
        self.buf, self.cur, self.total = bytearray(), None, 0
        self.lock = threading.Lock()
        self.touched = time.time()

    def start(self, name, mime=None):
        with self.lock:
            self._end()
            name = name.replace("\\", "/").strip("/")[:240]
            if not name or ".." in name.split("/"):
                raise ShareError("bad file name")
            if len(self.files) >= MAX_FILES:
                raise ShareError("too many files")
            self.cur = {"size": 0, "chunks": []}
            self.names.append(name)
            self.mimes.append(mime or guess_mime(name))

    def write(self, data):
        with self.lock:
            if self.cur is None:
                raise ShareError("no open file")
            self.touched = time.time()
            self.total += len(data)
            if self.total > MAX_SHARE_BYTES:
                raise ShareError("Share too large")
            self.buf.extend(data)
            while len(self.buf) >= CHUNK:
                self._emit(bytes(self.buf[:CHUNK]))
                del self.buf[:CHUNK]

    def _emit(self, plain):
        ci = len(self.cur["chunks"])
        data = ChaCha20Poly1305(self.key).encrypt(_nonce(len(self.files), ci), plain, b"BYTE-share") if self.key else plain
        h = sha(data)
        self.store.put_raw(h, data)
        self.cur["chunks"].append(h)
        self.cur["size"] += len(plain)

    def _end(self):
        if self.cur is None:
            return
        if self.buf:
            self._emit(bytes(self.buf))
            self.buf.clear()
        self.files.append(self.cur)
        self.cur = None

    def finish(self, title, text="", icon=None, lang="", topics=()):
        with self.lock:
            self._end()
            if not self.files:
                raise ShareError("nothing to share")
            title = (title or "").strip()[:120] or self.names[0]
            if any(isinstance(t, str) and t.startswith("site:") for t in topics):   # a site: the bounds hold at the node too
                if len(self.files) > SITE_FILES:
                    raise ShareError(f"A site can have at most {SITE_FILES} files")
                if self.total > SITE_MAX_BYTES:
                    raise ShareError(f"A site can be at most {SITE_MAX_BYTES // 1048576} MB")
            meta = {"title": title, "text": (text or "").strip()[:200], "lang": lang[:8], "topics": [t[:24] for t in list(topics)[:6]],
                    "created": int(time.time()), "files": [{"name": n, "mime": m} for n, m in zip(self.names, self.mimes)]}
            if self.vis == "paid":
                meta["price"], meta["pay_to"] = self.price, self.pay_to   # public and signed: nobody can change the price
            if icon:
                if not check_icon(icon):
                    raise ShareError("icon must be a 32x32 picture of at most 1 KB")
                meta["icon"] = base64.b64encode(icon).decode()
            body = {"v": 1, "owner": self.store.key.id, "created": meta["created"], "vis": self.vis, "files": self.files,
                    "meta": meta if self.vis in ("public", "paid") else {"sealed": base64.b64encode(_seal(self.key, canonical(meta))).decode()}}
            m = dict(body, sig=_sign(self.store.key, body))
            return self.store.add_manifest(m, "own", key=self.key, meta=meta)


class Store:
    """Pieces in `<folder>/chunks`, the list of Shares in `<folder>/items.json`. Thread-safe."""

    def __init__(self, folder, key, cache_mb=CACHE_MB_DEFAULT):
        self.folder, self.key, self.cache_mb = folder, key, cache_mb
        os.makedirs(os.path.join(folder, "chunks"), exist_ok=True)
        self.lock = threading.RLock()
        self.items, self.reports = {}, {}
        self.path = os.path.join(folder, "items.json")
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    d = json.load(f)
                self.items, self.reports = d.get("items", {}), d.get("reports", {})
            except (OSError, ValueError):
                pass

    # --- pieces
    def _p(self, h):
        return os.path.join(self.folder, "chunks", h[:2], h)

    def has(self, h):
        return os.path.exists(self._p(h))

    def get_raw(self, h):
        try:
            with open(self._p(h), "rb") as f:
                return f.read()
        except OSError:
            return None

    def put_raw(self, h, data):
        p = self._p(h)
        if os.path.exists(p):
            return
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + f".{threading.get_ident()}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, p)

    def put_checked(self, h, data):
        """A piece that came from the network: stored only if it is what its name says."""
        if sha(data) != h or len(data) > CHUNK + 16:
            return False
        self.put_raw(h, data)
        return True

    # --- list
    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"items": self.items, "reports": self.reports}, f)
            os.replace(tmp, self.path)

    def add_manifest(self, m, state, key=None, meta=None):
        sid = manifest_id(m)
        if m["vis"] in ("public", "paid"):
            meta = m["meta"]
        elif key and meta is None:
            try:
                meta = json.loads(_unseal(key, base64.b64decode(m["meta"]["sealed"])))
            except Exception as e:   # noqa: BLE001
                raise ShareError("wrong key") from e
        with self.lock:
            it = self.items.get(sid) or {}
            order = {"feed": 0, "saved": 1, "own": 2}
            if order.get(it.get("state"), -1) > order[state]:
                state = it["state"]
            it.update(state=state, manifest=m, meta=meta, key=b64u(key) if key else it.get("key"),
                      added=it.get("added") or int(time.time()), blocked=it.get("blocked", False))
            if state == "own" and m["vis"] in ("public", "paid") and sel:
                try:
                    it["card"] = make_share_card(self.key, sid, meta, total_size(m), len(m["files"]), content_key(m))
                except Exception:   # noqa: BLE001
                    pass
            self.items[sid] = it
            self.save()
        return sid

    def add_card(self, card):
        """A card from the feed (only when it is valid and public)."""
        if not card_ok(card):
            return False
        sid = card_share_id(card)
        with self.lock:
            it = self.items.get(sid)
            if it and it["state"] != "feed":
                return False
            if len(self.reports.get(sid, {})) >= REPORT_LIMIT:
                # hidden by the reports of REPORT_LIMIT nodes: the card is neither kept nor passed on again. Before, a node
                # that had hidden a card still accepted it back from a neighbour and handed it on at every new link
                # (cards_for_neighbour), so a fresh node got the reported test page from the PC while the PC itself hid it
                # (in-depth review area 4, 1.1.2027)
                return False
            if it and it.get("card") == card:
                # known, unchanged: not new. Before, every known card counted as new, was saved and passed on again, so the
                # cards circled for ever in every ring of links (PC, Laptop, Phone C, ByteSearch node): half of the PC
                # node's time went to saving shares and the hotspot carried the storm (15.12.2026 19:30, task cab7)
                return False
            # a republished site replaces its older version (task 0f63, 1.1.2027): the host's new card for «site:<name>» drops
            # the older feed cards of the same host and name, and an older card arriving later is refused. Before, every
            # version stayed in every feed for good (no expiry, only the 500-card limit), so a corrected or withdrawn page
            # kept showing under «New and popular» on the phone B and the Ultrabook after the PC had republished it.
            site, gone = site_of(card), []
            if site:
                same = [k for k, v in self.items.items() if k != sid and v.get("card") and site_of(v["card"]) == site
                        and v["card"].get("host") == card.get("host")]
                if any(int(self.items[k]["card"].get("modified") or 0) > int(card.get("modified") or 0) for k in same):
                    return False
                gone = [k for k in same if self.items[k]["state"] == "feed"]   # own and saved copies stay the user's choice
                for k in gone:
                    del self.items[k]
            feed = [k for k, v in self.items.items() if v["state"] == "feed"]
            if sid not in self.items and len(feed) >= FEED_MAX:
                del self.items[min(feed, key=lambda k: self.items[k]["added"])]
            self.items[sid] = dict(it or {}, state="feed", card=card, added=(it or {}).get("added", int(time.time())),
                                   blocked=(it or {}).get("blocked", False),
                                   meta=(it or {}).get("meta") or {"title": card["title"], "text": card["desc"], "files": [],
                                                                     "icon": card.get("icon"), "created": card["modified"]})
            self.save()
        if gone:
            self.trim_cache()                               # the pieces of the replaced version go with the cache rule
        return True

    def hidden(self, sid) -> bool:
        """Hidden for the user and for the neighbours: reported by this node, or by REPORT_LIMIT different nodes."""
        it = self.items.get(sid)
        return bool(it and it.get("blocked")) or len(self.reports.get(sid, {})) >= REPORT_LIMIT

    def cards_for_neighbour(self):
        """The cards a new neighbour gets at the link (own, saved, feed), never a hidden one (see add_card)."""
        with self.lock:
            return [v["card"] for k, v in self.items.items() if v.get("card") and v["state"] in ("own", "saved", "feed")
                    and not self.hidden(k)][:60]

    def progress(self, sid):
        it = self.items.get(sid)
        m = it and it.get("manifest")
        if not m:
            return {"have": 0, "total": 0, "done": False}
        hs = [h for f in m["files"] for h in f["chunks"]]
        have = sum(1 for h in set(hs) if self.has(h))
        return {"have": have, "total": len(set(hs)), "done": have == len(set(hs))}

    def missing(self, sid):
        m = self.items[sid]["manifest"]
        out, seen = [], set()
        for f in m["files"]:
            for h in f["chunks"]:
                if h not in seen and not self.has(h):
                    seen.add(h)
                    out.append(h)
        return out

    def view(self, sid, it=None):
        it = it or self.items[sid]
        m, meta = it.get("manifest"), it.get("meta") or {}
        vis = (m or {}).get("vis", "public")
        p = self.progress(sid)
        files = []
        if m and meta.get("files"):
            for i, (f, mf) in enumerate(zip(m["files"], meta["files"])):
                files.append({"i": i, "name": mf["name"], "mime": mf["mime"], "kind": kind_of(mf["mime"]), "size": f["size"]})
        reports = len(self.reports.get(sid, {}))
        return {"id": sid, "state": it["state"], "title": meta.get("title", ""), "text": meta.get("text", ""),
                "icon": meta.get("icon"), "created": meta.get("created"), "vis": (m or {}).get("vis", "public"),
                "owner": (m or it.get("card") or {}).get("owner") or (it.get("card") or {}).get("host"),
                "files": files, "size": total_size(m) if m else (it.get("card") or {}).get("size", 0),
                "have": p["have"], "total": p["total"], "complete": p["done"], "hidden": it.get("blocked") or reports >= REPORT_LIMIT,
                "reports": reports, "link": make_link(sid, unb64u(it["key"]) if it.get("key") and vis != "paid" else None),
                "downloading": bool(it.get("downloading")), "folder": it.get("folder"),
                "price": meta.get("price") or card_price(it.get("card")), "locked": self.locked(it)}

    @staticmethod
    def locked(it):
        """A priced Share whose key this profile does not hold (yet): pieces may be here, but nothing can be read."""
        return bool(it.get("manifest") and it["manifest"]["vis"] == "paid" and not it.get("key"))

    def listing(self, states=("own", "saved", "feed")):
        with self.lock:
            return [self.view(k, v) for k, v in sorted(self.items.items(), key=lambda kv: -kv[1]["added"])
                    if v["state"] in states and not (v.get("blocked") or len(self.reports.get(k, {})) >= REPORT_LIMIT)]

    # --- read (also a range, for streaming)
    def read(self, sid, fi, start=0, end=None):
        it = self.items.get(sid)
        if not it or not it.get("manifest") or it.get("blocked"):
            raise ShareError("unknown Share")
        f = it["manifest"]["files"][fi]
        end = f["size"] if end is None else min(end, f["size"])
        if start < 0 or start > end:
            raise ShareError("bad range")
        if it["manifest"]["vis"] != "public" and not it.get("key"):
            raise ShareError("locked: this content has a price, unlock it first" if it["manifest"]["vis"] == "paid"
                             else "wrong or missing key")
        key = unb64u(it["key"]) if it.get("key") else None
        out = bytearray()
        for ci in range(start // CHUNK, -(-end // CHUNK)):
            data = self.get_raw(f["chunks"][ci])
            if data is None:
                raise ShareError("piece missing")
            if key:
                data = ChaCha20Poly1305(key).decrypt(_nonce(fi, ci), data, b"BYTE-share")
            lo, hi = ci * CHUNK, ci * CHUNK + len(data)
            out += data[max(start, lo) - lo:min(end, hi) - lo]
        return bytes(out)

    def can_serve(self, h):
        """Only pieces of Shares that are not blocked; the cache pieces count as long as they are kept."""
        return self.has(h)

    # --- changes
    def unsave(self, sid):
        with self.lock:
            it = self.items.get(sid)
            if it and it["state"] == "saved":
                it["state"] = "feed" if it.get("card") else "gone"
                if it["state"] == "gone":
                    del self.items[sid]
                self.save()
        self.trim_cache()

    def drop_feed(self):
        """Forget every card that only came in over the feed (state «feed»): used when the data dir changes its network
        (task 383a). Own and saved Shares stay. Returns the number dropped."""
        with self.lock:
            gone = [k for k, v in self.items.items() if v.get("state") == "feed"]
            for k in gone:
                del self.items[k]
            if gone:
                self.save()
        if gone:
            self.trim_cache()
        return len(gone)

    def delete(self, sid):
        with self.lock:
            it = self.items.pop(sid, None)
            self.save()
        if it and it.get("manifest"):
            self.trim_cache(force=True)

    def report(self, sid, who, reason=""):
        with self.lock:
            self.reports.setdefault(sid, {})[who] = {"reason": reason[:200], "time": int(time.time())}
            if who == self.key.id and sid in self.items:
                self.items[sid]["blocked"] = True
            self.save()
        return len(self.reports[sid])

    def trim_cache(self, force=False):
        """Keep the pieces of own and saved Shares; the rest (relay cache, dropped Shares) only up to cache_mb."""
        with self.lock:
            keep = {h for it in self.items.values() if it["state"] in ("own", "saved") and it.get("manifest")
                    for f in it["manifest"]["files"] for h in f["chunks"]}
        files = []
        for d, _, names in os.walk(os.path.join(self.folder, "chunks")):
            for n in names:
                if n not in keep and not n.endswith(".tmp"):
                    p = os.path.join(d, n)
                    try:
                        st = os.stat(p)
                        files.append((st.st_mtime, st.st_size, p))
                    except OSError:
                        pass
        files.sort()
        total = sum(s for _, s, _ in files)
        for _, s, p in files:
            if total <= self.cache_mb * 1024 * 1024 and not force:
                break
            try:
                os.remove(p)
                total -= s
            except OSError:
                pass

    # --- offline hand-over
    def export_bundle(self, sid, path):
        it = self.items[sid]
        m = it["manifest"]
        if not self.progress(sid)["done"]:
            raise ShareError("not complete yet")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
            z.writestr("manifest.json", json.dumps(m))
            if it.get("card"):
                z.writestr("card.json", json.dumps(it["card"]))
            for h in {h for f in m["files"] for h in f["chunks"]}:
                z.writestr("chunks/" + h, self.get_raw(h))
        return sid

    def import_bundle(self, path, key=None):
        with zipfile.ZipFile(path) as z:
            m = json.loads(z.read("manifest.json"))
            sid = manifest_id(m)
            if not valid_manifest(m, sid):
                raise ShareError("bundle is not a valid Share")
            for h in {h for f in m["files"] for h in f["chunks"]}:
                if not self.put_checked(h, z.read("chunks/" + h)):
                    raise ShareError("bundle piece does not match its hash")
        return self.add_manifest(m, "saved", key=key)


class ShareNode:
    """The part that lives in a mesh node: asks neighbours, answers them, downloads, forwards, announces."""

    def __init__(self, node, folder=None):
        self.node = node
        cfg = node.cfg
        self.english = hasattr(node, "signing_key")
        self.tk = "type" if self.english else "typ"          # name of the message type field in the link header
        self.key = node.signing_key if self.english else node.schluessel
        self.store = Store(folder or os.path.join(node.data_dir if self.english else node.daten, "shares"), self.key,
                           int(cfg.get("shares_cache_mb", CACHE_MB_DEFAULT)))
        self.builders = {}
        self.seen = {}        # request id -> (time, link it came from)
        self.wait = {}        # own request id -> {"event", "data"}
        self.inbox = []       # Shares forwarded to me (chat links)
        self.jobs = {}        # id -> thread
        self.src = {}         # piece hash -> (seeder id, bytes) of the copy that was downloaded
        self.lock = threading.RLock()
        self.buy_lock = threading.Lock()
        self._site_pieces = (0.0, set())   # (time, piece hashes of the sites hosted here): the flood serves none while they have a price

    def head(self, typ, **kw):
        return dict(kw, **{self.tk: typ})

    def running(self):
        return getattr(self.node, "running", None) if self.english else self.node.laeuft

    # ----- creating
    def _account(self):
        """The purse of the publishing profile: priced Shares are paid to this account."""
        return (self.node.account if self.english else self.node.konto).id

    def _builder(self, vis, price=0):
        price = int(price or 0)
        if price and vis not in ("public", "paid"):
            raise ShareError("a price only goes with public cards (title and picture stay visible)")
        if price or vis == "paid":
            if seal_to is None:
                raise ShareError("prices need the English mesh package")
            return Builder(self.store, "paid", price=price, pay_to=self._account())
        return Builder(self.store, vis)

    def builder(self, vis, price=0):
        b = self._builder(vis, price)
        uid = random_bytes(8).hex()
        with self.lock:
            for k in [k for k, x in self.builders.items() if time.time() - x.touched > 3600]:
                del self.builders[k]
            self.builders[uid] = b
        return uid

    def create(self, paths, title, text="", vis="public", icon=None, lang="", topics=(), rights=False, price=0):
        if not rights:
            raise ShareError("Please confirm that the content is yours or that you may share it.")
        b = self._builder(vis, price)
        for name, p in [x for q in paths for x in files_from_path(q)]:
            b.start(name)
            with open(p, "rb") as f:
                while True:
                    d = f.read(CHUNK)
                    if not d:
                        break
                    b.write(d)
        return self._published(b.finish(title, text, icon, lang, topics))

    def finish_upload(self, uid, title, text="", icon=None, lang="", topics=(), rights=False):
        if not rights:
            raise ShareError("Please confirm that the content is yours or that you may share it.")
        b = self.builders.pop(uid, None)
        if not b:
            raise ShareError("unknown upload")
        return self._published(b.finish(title, text, icon, lang, topics))

    def publish_dir(self):
        """Visible folder with the originals of everything published from this device (Windows: Documents\BYTE Publish,
        Linux: ~/BYTE Publish). The network only gets pieces and a signed card; the files stay here, in plain sight."""
        d = self.node.cfg.get("publish_dir")
        if not d:
            home = os.path.expanduser("~")
            docs = os.path.join(home, "Documents")
            d = os.path.join(docs if os.path.isdir(docs) else home, "BYTE Publish")
        return d

    def _export_originals(self, sid):
        it = self.store.items[sid]
        meta = it.get("meta") or {}
        safe = re.sub(r"[^\w .-]", "_", meta.get("title", "") or sid[:8])[:60].strip() or sid[:8]
        folder = os.path.join(self.publish_dir(), f"{safe} ({sid[:6]})")
        try:
            for i, f in enumerate(meta.get("files", [])):
                dest = os.path.join(folder, *[x for x in f["name"].split("/") if x and x != ".."])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as out:
                    pos = 0
                    while pos < it["manifest"]["files"][i]["size"]:
                        data = self.store.read(sid, i, pos, pos + CHUNK)
                        out.write(data)
                        pos += len(data) or CHUNK
            it["folder"] = folder
            self.store.save()
        except OSError:
            pass                                             # no folder, no problem: the pieces in the node are enough

    def _published(self, sid):
        self._export_originals(sid)
        it = self.store.items[sid]
        if it["manifest"]["vis"] in ("public", "paid") and it.get("card"):
            self._broadcast(self.head("sh_karten", karten=[it["card"]]))
        return self.store.view(sid)

    # ----- messages
    def on_connect(self, l):
        cards = self.store.cards_for_neighbour()
        if cards:
            link_send(l, self.head("sh_karten", karten=cards))

    def _broadcast(self, kopf, ausser=None):
        for x in list(self.node.links.values()):
            if x.id != ausser and link_open(x):
                try:   # never wait for a busy link: this runs in the reader of another link (15.12., task f678)
                    (getattr(x, "send_soon", None) or (lambda h: link_send(x, h)))(kopf)
                except OSError:
                    pass

    def on_message(self, l, typ, kopf, roh):
        if typ == "sh_karten":
            new = [c for c in kopf.get("karten", [])[:60] if isinstance(c, dict) and self.store.add_card(c)]
            if any("kind:page" in (c.get("topics") or []) for c in new) and getattr(self.node, "crawler", None):
                self.node.crawler.wake()   # a site nobody had: BYTE Search reads it soon (mesh/crawler.py)
            if new:
                self._broadcast(self.head("sh_karten", karten=new), ausser=l.id)
        elif typ == "sh_frage":
            self._ask(l, kopf, manifest=True)
        elif typ == "sh_stueck_frage":
            self._ask(l, kopf, manifest=False)
        elif typ in ("sh_antwort", "sh_stueck"):
            rid = kopf.get("rid")
            w = self.wait.get(rid)
            if w is not None:
                w["data"] = (kopf, roh)
                w["event"].set()
                return
            back = self.seen.get(rid)
            if back and link_open(back[1]):
                if typ == "sh_stueck" and self.store.cache_mb and kopf.get("h") and len(roh) <= CHUNK + 16:
                    self.store.put_checked(kopf["h"], roh)       # relay cache: pieces that pass by
                link_send(back[1], kopf, roh)
        elif typ == "sh_kauf_frage":
            self._sell(l, kopf)
        elif typ == "sh_melden":
            self._reported(l, kopf)

    def _ask(self, l, kopf, manifest):
        rid, sid = kopf.get("rid"), kopf.get("id")
        if not rid or rid in self.seen or len(self.seen) > 4000 or (manifest and not isinstance(sid, str)):
            return
        now = time.time()
        for k in [k for k, v in self.seen.items() if now - v[0] > 120]:
            del self.seen[k]
        self.seen[rid] = (now, l)
        if manifest:
            it = self.store.items.get(sid)
            if it and it.get("manifest") and not it.get("blocked") and len(self.store.reports.get(sid, {})) < REPORT_LIMIT:
                link_send(l, self.head("sh_antwort", rid=rid, manifest=it["manifest"], card=it.get("card")))
                return
        else:
            h = kopf.get("h")
            if (isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) and self.store.can_serve(h)
                    and not (self.priced_site_piece(h) and not self.own_link(l))):
                # a piece of a site hosted here while a visitor price is set leaves only over the paid way (request kind
                # `site`, node.site_fetch: the host earns its price per byte); the free flood would hand the page out for
                # nothing (task 37d2, owner 1.1.2027 16:01). The owner's other devices still read it for nothing.
                data = self.store.get_raw(h)
                if data is not None:
                    link_send(l, self.head("sh_stueck", rid=rid, h=h, seeder=self.key.id), data)
                    return
        if kopf.get("ttl", 0) > 1:
            fwd = dict(kopf, ttl=kopf["ttl"] - 1)
            self._broadcast(fwd, ausser=l.id)

    def priced_site_piece(self, h):
        """Whether `h` is a piece of a site this node hosts (own or a full copy) while its visitor price is above 0
        (node.host_rate). The set of pieces is rebuilt at most every 5 s (a flood asks many times a second)."""
        nd = self.node
        if not self.english or not hasattr(nd, "host_rate") or not hasattr(nd, "hosted_sites"):
            return False
        try:
            if int(nd.host_rate() or 0) <= 0:
                return False
        except (TypeError, ValueError):
            return False
        now = time.time()
        if now - self._site_pieces[0] > 5:
            pieces = set()
            for sid in nd.hosted_sites(500):
                for f in ((self.store.items.get(sid) or {}).get("manifest") or {}).get("files", []):
                    pieces.update(f.get("chunks") or [])
            self._site_pieces = (now, pieces)
        return h in self._site_pieces[1]

    def own_link(self, l):
        """The neighbour on this link is one of the owner's own devices (mesh/owndevices.py): its copies stay free."""
        own = getattr(self.node, "own", None)
        try:
            return bool(own) and getattr(l, "id", None) in own.members()
        except Exception:   # noqa: BLE001
            return False

    def _request(self, typ, extra, timeout=20):
        """Ask all neighbours; first answer wins. Returns (head, raw) or None."""
        rid = random_bytes(8).hex()
        w = {"event": threading.Event(), "data": None}
        self.wait[rid] = w
        try:
            self._broadcast(self.head(typ, rid=rid, ttl=TTL, **extra))
            return w["data"] if w["event"].wait(timeout) else None
        finally:
            self.wait.pop(rid, None)

    # ----- fetching
    def resolve(self, sid, key=None, state="saved"):
        """Get the manifest of a Share (from the neighbours) and register it. Returns the view."""
        it = self.store.items.get(sid)
        if it and it.get("manifest"):
            if key and not it.get("key"):
                self.store.add_manifest(it["manifest"], it["state"], key=key)
            return self.store.view(sid)
        r = self._request("sh_frage", {"id": sid}, 10)
        if not r or "manifest" not in r[0]:
            raise ShareError("nobody in reach has this Share right now")
        m = r[0]["manifest"]
        if not valid_manifest(m, sid):
            raise ShareError("received data does not match the Share id")
        self.store.add_manifest(m, state, key=key)
        if r[0].get("card"):
            self.store.add_card(r[0]["card"])
        return self.store.view(sid)

    def save(self, sid, key=None, wait=False):
        """Save = keep it on this device and seed it for others; the download runs in the background (resumable)."""
        v = self.resolve(sid, key, "saved")
        it = self.store.items[sid]
        if it["state"] == "feed":
            info = self.reshare_info()
            if info["used_mb"] + total_size(it["manifest"]) / 1048576 > info["limit_mb"]:
                raise ShareError(f"Reshare limit reached ({info['limit_mb']} MB): remove a copy or raise the limit in Settings")
            it["state"] = "saved"
            self.store.save()
        self.start_download(sid)
        if wait:
            t = self.jobs.get(sid)
            if t:
                t.join()
        return self.store.view(sid)

    def ensure(self, sid, fi, start=0, end=None):
        """Streaming without saving: fetch just the pieces that cover the range, then they are readable (and cached)."""
        it = self.store.items.get(sid)
        if not it or not it.get("manifest"):
            self.resolve(sid, unb64u(it["key"]) if it and it.get("key") else None, "feed")
            it = self.store.items[sid]
        f = it["manifest"]["files"][fi]
        end = f["size"] if end is None else min(end, f["size"])
        need = [h for h in f["chunks"][start // CHUNK:-(-end // CHUNK)] if not self.store.has(h)]
        for i in range(0, len(need), PARALLEL):
            ts = [threading.Thread(target=self._fetch_piece, args=(h,), daemon=True) for h in need[i:i + PARALLEL]]
            for x in ts:
                x.start()
            for x in ts:
                x.join()
        if any(not self.store.has(h) for h in need):
            raise ShareError("nobody in reach has these pieces right now")

    def start_download(self, sid):
        with self.lock:
            t = self.jobs.get(sid)
            if t and t.is_alive():
                return
            if not self.store.items.get(sid, {}).get("manifest"):
                return
            self.store.items[sid]["downloading"] = True
            t = threading.Thread(target=self._download, args=(sid,), daemon=True)
            self.jobs[sid] = t
            t.start()

    def _download(self, sid):
        try:
            todo = self.store.missing(sid)
            stalls = 0
            while todo and self.running() and sid in self.store.items:
                batch, todo = todo[:PARALLEL], todo[PARALLEL:]
                threads = [threading.Thread(target=self._fetch_piece, args=(h,), daemon=True) for h in batch]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                left = [h for h in batch if not self.store.has(h)]
                if left:
                    stalls += 1
                    if stalls >= 3:
                        break                      # nobody has it right now; progress stays on disk, resume later
                    todo = left + todo
                else:
                    stalls = 0
        finally:
            it = self.store.items.get(sid)
            if it:
                it["downloading"] = False
                if it["state"] == "saved" and self.store.progress(sid)["done"]:
                    self._receipts(sid, it)

    def _receipts(self, sid, it):
        """The copy is complete: sign one receipt per seeder (Reshare signal for BYTE Search) and tell the neighbours.
        Only done once per Share; counts for the ranking only with the weights of the finder (age, net flow)."""
        fd = getattr(self.node, "finder", None)
        if not fd or it.get("receipted"):
            return
        it["receipted"] = True
        self.store.save()
        by = Counter()
        for h in {h for f in it["manifest"]["files"] for h in f["chunks"]}:
            if h in self.src:
                sd, nb = self.src.pop(h)
                by[sd] += nb
        for seeder, nbytes in by.items():
            if seeder == self.key.id:
                continue
            r = fd.reshares.make(self.key, sid, seeder, max(1, nbytes))
            if fd.reshares.add(r):
                self._broadcast(self.head("sh_receipt", r=r))

    # ----- Reshare: the copy this device keeps and seeds, with a size limit
    def reshare_info(self):
        used = sum(total_size(v["manifest"]) for v in self.store.items.values() if v["state"] == "saved" and v.get("manifest"))
        lim = int(self.node.cfg.get("reshare_limit_mb", 2048))
        return {"limit_mb": lim, "used_mb": round(used / 1048576, 1), "count": sum(1 for v in self.store.items.values() if v["state"] == "saved")}

    def _fetch_piece(self, h):
        for _ in range(2):
            r = self._request("sh_stueck_frage", {"h": h}, 20)
            if r and r[0].get("h") == h and self.store.put_checked(h, r[1]):
                sd = r[0].get("seeder")
                if isinstance(sd, str) and re.fullmatch(r"[0-9a-f]{16,64}", sd):
                    self.src[h] = (sd, len(r[1]))
                return

    def resume(self):
        """After a start: continue what was interrupted (saved Shares that are not complete)."""
        for sid, it in list(self.store.items.items()):
            if it["state"] == "saved" and it.get("manifest") and not self.store.progress(sid)["done"]:
                self.start_download(sid)

    # ----- forward, chat links
    def forward(self, sid, recipients):
        it = self.store.items.get(sid)
        if not it or not it.get("manifest"):
            raise ShareError("unknown Share")
        if it["state"] not in ("own", "saved") and not self.store.progress(sid)["done"]:
            self.save(sid)                           # forwarding keeps a copy here so the recipient can get it from me
        key = unb64u(it["key"]) if it.get("key") and it["manifest"]["vis"] != "paid" else None   # the key of a priced Share is never sent on
        text = f"{it['meta'].get('title', '')}\n{make_link(sid, key)}"
        out = {}
        for r in recipients:
            try:
                out[r] = self._chat(r, text)
            except Exception as e:   # noqa: BLE001
                out[r] = f"failed: {e}"
        return {"sent": out}

    def _chat(self, to, text):
        r = self.node.send_chat(to, text) if self.english else self.node.chatten(to, text)
        return r.get("state") if self.english else r.get("zustand")

    def on_chat(self, text, sender, sender_id):
        """A chat message with a Share link: remember it and fetch the manifest (the card), not the content."""
        lk = parse_link(text)
        if not lk:
            return
        sid, key = lk
        with self.lock:
            if any(i["id"] == sid for i in self.inbox):
                return
            self.inbox.append({"id": sid, "from": sender, "from_id": sender_id, "time": int(time.time()), "title": text.split("\n")[0][:120]})
        threading.Thread(target=self._fetch_forwarded, args=(sid, key), daemon=True).start()

    def _fetch_forwarded(self, sid, key):
        # Only the card (manifest: title, size, files): nothing is downloaded until the recipient taps Download
        # (owner 12.12.2026 08:36: files are never sent, the recipient gets them; docs/FILES.md)
        for _ in range(3):
            try:
                self.resolve(sid, key, "feed")
                return
            except ShareError:
                time.sleep(5)

    # ----- Price to view: the buyer pays the publisher's profile and gets the content key (docs/SHARES.md, "Price to view")
    @staticmethod
    def _unlock_purpose(sid):
        return b"BYTE-unlock|" + sid.encode()

    def _sell(self, l, kopf):
        """Publisher side. Only the node that holds the key answers; everybody else passes the question on."""
        rid, sid = kopf.get("rid"), kopf.get("id")
        if not rid or rid in self.seen or len(self.seen) > 4000 or not isinstance(sid, str):
            return
        self.seen[rid] = (time.time(), l)
        it = self.store.items.get(sid)
        if it and it["state"] == "own" and it.get("key") and it.get("manifest", {}).get("vis") == "paid" and not it.get("blocked"):
            try:
                body = self._grant(sid, it, kopf)
            except ShareError as e:
                body = {"id": sid, "ok": False, "error": str(e)}
            body["owner"] = self.key.id
            link_send(l, self.head("sh_antwort", rid=rid, unlock=body, usig=_sign(self.key, body)))
        elif kopf.get("ttl", 0) > 1:
            self._broadcast(dict(kopf, ttl=kopf["ttl"] - 1), ausser=l.id)

    def _grant(self, sid, it, kopf):
        m = it["manifest"]
        price, pay_to = m["meta"]["price"], m["meta"]["pay_to"]
        if kopf.get("phase") == "ping":
            return {"id": sid, "ok": True, "phase": "ping", "price": price}
        q, bx = kopf.get("receipt"), kopf.get("buyer_x")
        if not (isinstance(q, dict) and isinstance(bx, str) and re.fullmatch(r"[0-9a-f]{64}", bx)):
            raise ShareError("malformed request")
        try:
            buyer, rid = q["from"], f"{q['from']}:{q['counter']}"
            if not verify(buyer, canonical({"id": sid, "buyer_x": bx, "receipt": rid}), kopf.get("sig", "")):
                raise ShareError("the request is not signed by the paying profile")
            with self.lock:
                done = it.setdefault("buyers", {})
                if buyer not in done:                           # first payment of this profile: check the receipt
                    if q.get("to") != self._account() or q["to"] != pay_to:
                        raise ShareError("receipt is not addressed to the publisher's profile")
                    if q.get("reference") != "unlock:" + sid:
                        raise ShareError("receipt is for something else")
                    if not isinstance(q.get("amount"), int) or q["amount"] < price:
                        raise ShareError("receipt is below the price")
                    try:
                        self.node.ledger.accept(q, self.node.online)
                    except Rejected as e:
                        raise ShareError(f"payment not accepted ({e.reason}): {e}") from e
                    self.node.save_ledger()
                    self.node._spread([q])
                    done[buyer] = rid
                    self.store.save()
                    self.node.event("earned", f"Unlocked: +{q['amount']} for {it['meta'].get('title', '')[:40]}", amount=q["amount"])
        except KeyError as e:
            raise ShareError("malformed request") from e
        env = seal_to(bx, unb64u(it["key"]), self._unlock_purpose(sid))
        return {"id": sid, "ok": True, "phase": "buy", "buyer_x": bx, "env": b64u(env)}

    def _ask_owner(self, sid, m, extra, timeout):
        r = self._request("sh_kauf_frage", dict(extra, id=sid), timeout)
        if not r or not isinstance(r[0].get("unlock"), dict):
            return None
        body = r[0]["unlock"]
        if body.get("owner") != m["owner"] or body.get("id") != sid or not verify(m["owner"], canonical(body), r[0].get("usig", "")):
            return None                                        # only the signed answer of the publisher counts
        return body

    def unlock(self, sid):
        """Pay the price once and receive the key; afterwards this profile can always read it."""
        if seal_to is None:
            raise ShareError("prices need the English mesh package")
        it = self.store.items.get(sid)
        if not it or not it.get("manifest"):
            self.resolve(sid, None, "feed")
            it = self.store.items[sid]
        m = it["manifest"]
        if m["vis"] != "paid":
            raise ShareError("this content has no price")
        if it.get("key"):
            return self.store.view(sid)                         # already unlocked: nothing is charged again
        price, pay_to = m["meta"]["price"], m["meta"]["pay_to"]
        with self.buy_lock:                                     # one purchase at a time: a double click cannot pay twice
            if it.get("key"):
                return self.store.view(sid)
            q = it.get("purchase")                              # a payment that was made but whose key did not arrive yet
            if not q:
                if not self._ask_owner(sid, m, {"phase": "ping"}, 10):
                    raise ShareError("the publisher is not reachable right now: nothing was charged")
                try:
                    q = self.node.ledger.pay(pay_to, price, "unlock:" + sid)
                except Rejected as e:
                    raise ShareError(f"cannot pay: {e}") from e
                it["purchase"] = q
                self.store.save()
                self.node.save_ledger()
                self.node._spread([q])
            body = {"id": sid, "buyer_x": self.node.sealer.pub, "receipt": f"{q['from']}:{q['counter']}"}
            ans = self._ask_owner(sid, m, {"phase": "buy", "buyer_x": body["buyer_x"], "receipt": q,
                                           "sig": self.node.account.sign(canonical(body))}, 20)
            if not ans:
                raise ShareError("the publisher did not answer: your payment is kept, try again (you are not charged twice)")
            if not ans.get("ok"):
                raise ShareError(ans.get("error", "refused"))
            if ans.get("buyer_x") != body["buyer_x"]:
                raise ShareError("answer is not for this profile")
            try:
                k = self.node.sealer.open(unb64u(ans["env"]), self._unlock_purpose(sid))
                first = m["files"][0]["chunks"][0]
                if self.store.has(first):                       # a wrong key is caught at once when the first piece is here
                    ChaCha20Poly1305(k).decrypt(_nonce(0, 0), self.store.get_raw(first), b"BYTE-share")
            except Exception as e:   # noqa: BLE001
                raise ShareError("the key does not fit the content") from e
            self.store.add_manifest(m, it["state"], key=k)
            it = self.store.items[sid]
            it["paid"] = f"{q['from']}:{q['counter']}"
            it.pop("purchase", None)
            self.store.save()
        return self.store.view(sid)

    # ----- reports
    def report(self, sid, reason=""):
        n = self.store.report(sid, self.key.id, reason)
        body = {"id": sid, "who": self.key.id, "reason": reason[:200]}
        self._broadcast(self.head("sh_melden", m=dict(body, sig=_sign(self.key, body))))
        return {"reports": n}

    def _reported(self, l, kopf):
        m = kopf.get("m") or {}
        try:
            body = {k: m[k] for k in ("id", "who", "reason")}
            if verify(body["who"], canonical(body), m["sig"]) and body["id"] in self.store.items | self.store.reports:
                fresh = body["who"] not in self.store.reports.get(body["id"], {})
                self.store.report(body["id"], body["who"], body["reason"])
                if fresh:
                    self._broadcast(kopf, ausser=l.id)
        except (KeyError, TypeError):
            pass

    # ----- API (called by the node's app server)
    def api(self, method, path, d):
        """Returns a JSON-able object; raises ShareError for the user."""
        s = self.store
        p = path[len("/api/shares"):].strip("/")
        if method == "GET":
            if p == "":
                fd = getattr(self.node, "finder", None)
                mine = s.listing(("own",))
                for v in mine:                              # state of every publication: this device is online while the node runs
                    v["online"] = True
                    v["copies"] = 1 + (fd.reshares.count(v["id"]) if fd else 0)
                return {"mine": mine, "saved": s.listing(("saved",)), "feed": s.listing(("feed",)), "reshare": self.reshare_info(),
                        "inbox": list(self.inbox), "names": NAMES, "notice": NOTICE}
            if p == "cards":
                return [v["card"] for v in s.items.values() if v.get("card") and not v.get("blocked")]
            sid = p.split("/")[0]
            if sid in s.items:
                if not s.items[sid].get("manifest") and s.items[sid]["state"] == "feed":
                    try:
                        self.resolve(sid, None, "feed")
                    except ShareError:
                        pass
                return s.view(sid)
            raise ShareError("unknown Share")
        if p == "create":
            return self.create(d["paths"], d.get("title", ""), d.get("text", ""), d.get("vis", "public"),
                               base64.b64decode(d["icon"]) if d.get("icon") else None, d.get("lang", ""), d.get("topics", ()), bool(d.get("rights")),
                               d.get("price", 0))
        if p == "upload/begin":
            return {"upload": self.builder(d.get("vis", "public"), d.get("price", 0))}
        if p == "unlock":
            return self.unlock(d["id"])
        if p == "upload/file":
            self._b(d["upload"]).start(d["name"], d.get("mime"))
            return {"ok": True}
        if p == "upload/part":
            self._b(d["upload"]).write(base64.b64decode(d["data"]))
            return {"ok": True}
        if p == "upload/finish":
            return self.finish_upload(d["upload"], d.get("title", ""), d.get("text", ""),
                                      base64.b64decode(d["icon"]) if d.get("icon") else None, d.get("lang", ""), d.get("topics", ()), bool(d.get("rights")))
        if p == "resolve":
            lk = parse_link(d.get("link", "")) or ((d.get("id"), None) if d.get("id") else None)
            if not lk:
                raise ShareError("this is not a Share link")
            return self.resolve(lk[0], lk[1], "feed")
        if p == "save":
            lk = parse_link(d.get("link", "")) if d.get("link") else (d["id"], None)
            return self.save(lk[0], lk[1])
        if p == "folder":
            return {"folder": self.publish_dir()}
        if p == "folder/open":                       # the app's button «Open folder» (an explicit click of the user)
            f = self.publish_dir()
            os.makedirs(f, exist_ok=True)
            try:
                if hasattr(os, "startfile"):
                    os.startfile(f)                  # noqa: S606
                else:
                    import subprocess
                    subprocess.Popen(["xdg-open", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError as e:
                raise ShareError("could not open the folder: " + str(e)) from e
            return {"folder": f}
        if p == "reshare":
            return self.reshare_info()
        if p == "reshare/limit":
            self.node.cfg["reshare_limit_mb"] = max(16, min(int(d["mb"]), 1048576))
            return self.reshare_info()
        if p == "unsave":
            s.unsave(d["id"])
            return {"ok": True}
        if p == "delete":
            if s.items.get(d["id"], {}).get("state") != "own":
                raise ShareError("only your own Shares can be deleted")
            s.delete(d["id"])
            return {"ok": True}
        if p == "forward":
            return self.forward(d["id"], d["to"])
        if p == "report":
            return self.report(d["id"], d.get("reason", ""))
        if p == "read":
            fi, a, e = int(d["file"]), int(d.get("start", 0)), (int(d["end"]) if d.get("end") is not None else None)
            self.ensure(d["id"], fi, a, e)
            data = s.read(d["id"], fi, a, e)
            return {"data": base64.b64encode(data).decode()}
        if p == "export":
            return {"id": s.export_bundle(d["id"], d["path"])}
        if p == "import":
            return s.view(s.import_bundle(d["path"], unb64u(d["key"]) if d.get("key") else None))
        raise ShareError("unknown call")

    def _b(self, uid):
        b = self.builders.get(uid)
        if not b:
            raise ShareError("unknown upload")
        return b

    def stream(self, sid, fi, rng):
        """For the HTTP handler: (status, headers, bytes) with Range support, so players can seek and start early."""
        it = self.store.items.get(sid)
        if not it or it.get("blocked"):
            raise ShareError("unknown Share")
        if not it.get("manifest"):
            self.resolve(sid, unb64u(it["key"]) if it.get("key") else None, "feed")
            it = self.store.items[sid]
        f = it["manifest"]["files"][fi]
        mime = (it["meta"]["files"][fi]["mime"]) if it.get("meta") else "application/octet-stream"
        size, start, end, code = f["size"], 0, f["size"], 200
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", rng or "")
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = min(size, int(m.group(2)) + 1) if m.group(2) else size
            else:
                start = max(0, size - int(m.group(2)))
            code = 206
            if start >= size:
                return 416, {"Content-Range": f"bytes */{size}"}, b""
        end = min(end, start + 8 * CHUNK)               # pieces of at most 2 MB: the player asks again
        if code == 200 and end < size:
            code = 206
        self.ensure(sid, fi, start, end)
        data = self.store.read(sid, fi, start, end)
        if mime in ("text/html", "application/xhtml+xml", "image/svg+xml"):
            mime = "text/plain"                           # never render someone else's active content in the app's origin
        h = {"Content-Type": mime if kind_of(mime) != "text" else mime + "; charset=utf-8",
             "Accept-Ranges": "bytes", "Content-Length": str(len(data)), "X-Content-Type-Options": "nosniff",
             "Content-Security-Policy": "sandbox", "Content-Disposition": "inline"}
        if code == 206:
            h["Content-Range"] = f"bytes {start}-{start + len(data) - 1}/{size}"
        return code, h, data
