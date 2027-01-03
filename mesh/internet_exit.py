"""Prepare pages for the browser in the app: exit to the internet (gateway) and BYTE's own pages.

Two formats, chosen by hand in the app (the whole page is the default since 22.12.2026, reader mode a choice):
- "full" (full): the whole page without scripts, with stylesheets and images embedded (images over 300 kB shrunk),
  lazy-loaded pictures (data-src) taken as pictures, <base> and <meta refresh> removed;
- "full_light": the same page without its pictures (the gateway's fallback when the full page does not fit what the
  browser may receive, head `pictures: false`); layout and text stay, nothing more is fetched;
- "reader_mode" (reader mode): only text and structure, at most 6 images, gray, 240 px wide, JPEG quality 25.
The result is always a single gzip-compressed HTML document without references to the outside: the app shows it
in a sealed frame (CSP default-src 'none'), so the phone loads nothing around BYTE.
The form names (reader_mode, full, size) are part of the app interface (docs/INTERFACE.md).
"""
import base64
import gzip
import html
import http.client
import io
import ipaddress
import json
import mimetypes
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser

UA = "Mozilla/5.0 (Linux; Android 14) BYTE-Gateway/0.1 (Test)"
PAGE_MAX = 3 * 1024 * 1024
IMAGE_MAX = 2 * 1024 * 1024
CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; "
       "style-src 'unsafe-inline'; font-src data:\">")
_CACHE = {}
CACHE_MAX = 32          # prepared pages kept (each up to a few MB)
PARTS_PARALLEL = 8      # pictures and style sheets of a page fetched at the same time


MAX_REDIRECTS = 5


class BlockedAddress(urllib.error.URLError):
    """The exit refuses this address: not http(s), or the host is not a public internet address (SSRF guard)."""


def public_ip(ip: str) -> bool:
    """True only for ordinary public internet addresses. Loopback, private (10/8, 172.16/12, 192.168/16), shared
    (100.64/10), link-local (169.254/16, fe80::/10, cloud metadata), multicast, unspecified and reserved ranges are not."""
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not (a.is_multicast or a.is_loopback or a.is_link_local or a.is_private or a.is_reserved
                                or a.is_unspecified)


def _connect_public(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **_):
    """socket.create_connection, but only to public addresses: every resolved address is checked and the socket is
    opened to the checked IP itself (no second DNS lookup, so a rebinding name cannot switch to an inner address)."""
    host, port = address
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise BlockedAddress(f"{host} does not resolve")
    bad = [i[4][0] for i in infos if not public_ip(i[4][0])]
    if bad:
        raise BlockedAddress(f"{host} points to a non-public address ({bad[0]}): blocked")
    err = None
    for family, type_, proto, _, sa in infos:
        s = socket.socket(family, type_, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                s.settimeout(timeout)
            s.connect(sa)
            return s
        except OSError as e:
            err = e
            s.close()
    raise err or OSError(f"cannot connect to {host}")


class _PublicHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = _connect_public


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = _connect_public


class _PublicHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PublicHTTPConnection, req)


CA_BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cacert.pem")   # Mozilla roots (certifi), shipped
ANDROID_CA_DIR = "/system/etc/security/cacerts"                                           # Android system roots (hashed PEMs)
_SSL_CTX = None


def ssl_context():
    """TLS for the exit: the system's roots plus the shipped Mozilla bundle, so https works on every device. The Python
    inside the Android app and a packed node have no system store (12.12.2026: every https page over the everyday phone
    as gateway failed with CERTIFICATE_VERIFY_FAILED, owner 13:48: ship certifi, never switch the check off).
    Order: system store (create_default_context), the bundle mesh/cacert.pem, a certifi package if present, and as a last
    resort Android's /system/etc/security/cacerts. Hostname check and CERT_REQUIRED stay on whatever is found."""
    global _SSL_CTX
    if _SSL_CTX is not None:
        return _SSL_CTX
    ctx = ssl.create_default_context()
    for where in (CA_BUNDLE, _certifi_file()):
        if where and os.path.isfile(where):
            try:
                ctx.load_verify_locations(cafile=where)
                break
            except (ssl.SSLError, OSError):
                continue
    if not ca_count(ctx) and os.path.isdir(ANDROID_CA_DIR):
        try:
            ctx.load_verify_locations(capath=ANDROID_CA_DIR)
        except (ssl.SSLError, OSError):
            pass
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    _SSL_CTX = ctx
    return ctx


def ca_count(ctx) -> int:
    """How many root certificates the context trusts (0 = every https page would fail)."""
    try:
        return int(ctx.cert_store_stats().get("x509_ca", 0))
    except (AttributeError, ValueError):
        return 0


def _certifi_file():
    try:
        import certifi   # noqa: WPS433 (optional, the bundle above is the shipped copy of it)
        return certifi.where()
    except Exception:   # noqa: BLE001
        return None


class _PublicHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self):
        super().__init__(context=ssl_context())

    def https_open(self, req):
        return self.do_open(_PublicHTTPSConnection, req, context=self._context)


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme not in ("http", "https"):
            raise BlockedAddress(f"redirect to {newurl[:80]} blocked (only http/https)")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    """Only http and https (no file:, ftp:, data:), no proxy from the environment, every hop and redirect checked."""
    o = urllib.request.OpenerDirector()
    for h in (_PublicHTTPHandler(), _PublicHTTPSHandler(), _Redirects(), urllib.request.HTTPDefaultErrorHandler(),
              urllib.request.HTTPErrorProcessor()):
        o.add_handler(h)
    return o


def check_url(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise BlockedAddress(f"only http(s) addresses on the internet exit, not {url[:80]!r}")


def _gunzip(raw, limit):
    """Decompresses at most limit bytes (a small gzip bomb cannot blow up the exit's memory)."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        return d.decompress(raw, limit)
    except zlib.error:
        return raw[:limit]


def _fetch_http(url, limit, ua=None):
    check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": ua or UA, "Accept-Encoding": "gzip",
                                               "Accept-Language": "en-US,en;q=0.8"})
    try:
        r = _opener().open(req, timeout=20)
    except urllib.error.URLError as e:
        if isinstance(e.reason, BlockedAddress):   # urllib wraps the refusal from the connect step
            raise e.reason from None
        raise
    with r:
        raw = r.read(limit + 1)
        if r.headers.get("Content-Encoding") == "gzip":
            raw = _gunzip(raw, limit)
        return raw[:limit], r.geturl(), r.headers.get_content_type(), r.headers.get_content_charset()


class BudgetExceeded(Exception):
    """The upstream budget of this request is used up (Fetcher(budget=…), node.exit_upstream_budget; audit 6373 E7)."""


class Fetcher:
    """Fetches the main page and its parts: from the internet (gateway) or from a folder (BYTE's own page).
    `budget`: bytes this fetcher may pull in total for ONE request (security audit 6373, E7; task 3812): the gateway
    couples it to what the asker pays for (`max_reply`); until 0.129 a page with 30 pictures × 2 MB and 12 sheets × 400 kB
    (~70 MB) was fetched whatever the asker allowed. A part beyond the budget is left out (prefetch), the main page is cut
    at what is left; parts run PARTS_PARALLEL at once, so the overshoot is at most that many × one part. None = no budget
    (own folders, tests)."""

    def __init__(self, folder=None, budget=None):
        self.folder = folder
        self.fetched = 0
        self.budget = int(budget) if budget else None
        self._count = threading.Lock()   # parts are fetched in parallel (prefetch)

    def fetch(self, url, limit=IMAGE_MAX, ua=None):
        if self.budget is not None:
            with self._count:
                left = self.budget - self.fetched
            if left <= 0:
                raise BudgetExceeded(f"upstream budget of {self.budget} B for this request is used up")
            limit = min(int(limit), left)
        if self.folder:
            path = urllib.parse.urlparse(url).path.lstrip("/") or "index.html"
            root = os.path.realpath(self.folder)
            target = os.path.realpath(os.path.join(root, urllib.parse.unquote(path)))
            try:
                inside = os.path.commonpath([root, target]) == root    # not a sibling folder like "site2"
            except ValueError:                                         # other drive (Windows)
                inside = False
            if not inside or not os.path.isfile(target):
                raise FileNotFoundError(path)
            with open(target, "rb") as f:
                raw = f.read(limit)
            with self._count:
                self.fetched += len(raw)
            return raw, url, mimetypes.guess_type(target)[0] or "application/octet-stream", "utf-8"
        raw, end, type_, cs = _fetch_http(url, limit, ua)
        with self._count:
            self.fetched += len(raw)
        return raw, end, type_, cs

    def prefetch(self, urls, limit=IMAGE_MAX):
        """The parts of a page (pictures, style sheets) fetched at the same time, PARTS_PARALLEL at once: {url: (bytes,
        type) or None}. One after the other a page with 30 pictures took 12-19 s (task f6a4)."""
        urls = list(dict.fromkeys(u for u in urls if u))

        def one(u):
            try:
                b, _, type_, _ = self.fetch(u, limit)
                return u, (b, type_)
            except Exception:   # noqa: BLE001 (a missing part is left out)
                return u, None
        if not urls:
            return {}
        with ThreadPoolExecutor(max_workers=min(PARTS_PARALLEL, len(urls))) as ex:
            return dict(ex.map(one, urls))


class _Reader(HTMLParser):
    """Pulls out the title, headings, paragraphs, lists and images (reader mode)."""
    BLOCK = {"h1", "h2", "h3", "h4", "p", "li", "blockquote", "pre", "figcaption", "td", "th", "dt", "dd"}
    SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "form", "button", "iframe", "template", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.parts, self.images = "", [], []
        self._skip = 0
        self._block = None
        self._text = []
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag in self.SKIP:
            self._skip += 1
        if self._skip:
            return
        if tag in self.BLOCK:
            self._end()
            self._block = tag
        if tag == "img":
            src = a.get("src") or a.get("data-src")
            if src and not src.startswith("data:"):
                self._end()
                self.parts.append(("img", src, a.get("alt") or ""))   # <img alt> without a value gives None
        if tag == "br":
            self._text.append(" ")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in self.SKIP and self._skip:
            self._skip -= 1
            return
        if tag in self.BLOCK and self._block == tag:
            self._end()

    def handle_data(self, d):
        if self._in_title:
            self.title += d
        if not self._skip and self._block:
            self._text.append(d)

    def _end(self):
        t = re.sub(r"\s+", " ", "".join(self._text)).strip()
        if t and self._block:
            self.parts.append((self._block, t))
        self._text, self._block = [], None


# The only image formats the exit decodes. A web page's images are JPEG, PNG, GIF or WebP; everything else Pillow
# could open (TIFF, EPS via Ghostscript, PDF, BMP, FlashPix, MSP, PSD, ...) is where most of its decoder advisories
# sit (release checklist R19, 31.12.2026) and is left out as is, so those decoders are never reached from the network.
IMAGE_FORMATS = ("JPEG", "PNG", "GIF", "WEBP")


def _shrink_image(raw: bytes, width: int, quality: int, gray: bool):
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        im = Image.open(io.BytesIO(raw), formats=IMAGE_FORMATS)
        im.load()
        if getattr(im, "n_frames", 1) > 1:
            im.seek(0)
        im = im.convert("L" if gray else "RGB")
        if im.width > width:
            im = im.resize((width, max(1, im.height * width // im.width)))
        out = io.BytesIO()
        im.save(out, "JPEG", quality=quality, optimize=True)
        return out.getvalue()
    except Exception:   # noqa: BLE001 (just leave out broken or unknown images)
        return None


def _data_uri(type_, raw):
    return f"data:{type_};base64,{base64.b64encode(raw).decode()}"


def reader_mode(fetcher: Fetcher, url: str, raw: bytes, cs: str) -> str:
    p = _Reader()
    p.feed(raw.decode(cs or "utf-8", "replace"))
    p._end()
    out, images = [], 0
    chars = 0
    # the first pictures at once (twice the 6 shown: tiny icons and broken ones fall out)
    got = fetcher.prefetch([urllib.parse.urljoin(url, t[1]) for t in p.parts if t[0] == "img"][:12])
    for t in p.parts:
        if t[0] == "img":
            if images >= 6:
                continue
            b = (got.get(urllib.parse.urljoin(url, t[1])) or (None,))[0]
            if b is None:
                continue
            small = _shrink_image(b, 240, 25, True)
            if small and len(small) > 400:
                images += 1
                out.append(f'<img src="{_data_uri("image/jpeg", small)}" alt="{html.escape(t[2] or "")}">')
            continue
        tag, text = t
        if chars > 60000:
            break
        chars += len(text)
        tag = tag if tag in ("h1", "h2", "h3", "h4", "li", "blockquote", "pre") else "p"
        out.append(f"<{tag}>{html.escape(text)}</{tag}>")
    title = html.escape(p.title.strip() or url)
    # the page's own first heading usually repeats the title («Wetter Zermatt - bergfex» stood there twice, task 10b2):
    # the title line is shown only when the page has no heading that says the same
    norm = lambda t: " ".join(html.unescape(t).lower().split())   # noqa: E731
    heads = [norm(t[1]) for t in p.parts if t[0] in ("h1", "h2")][:2]
    if heads and (norm(title) in heads or any(h and (h in norm(title) or norm(title) in h) for h in heads)):
        head_line = ""
    else:
        head_line = f"<h1>{title}</h1>"
    style = ("body{font:17px/1.5 system-ui,sans-serif;margin:14px;color:#e8f1f7;background:#0b1e2d}"
             "img{max-width:100%;display:block;margin:8px 0;border-radius:8px}h1,h2,h3{line-height:1.2}"
             "li{margin-left:1em}")
    return (f"<!doctype html><html><head><meta charset=utf-8>{CSP}<title>{title}</title><style>{style}</style>"
            f"</head><body>{head_line}{''.join(out)}</body></html>")


def _lazy_pictures(t: str) -> str:
    """Pictures a site loads lazily carry the real address in data-src (the src is empty, missing or a tiny data: dot).
    Without scripts nothing would ever load them: the real address becomes the src (example.org, news sites, 22.12.2026)."""
    def one(m):
        tag = m.group(0)
        lazy = re.search(r"(?i)\sdata-(?:src|lazy-src|original)=[\"']([^\"']+)[\"']", tag)
        if not lazy:
            return tag
        src = re.search(r"(?i)\ssrc=[\"']([^\"']*)[\"']", tag)
        if src and src.group(1).strip() and not src.group(1).startswith("data:"):
            return tag     # a real picture is there already
        tag = re.sub(r"(?i)\ssrc=[\"'][^\"']*[\"']", "", tag)
        return tag[:4] + f' src="{lazy.group(1)}"' + tag[4:]
    return re.sub(r"(?is)<img\b[^>]*>", one, t)


def _css_sealed(css: str) -> str:
    """CSS without a way out: no @import, every url() that is not a data: address becomes none (pictures, fonts, cursors)."""
    css = re.sub(r"(?i)@import[^;]+;", "", css)
    return re.sub(r"(?i)url\(\s*(?!['\"]?\s*data:)[^)]*\)", "none", css)


def full_page(fetcher: Fetcher, url: str, raw: bytes, cs: str, pictures: bool = True) -> str:
    """The page as the site sent it, minus everything that runs or reaches out: scripts, frames, <base> (links resolve
    against the real address in the app), <meta refresh> (a sealed frame must never navigate by itself), the site's own
    CSP. Style sheets and pictures come along inside the document; `pictures=False` leaves the pictures out (form
    full_light, the gateway's fallback when the page does not fit the browser's limit)."""
    t = raw.decode(cs or "utf-8", "replace")
    t = re.sub(r"(?is)<script\b.*?</script>", "", t)
    t = re.sub(r"(?is)<noscript\b.*?</noscript>", "", t)
    t = re.sub(r"(?is)<iframe\b.*?</iframe>", "", t)
    t = re.sub(r"(?is)<(?:base|iframe|frame|embed|object|portal)\b[^>]*>", "", t)
    t = re.sub(r"(?i)\s(srcset|integrity|crossorigin)=(\"[^\"]*\"|'[^']*')", "", t)
    t = re.sub(r"(?i)<meta[^>]+http-equiv=[\"']?content-security-policy[^>]*>", "", t)
    t = re.sub(r"(?i)<meta[^>]+http-equiv=[\"']?refresh[^>]*>", "", t)
    t = _lazy_pictures(t)
    total = [0]
    links = re.findall(r"(?is)<link\b[^>]*rel=[\"']?stylesheet[^>]*>", t)
    hrefs = [re.search(r"(?i)href=[\"']([^\"']+)", x) for x in links]
    sheets = fetcher.prefetch([urllib.parse.urljoin(url, html.unescape(h.group(1))) for h in hrefs if h][:12], 400_000)
    srcs = [html.unescape(x) for x in re.findall(r"(?is)<img\b[^>]*?\ssrc=[\"']([^\"']+)[\"']", t) if not x.startswith("data:")]
    pics = fetcher.prefetch([urllib.parse.urljoin(url, x) for x in srcs][:30]) if pictures else {}

    def style(m):
        href = re.search(r"(?i)href=[\"']([^\"']+)", m.group(0))
        if not href or total[0] > 1_500_000:
            return ""
        got = sheets.get(urllib.parse.urljoin(url, html.unescape(href.group(1))))
        if got is None:
            return ""
        css = _css_sealed(got[0].decode("utf-8", "replace"))
        total[0] += len(css)
        return f"<style>{css}</style>"

    t = re.sub(r"(?is)<link\b[^>]*rel=[\"']?stylesheet[^>]*>", style, t)
    t = re.sub(r"(?is)<link\b[^>]*>", "", t)
    # the page's own <style> blocks and style="" attributes reach out too (Wikipedia: lock icons from upload.wikimedia.org
    # in an inline block, seen by the app's WebView 22.12.2026): sealed the same way as the sheets
    t = re.sub(r"(?is)(<style\b[^>]*>)(.*?)(</style>)", lambda m: m.group(1) + _css_sealed(m.group(2)) + m.group(3), t)
    t = re.sub(r"(?i)(\sstyle=)(\"[^\"]*\"|'[^']*')", lambda m: m.group(1) + _css_sealed(m.group(2)), t)
    count = [0]

    def image(m):
        src = html.unescape(m.group(2))
        if src.startswith("data:") or count[0] >= 30 or total[0] > 6_000_000:
            return m.group(1) + '""'
        got = pics.get(urllib.parse.urljoin(url, src))
        if got is None:
            return m.group(1) + '""'
        b, type_ = got
        if len(b) > 300_000:
            k = _shrink_image(b, 1000, 70, False)
            if k:
                b, type_ = k, "image/jpeg"
        count[0] += 1
        total[0] += len(b)
        return m.group(1) + '"' + _data_uri(type_ or "image/png", b) + '"'

    t = re.sub(r"(?is)(<img\b[^>]*?\ssrc=)[\"']([^\"']+)[\"']", image, t)
    t = re.sub(r"(?is)\s(data-src|data-srcset|poster)=(\"[^\"]*\"|'[^']*')", "", t)
    head = f"<meta charset=utf-8>{CSP}"
    if re.search(r"(?i)<head[^>]*>", t):
        t = re.sub(r"(?i)<head[^>]*>", lambda m: m.group(0) + head, t, count=1)
    else:
        t = head + t
    return t


SOURCE_MAX = 600_000     # form «source»: the page's own HTML without scripts and styles, no parts fetched


def source_page(raw: bytes, cs: str) -> str:
    """The HTML as the site sent it, without <script>/<style>/<noscript> and comments, capped at SOURCE_MAX: what a web
    search needs (the requesting node reads the result list itself, mesh/search_service.web_hits; task b17c). No images,
    no style sheets are fetched: a search answer is a few dozen kB instead of a reader-mode page with pictures."""
    text = raw[:SOURCE_MAX * 2].decode(cs or "utf-8", "replace")
    text = re.sub(r"(?is)<(script|style|noscript|svg)\b.*?</\1\s*>", " ", text)
    text = re.sub(r"(?s)<!--.*?-->", " ", text)
    return text[:SOURCE_MAX]


def prepare(fetcher: Fetcher, url: str, form: str, requester: str | None = "") -> dict:
    """form: reader_mode | full | size (builds both, reports only the sizes; result cached for 2 min) | source (the HTML
    itself without scripts, nothing else fetched: web searches) | hits (a search engine's result page read here, only the
    list of hits goes back as JSON: a few kB instead of the page, task f6a4).
    `requester`: whose cache the page lives in (the gateway passes the proven sender's device id). Each requester has
    his own entries: with one shared cache a page someone fetched shortly before came back in a few ms, so anybody could
    time the gateway and learn which address another user had just visited (tasks 61b2/7bad, fixed in task 96c3).
    None = a requester the gateway cannot tell apart from others (no proven sender): nothing kept, nothing reused."""
    t0 = time.time()
    if form in ("source", "hits"):
        from . import search_service   # the engines and their parsers live there (no import at load: no cycle)
        k = search_service.engine_of(url)
        if form == "hits" and not k:
            raise ValueError("Not a search engine this gateway reads")
        ua = (search_service.WEB_ENGINES.get(k) or {}).get("ua")
        raw, end, type_, cs = fetcher.fetch(url, PAGE_MAX, ua=ua)
        page = source_page(raw, cs)
        if form == "hits":
            r = search_service.gateway_hits(url, page)
            if search_service.ask_again(k, page, r):
                # Bing answers a cookieless client with its own «There are no results» page about every fourth time, the
                # same query a second later with the full list (measured 25.12.2026 from the PC: 2 of 8, task 2e51; the
                # phone's search «Example» came back empty through the phone-B gateway). One more fetch, never a third.
                raw, end, type_, cs = fetcher.fetch(url, PAGE_MAX, ua=ua)
                page = source_page(raw, cs)
                r = search_service.gateway_hits(url, page)
                r["asked_twice"] = True
                if not r["hits"] and search_service.ask_again(k, page, r):
                    r["note"] = search_service.NO_RESULTS_TWICE
            page = json.dumps(r, ensure_ascii=False)
        content = gzip.compress(page.encode("utf-8"), 6)
        header = {"url": end, "original_bytes": fetcher.fetched, "sizes": {form: len(content)},
                  "prepared_ms": round((time.time() - t0) * 1000), "form": form}
        return {"head": header, "content": content}
    # only the form asked for is built (task f6a4: reader mode waited 13-19 s for the full page and all its pictures that
    # nobody had asked for, 0.03 MB came back); «size» builds both. The page itself is fetched once and kept 2 min.
    cache_key = (fetcher.folder or "", requester, url)
    ready = _CACHE.get(cache_key) if requester is not None else None
    if not ready or time.time() - ready["time"] >= 120:
        raw, end, type_, cs = fetcher.fetch(url, PAGE_MAX)
        ready = {"time": time.time(), "url": end, "original": fetcher.fetched, "raw": raw, "cs": cs,
                 "plain": "html" not in (type_ or "") and not raw.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))}
        if requester is not None:
            _CACHE[cache_key] = ready
        for k in [k for k, v in _CACHE.items() if time.time() - v["time"] > 300]:
            _CACHE.pop(k, None)
        while len(_CACHE) > CACHE_MAX:                       # many different addresses: drop the oldest
            _CACHE.pop(min(_CACHE, key=lambda k: _CACHE[k]["time"]), None)
    for f in (("reader_mode", "full") if form == "size" else (form,)):
        if f in ready:
            continue
        if f not in ("reader_mode", "full", "full_light"):
            raise ValueError(f"Unknown form: {f}")
        if ready["plain"]:
            text = html.escape(ready["raw"][:200000].decode(ready["cs"] or "utf-8", "replace"))
            page = f"<!doctype html><meta charset=utf-8>{CSP}<pre>{text}</pre>"
        else:
            before = fetcher.fetched
            if f == "reader_mode":
                page = reader_mode(fetcher, ready["url"], ready["raw"], ready["cs"])
            else:
                page = full_page(fetcher, ready["url"], ready["raw"], ready["cs"], pictures=(f == "full"))
            ready["original"] += fetcher.fetched - before   # the pictures fetched for this form
        ready[f] = gzip.compress(page.encode("utf-8"), 9)
    sizes = {f: len(ready[f]) for f in ("reader_mode", "full", "full_light") if f in ready}
    header = {"url": ready["url"], "original_bytes": ready["original"], "sizes": sizes,
              "prepared_ms": round((time.time() - t0) * 1000)}
    if form == "size":
        return {"head": header, "content": b""}
    if form == "full_light":   # the whole page to the app (it renders it like «full»), only without pictures
        return {"head": dict(header, form="full", pictures=False), "content": ready[form]}
    return {"head": dict(header, form=form), "content": ready[form]}


def reply_bytes(header: dict, content: bytes) -> bytes:
    k = json.dumps(header, ensure_ascii=False).encode()
    return len(k).to_bytes(4, "big") + k + content


def read_reply(data: bytes):
    n = int.from_bytes(data[:4], "big")
    return json.loads(data[4:4 + n]), data[4 + n:]


# --- is the internet really there? (task e4bf, 22.12.2026) ---
UNREACHABLE = ("errno -2", "errno -3", "try again", "name or service not known", "getaddrinfo", "11001", "11002",
               "nodename nor servname", "network is unreachable", "temporary failure in name resolution", "no address associated")


def unreachable(text) -> bool:
    """Does this error text of a gateway mean «I cannot reach the internet at all» (no name lookup, no uplink), as opposed to
    one page that does not exist or a site with a problem? Then the asking node leaves that gateway out for a while and
    takes the next one (node.browse / exit_bad)."""
    t = str(text or "").lower()
    return any(m in t for m in UNREACHABLE)


def names_resolve(host="example.com", timeout=4.0) -> bool:
    """Can this device look up a name right now? A device may have an IP route (the 1.1.1.1 check) and still no working
    DNS (a Linux box behind a BYTE hotspot, 22.12.2026): then it is no gateway, pages would fail for everyone who picks it.
    The lookup runs in a helper thread so a hanging resolver never blocks the node's 20-s tick."""
    import threading
    out = []

    def look():
        try:
            socket.getaddrinfo(host, 443, 0, socket.SOCK_STREAM)
            out.append(True)
        except (OSError, UnicodeError):
            out.append(False)
    t = threading.Thread(target=look, daemon=True)
    t.start()
    t.join(timeout)
    return bool(out and out[0])
