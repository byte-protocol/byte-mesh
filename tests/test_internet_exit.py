"""Tests: the internet exit only fetches public http(s) addresses (SSRF guard, SECURITY_REVIEW F3), limits gzip and
its page cache, and a BYTE page folder cannot be left. Local servers on 127.0.0.1 only, no outside network needed.
    python -m pytest tests/test_internet_exit.py"""
import base64
import gzip
import http.server
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import internet_exit as ie  # noqa: E402


class _Server:
    """Tiny HTTP server on 127.0.0.1: routes = {path: (status, headers, body)}."""

    def __init__(self, routes):
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                status, headers, body = routes.get(self.path, (404, {}, b"no"))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class ReaderTitleTest(unittest.TestCase):
    """Reader mode: the title line is not repeated when the page's first heading says the same (task 10b2)."""

    def test_title_once(self):
        f = ie.Fetcher(); f.prefetch = lambda urls: {}
        same = b"<html><head><title>Wetter Zermatt - bergfex</title></head><body><h1>Wetter Zermatt - bergfex</h1><p>Sonnig.</p></body></html>"
        out = ie.reader_mode(f, "https://x.test/", same, "utf-8")
        self.assertEqual(out.count("Wetter Zermatt - bergfex</h1>"), 1, out)
        other = b"<html><head><title>bergfex</title></head><body><h2>Schneebericht</h2><p>Sonnig.</p></body></html>"
        out = ie.reader_mode(f, "https://x.test/", other, "utf-8")
        self.assertIn("<h1>bergfex</h1>", out)
        self.assertIn("<h2>Schneebericht</h2>", out)


class PublicAddressTest(unittest.TestCase):
    def test_classification(self):
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                   "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:192.168.0.1", "224.0.0.1",
                   "255.255.255.255", "not-an-ip"):
            self.assertFalse(ie.public_ip(ip), ip)
        for ip in ("1.1.1.1", "93.184.215.14", "2606:4700:4700::1111"):
            self.assertTrue(ie.public_ip(ip), ip)


class SsrfTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.secret = os.path.join(self.dir, "secret.txt")
        with open(self.secret, "wb") as f:
            f.write(b"TOP-SECRET-KEY-123")
        self.file_url = "file:///" + self.secret.replace("\\", "/").lstrip("/")

    def test_file_and_other_schemes_blocked(self):
        for url in (self.file_url, "ftp://example.com/x", "data:text/plain,hi", "gopher://example.com/",
                    "javascript:alert(1)", "http:///nohost"):
            with self.assertRaises(ie.BlockedAddress, msg=url):
                ie.Fetcher().fetch(url)

    def test_inner_addresses_blocked(self):
        srv = _Server({"/": (200, {"Content-Type": "text/html"}, b"<title>inner</title>")})
        try:
            for url in (f"http://127.0.0.1:{srv.port}/", f"http://localhost:{srv.port}/",
                        "http://169.254.169.254/latest/", "http://10.0.0.1/", "http://192.168.1.1/", "http://[::1]/",
                        "http://0.0.0.0/"):
                with self.assertRaises(ie.BlockedAddress, msg=url):
                    ie.Fetcher().fetch(url)
            ie._CACHE.clear()
            with self.assertRaises(ie.BlockedAddress):
                ie.prepare(ie.Fetcher(), f"http://127.0.0.1:{srv.port}/", "reader_mode")
        finally:
            srv.close()

    def test_redirect_to_inner_or_file_blocked(self):
        srv = _Server({"/to-inner": (302, {"Location": "http://127.0.0.2:9/admin"}, b""),
                       "/to-file": (302, {"Location": self.file_url}, b""),
                       "/ok": (200, {"Content-Type": "text/plain"}, b"fine")})
        try:   # pretend 127.0.0.1 is the public internet; the redirect target 127.0.0.2 stays inner
            with mock.patch.object(ie, "public_ip", lambda ip: ip == "127.0.0.1"):
                self.assertEqual(ie.Fetcher().fetch(f"http://127.0.0.1:{srv.port}/ok")[0], b"fine")
                with self.assertRaises(ie.BlockedAddress):
                    ie.Fetcher().fetch(f"http://127.0.0.1:{srv.port}/to-inner")
                with self.assertRaises((ie.BlockedAddress, urllib.error.HTTPError)):   # urllib refuses it, too
                    ie.Fetcher().fetch(f"http://127.0.0.1:{srv.port}/to-file")
        finally:
            srv.close()

    def test_page_cannot_embed_local_files(self):
        """The F3 exploit: a public page with <img src="file:///..."> made the exit embed its own files."""
        page = (f'<html><head><title>t</title><link rel="stylesheet" href="{self.file_url}"></head><body>'
                f'<p>hello world</p><img src="{self.file_url}"><img src="http://127.0.0.2:9/x.png"></body></html>'
                ).encode()
        srv = _Server({"/": (200, {"Content-Type": "text/html"}, page)})
        try:
            with mock.patch.object(ie, "public_ip", lambda ip: ip == "127.0.0.1"):
                ie._CACHE.clear()
                r = ie.prepare(ie.Fetcher(), f"http://127.0.0.1:{srv.port}/", "full")
            html = gzip.decompress(r["content"])
            self.assertIn(b"hello world", html)
            self.assertNotIn(b"TOP-SECRET", html)
            self.assertNotIn(base64.b64encode(b"TOP-SECRET-KEY-123")[:16], html)
        finally:
            ie._CACHE.clear()
            srv.close()


class LimitsTest(unittest.TestCase):
    def test_gzip_bomb_is_capped(self):
        bomb = gzip.compress(b"\0" * (40 * 1024 * 1024))
        self.assertLess(len(bomb), 100_000)
        self.assertEqual(len(ie._gunzip(bomb, 1000)), 1000)

    def test_cache_is_capped(self):
        ie._CACHE.clear()
        try:
            for i in range(ie.CACHE_MAX + 10):
                d = tempfile.mkdtemp()
                with open(os.path.join(d, "index.html"), "w") as f:
                    f.write(f"<p>page {i}</p>")
                ie.prepare(ie.Fetcher(d), "http://byte.internal/", "size")
            self.assertLessEqual(len(ie._CACHE), ie.CACHE_MAX)
        finally:
            ie._CACHE.clear()


class CachePerRequesterTest(unittest.TestCase):
    """The page cache is kept per requester (task 96c3): a shared one answered a page another user had just fetched in a
    few ms, so its timing told who visited what (tasks 61b2/7bad)."""

    def setUp(self):
        ie._CACHE.clear()
        self.d = tempfile.mkdtemp()
        with open(os.path.join(self.d, "index.html"), "w") as f:
            f.write("<html><head><title>t</title></head><body><p>a page somebody visits</p></body></html>")

    def tearDown(self):
        ie._CACHE.clear()

    def fetched(self, requester):
        f = ie.Fetcher(self.d)
        ie.prepare(f, "http://byte.internal/", "reader_mode", requester)
        return f.fetched   # 0 = served from the cache, nothing read

    def test_same_requester_reuses(self):
        self.assertGreater(self.fetched("alice"), 0)
        self.assertEqual(self.fetched("alice"), 0)

    def test_other_requester_fetches_again(self):
        self.assertGreater(self.fetched("alice"), 0)
        self.assertGreater(self.fetched("bob"), 0)    # no trace of Alice's visit, same work as a first visit
        self.assertEqual(self.fetched("bob"), 0)

    def test_unknown_requester_keeps_nothing(self):
        self.assertGreater(self.fetched(None), 0)
        self.assertGreater(self.fetched(None), 0)
        self.assertEqual(ie._CACHE, {})


class FolderTest(unittest.TestCase):
    def test_sibling_folder_and_traversal_blocked(self):
        base = tempfile.mkdtemp()
        site, sibling = os.path.join(base, "site"), os.path.join(base, "site2")
        os.makedirs(site)
        os.makedirs(sibling)
        with open(os.path.join(site, "index.html"), "w") as f:
            f.write("<p>home</p>")
        with open(os.path.join(sibling, "secret.txt"), "w") as f:
            f.write("secret")
        f = ie.Fetcher(site)
        self.assertEqual(f.fetch("http://byte.internal/")[0], b"<p>home</p>")
        for path in ("../site2/secret.txt", "%2e%2e/site2/secret.txt", "..%2fsite2%2fsecret.txt",
                     "../../site2/secret.txt", sibling.replace("\\", "/").lstrip("/") + "/secret.txt"):
            with self.assertRaises(FileNotFoundError, msg=path):
                f.fetch("http://byte.internal/" + path)


if __name__ == "__main__":
    unittest.main()


class TlsRoots(unittest.TestCase):
    """https on every device: the exit trusts the system roots plus the shipped Mozilla bundle mesh/cacert.pem (12.12.2026:
    the everyday phone as gateway failed every https page with CERTIFICATE_VERIFY_FAILED, the app's Python has no system
    store). Verification is never switched off."""

    def setUp(self):
        ie._SSL_CTX = None

    def tearDown(self):
        ie._SSL_CTX = None

    def test_bundle_shipped_and_loaded(self):
        self.assertTrue(os.path.isfile(ie.CA_BUNDLE), "mesh/cacert.pem ships with the node")
        with open(ie.CA_BUNDLE, "rb") as f:
            self.assertGreater(f.read().count(b"BEGIN CERTIFICATE"), 100)
        ctx = ie.ssl_context()
        self.assertGreater(ie.ca_count(ctx), 100)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ie.ssl.CERT_REQUIRED)
        self.assertIs(ie.ssl_context(), ctx, "one context, reused")

    def test_without_system_store_the_bundle_alone_is_enough(self):
        """Like the Android app: create_default_context finds no roots at all."""
        def empty():
            c = ie.ssl.SSLContext(ie.ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = True
            c.verify_mode = ie.ssl.CERT_REQUIRED
            return c
        with mock.patch.object(ie.ssl, "create_default_context", empty), mock.patch.object(ie, "_certifi_file", lambda: None):
            self.assertEqual(ie.ca_count(empty()), 0)
            ctx = ie.ssl_context()
        self.assertGreater(ie.ca_count(ctx), 100)
        self.assertEqual(ctx.verify_mode, ie.ssl.CERT_REQUIRED)

    def test_handler_uses_the_context(self):
        h = ie._PublicHTTPSHandler()
        self.assertIs(h._context, ie.ssl_context())


class ReaderModeAlt(unittest.TestCase):
    def test_img_alt_without_value(self):
        """wikipedia.org has <img alt src=...>: HTMLParser gives alt=None, reader mode crashed with
        'NoneType' object has no attribute 'replace' (12.12.2026 14:11, every page through the PC gateway failed)."""
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
        srv = _Server({"/": (200, {"Content-Type": "text/html; charset=utf-8"},
                              b"<html><head><title>T</title></head><body><h1>Head</h1><p>Text</p><img alt src=\"/i.png\"></body></html>"),
                       "/i.png": (200, {"Content-Type": "image/png"}, png)})
        try:
            with mock.patch.object(ie, "public_ip", lambda ip: ip == "127.0.0.1"):
                r = ie.prepare(ie.Fetcher(), f"http://127.0.0.1:{srv.port}/", "reader_mode")
            self.assertTrue(r["head"]["sizes"]["reader_mode"] > 0)
            self.assertIn(b"Head", gzip.decompress(r["content"]))
        finally:
            srv.close()



class FullPageTest(unittest.TestCase):
    """The whole page (form «full», the browser's default since 22.12.2026, task gp7-browse): layout, every article,
    style sheets and pictures inside the document; lazy pictures (data-src) taken; <base> and <meta refresh> out;
    «full_light» = the same page without pictures (the gateway's fallback when the page does not fit the browser's limit)."""
    PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
    PAGE = (b'<!doctype html><html><head><title>Block Zero</title><base href="https://other.example/x/">'
            b'<meta http-equiv="refresh" content="0;url=https://evil.example/">'
            b'<link rel="stylesheet" href="/assets/styles.css"><style>.hero{color:red}.lock a{background:url("//upload.example/lock.svg") right}</style></head><body>'
            b'<header class="top" style="background: url(/top.png); color: #fff"><img src="/logo.png" alt="Block Zero" height="52"></header>'
            b'<article class="card"><h2>One</h2><p>first</p></article><article class="card"><h2>Two</h2><p>second</p></article>'
            b'<article class="card"><h2>Three</h2><p>third</p></article>'
            b'<img data-src="/lazy.png" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" alt="lazy">'
            b'<a href="/about">About</a></body></html>')

    def _serve(self):
        return _Server({"/": (200, {"Content-Type": "text/html; charset=utf-8"}, self.PAGE),
                        "/assets/styles.css": (200, {"Content-Type": "text/css"}, b".card{background:url(/bg.png);border:1px solid #333}"),
                        "/logo.png": (200, {"Content-Type": "image/png"}, self.PNG),
                        "/lazy.png": (200, {"Content-Type": "image/png"}, self.PNG)})

    def test_full_keeps_layout_and_every_article(self):
        srv = self._serve()
        try:
            with mock.patch.object(ie, "public_ip", lambda ip: ip == "127.0.0.1"):
                ie._CACHE.clear()
                r = ie.prepare(ie.Fetcher(), f"http://127.0.0.1:{srv.port}/", "full")
            page = gzip.decompress(r["content"]).decode()
            self.assertEqual(r["head"]["form"], "full")
            self.assertEqual(page.count("<article"), 3, "every article stays (the app showed only the first one before)")
            self.assertIn('class="card"', page, "classes stay: the site's own layout")
            self.assertIn(".hero{color:red}", page)
            self.assertIn("border:1px solid #333", page, "the style sheet came along, inline")
            self.assertNotIn("url(/bg.png)", page, "no address to the outside in CSS")
            self.assertNotIn("upload.example", page, "the page's own <style> block is sealed too (Wikipedia lock icons)")
            self.assertNotIn("url(/top.png)", page, "style attributes too")
            self.assertIn("color: #fff", page)
            self.assertEqual(page.count("data:image/png;base64,"), 2, "the logo and the lazy picture are inside the document")
            self.assertNotIn("<base", page)
            self.assertNotIn("refresh", page.lower().split("<body")[0].replace("data-src", ""), "a sealed frame never navigates by itself")
            self.assertNotIn("data-src", page)
            self.assertIn('href="/about"', page, "links stay as they are: the app resolves them against the real address")
        finally:
            srv.close()

    def test_full_light_has_no_pictures(self):
        srv = self._serve()
        try:
            with mock.patch.object(ie, "public_ip", lambda ip: ip == "127.0.0.1"):
                ie._CACHE.clear()
                f = ie.Fetcher()
                r = ie.prepare(f, f"http://127.0.0.1:{srv.port}/", "full_light")
            page = gzip.decompress(r["content"]).decode()
            self.assertEqual(r["head"]["form"], "full", "the app renders it like a full page")
            self.assertIs(r["head"]["pictures"], False)
            self.assertNotIn("data:image/png", page)
            self.assertEqual(page.count("<article"), 3)
            self.assertIn("border:1px solid #333", page, "styles stay, only the pictures are left out")
            self.assertIn("full_light", r["head"]["sizes"])
        finally:
            srv.close()

    def test_lazy_pictures(self):
        t = '<img class="a" data-src="/real.png" src="" alt="x"> <img src="/keep.png" data-src="/other.png"> <img data-lazy-src="/l.png">'
        out = ie._lazy_pictures(t)
        self.assertIn('<img src="/real.png" class="a" data-src="/real.png" alt="x">', out)
        self.assertIn('<img src="/keep.png" data-src="/other.png">', out, "a real src wins")
        self.assertIn('<img src="/l.png" data-lazy-src="/l.png">', out)

class ShrinkImageFormats(unittest.TestCase):
    """The exit decodes only JPEG, PNG, GIF and WebP (release checklist R19): a TIFF, BMP or EPS from a web page is
    left out before any of those decoders runs."""

    def setUp(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed")
        self.Image = Image

    def _bytes(self, fmt, mode="RGB", size=(40, 30)):
        import io
        buf = io.BytesIO()
        self.Image.new(mode, size, (200, 30, 30) if mode == "RGB" else 7).save(buf, fmt)
        return buf.getvalue()

    def test_web_formats_are_shrunk(self):
        for fmt in ("JPEG", "PNG", "GIF", "WEBP"):
            try:
                raw = self._bytes(fmt, "P" if fmt == "GIF" else "RGB")
            except Exception as e:   # noqa: BLE001 (a Pillow without that encoder)
                self.skipTest(f"{fmt}: {e}")
            out = ie._shrink_image(raw, 20, 50, False)
            self.assertIsInstance(out, bytes, fmt)
            self.assertEqual(out[:3], bytes((0xFF, 0xD8, 0xFF)), fmt)   # JPEG out

    def test_other_formats_are_left_out(self):
        for fmt in ("TIFF", "BMP", "PPM", "TGA"):
            raw = self._bytes(fmt)
            with mock.patch.object(self.Image, "open", wraps=self.Image.open) as op:
                self.assertIsNone(ie._shrink_image(raw, 20, 50, False), fmt)
                self.assertEqual(op.call_args.kwargs.get("formats"), ie.IMAGE_FORMATS)

    def test_garbage_and_eps_header_are_left_out(self):
        self.assertIsNone(ie._shrink_image(b"%!PS-Adobe-3.0 EPSF-3.0 %%BoundingBox: 0 0 10 10", 20, 50, False))
        self.assertIsNone(ie._shrink_image(bytes(64), 20, 50, False))
        self.assertIsNone(ie._shrink_image(b"", 20, 50, False))


if __name__ == "__main__":
    unittest.main()
