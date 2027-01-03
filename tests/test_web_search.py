"""Web searches through a gateway (task b17c, owner 16.12.2026 «searching on Google does not work»; 15.12. 16:52 «Google too
over the gateway»): the requesting node asks a gateway for the engine's result page (form «source») and reads the hits itself.

- source_page: scripts, styles and comments gone, capped;
- web_hits: DuckDuckGo (html) and Bing pages from 16.12.2026 give hits with address, title, text and domain; a Mojeek
  captcha page gives none and says so; a «JavaScript only» page says so;
- Engines.find for a web engine: hits + gateway + cost from a stub node; «Internet over BYTE off» and «too few relays»
  come back as honest notes.
- Since 0.74 (task f6a4, owner 16.12. 17:23): the gateway reads the result page itself (form «hits», only the list comes
  back, a small promise), an older gateway gets form «source»; Bing's desktop page (links inside bing.com/ck/a) gives
  10 hits; Google is not offered any more and a Google saved in a list is dropped.

python -I -X utf8 -m unittest discover -s tests -p test_web_search.py
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import internet_exit as ie  # noqa: E402
from mesh import search_service as ss, units  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples", "web_search")


def sample(k):
    return ie.source_page(open(os.path.join(DATA, k + ".html"), "rb").read(), "utf-8")


class Source(unittest.TestCase):
    def test_source_page_strips_scripts_and_caps(self):
        raw = b"<html><head><script>alert(1)</script><style>x{}</style></head><body><!-- c --><p>hi</p>" + b"a" * 2_000_000
        p = ie.source_page(raw, "utf-8")
        self.assertNotIn("alert", p)
        self.assertNotIn("x{}", p)
        self.assertNotIn("<!--", p)
        self.assertIn("<p>hi</p>", p)
        self.assertLessEqual(len(p), ie.SOURCE_MAX)

    def test_prepare_source_form(self):
        class F:
            fetched = 0
            folder = None

            def fetch(self, url, limit, ua=None):
                self.fetched = 20
                return b"<html><script>x</script><b>ok</b></html>", url, "text/html", "utf-8"
        r = ie.prepare(F(), "https://example.org/", "source")
        import gzip
        self.assertEqual(gzip.decompress(r["content"]).decode(), "<html> <b>ok</b></html>")
        self.assertEqual(r["head"]["form"], "source")
        self.assertEqual(r["head"]["original_bytes"], 20)


    def test_prepare_hits_form_sends_only_the_list(self):
        page = open(os.path.join(DATA, "bing_desktop.html"), "rb").read()
        seen = {}

        class F:
            fetched = 0
            folder = None

            def fetch(self, url, limit, ua=None):
                seen["ua"] = ua
                self.fetched = len(page)
                return page, url, "text/html", "utf-8"
        r = ie.prepare(F(), "https://www.bing.com/search?q=x&setlang=en", "hits")
        import gzip
        d = json.loads(gzip.decompress(r["content"]))
        self.assertEqual(len(d["hits"]), 10)
        self.assertEqual(d["engine"], "bing")
        self.assertLess(len(r["content"]), 8000, "a few kB instead of the page")
        self.assertIn("Firefox", seen["ua"], "Bing is asked as a desktop browser")
        with self.assertRaises(ValueError):
            ie.prepare(F(), "https://example.org/", "hits")   # the hits form reads search engines only

    def test_prepare_hits_asks_bing_again_after_its_no_results_page(self):
        """The gateway gets Bing's «no results» page first and the list on the second fetch: the list goes back, fetched
        exactly twice (task 2e51). Two «no results» pages in a row: no third fetch, the note says so."""
        import gzip
        empty = open(os.path.join(DATA, "bing_noresults.html"), "rb").read()
        full = open(os.path.join(DATA, "bing_desktop.html"), "rb").read()

        class F:
            fetched = 0
            folder = None

            def __init__(self, pages):
                self.pages, self.calls = list(pages), 0

            def fetch(self, url, limit, ua=None):
                self.calls += 1
                page = self.pages.pop(0)
                self.fetched += len(page)
                return page, url, "text/html", "utf-8"
        f = F([empty, full])
        d = json.loads(gzip.decompress(ie.prepare(f, "https://www.bing.com/search?q=Example&setlang=en", "hits")["content"]))
        self.assertEqual(f.calls, 2)
        self.assertEqual(len(d["hits"]), 10)
        self.assertTrue(d["asked_twice"])
        f = F([empty, empty, full])
        d = json.loads(gzip.decompress(ie.prepare(f, "https://www.bing.com/search?q=Example&setlang=en", "hits")["content"]))
        self.assertEqual(f.calls, 2, "never a third fetch")
        self.assertEqual(d["hits"], [])
        self.assertEqual(d["note"], ss.NO_RESULTS_TWICE)
        f = F([full, empty])
        d = json.loads(gzip.decompress(ie.prepare(f, "https://www.bing.com/search?q=Example&setlang=en", "hits")["content"]))
        self.assertEqual(f.calls, 1, "a list on the first fetch: no second one")
        self.assertNotIn("asked_twice", d)


class Hits(unittest.TestCase):
    def test_duckduckgo(self):
        r = ss.web_hits("duckduckgo", sample("duckduckgo"))
        self.assertGreaterEqual(len(r["hits"]), 5)
        h = r["hits"][0]
        self.assertEqual(h["url"], "https://www.wikipedia.org/")
        self.assertEqual(h["title"], "Wikipedia")
        self.assertEqual(h["domain"], "www.wikipedia.org")
        self.assertIn("encyclopedia", h["text"].lower())
        self.assertIsNone(r["note"])
        self.assertTrue(all("duckduckgo" not in h["domain"] for h in r["hits"]))

    def test_bing(self):
        r = ss.web_hits("bing", sample("bing"))
        self.assertGreaterEqual(len(r["hits"]), 3)
        self.assertEqual(r["hits"][0]["domain"], "www.wikipedia.org")
        self.assertTrue(r["hits"][0]["text"])
        self.assertIsNone(r["note"])

    def test_bing_desktop_links_decoded(self):
        r = ss.web_hits("bing", sample("bing_desktop"))
        self.assertEqual(len(r["hits"]), 10)
        self.assertTrue(all(h["url"].startswith("https://") and "bing.com" not in h["domain"] for h in r["hits"]))
        self.assertEqual(r["hits"][0]["domain"], "www.swiss.com")
        self.assertNotIn("Read more", r["hits"][0]["text"])

    def test_mojeek_captcha_says_so(self):
        r = ss.web_hits("mojeek", sample("mojeek"))
        self.assertEqual(r["hits"], [])
        self.assertIn("captcha", r["note"].lower())

    def test_javascript_only_page_says_so(self):
        r = ss.web_hits("google", "<html><title>x - Google Search</title><body>Update your browser</body></html>")
        self.assertEqual(r["hits"], [])
        self.assertIn("JavaScript", r["note"])

    def test_bing_no_results_page_is_recognised(self):
        """Bing's own «There are no results for Example» page (25.12.2026, every fourth answer to a cookieless desktop browser):
        no hits, the note says so, and the gateway may ask once more (task 2e51)."""
        page = sample("bing_noresults")
        r = ss.web_hits("bing", page)
        self.assertEqual(r["hits"], [])
        self.assertEqual(r["note"], ss.NO_RESULTS_NOTE)
        self.assertTrue(ss.ask_again("bing", page, r))
        self.assertFalse(ss.ask_again("bing", sample("bing_desktop"), ss.web_hits("bing", sample("bing_desktop"))), "a list is final")
        self.assertFalse(ss.ask_again("mojeek", sample("mojeek"), ss.web_hits("mojeek", sample("mojeek"))), "a captcha is final")

    def test_duckduckgo_challenge_says_captcha(self):
        page = ("<html><title>DuckDuckGo</title><body>Unfortunately, bots use DuckDuckGo too. Please complete the following "
                "challenge to confirm this search was made by a human. Select all squares containing a duck</body></html>")
        r = ss.web_hits("duckduckgo", page)
        self.assertEqual(r["hits"], [])
        self.assertEqual(r["note"], ss.CHALLENGE_NOTE)
        self.assertFalse(ss.ask_again("duckduckgo", page, r))


class Stub:
    """The bits of Node that Engines uses for a web search."""

    def __init__(self, html_page="", fail=None, privacy=None):
        self.page, self.fail, self.privacy, self.old = html_page, fail, privacy, False
        self.calls = []
        self.search_service = type("S", (), {"state": lambda s: {"on": False}, "on": False})()
        self.shares = type("Sh", (), {"store": type("St", (), {"items": {}})()})()
        self.finder = type("F", (), {"find": lambda s, *a: {"hits": [], "total": 0}})()
        self.signing_key = type("K", (), {"id": "a" * 64})()
        self.topo = {}

    def name_of(self, k):
        return "name-" + str(k)[:4]

    def browse(self, target, url, form, hops=None, relays=None, req=None):
        self.calls.append((target, url, form, relays))
        if self.fail and target.get("node") != "good":
            raise ValueError(self.fail)
        if form == "hits" and self.old:
            raise ValueError("'hits'")   # a gateway before 0.74
        page = json.dumps(ss.gateway_hits(url, self.page)) if form == "hits" else self.page
        return {"head": {"url": url}, "html": page,
                "stat": {"cost": 1234, "bytes": 5678, "route": ["Relay-A", "Relay-B", "Gateway-G"], "duration_ms": 321}}

    def routes_for(self, area, target, bytes_estimate, relays=None):
        return {"chosen": None, "privacy": self.privacy or {}, "list": getattr(self, "routes", [])}


class Find(unittest.TestCase):
    def engines(self, node, selected):
        e = ss.Engines.__new__(ss.Engines)
        e.node = node
        e._cfg = lambda: {"list": [{"id": "bytesearch", "name": "ByteSearch", "kind": "byte", "handle": "@bytesearch"},
                                   {"id": "duckduckgo", "name": "DuckDuckGo", "kind": "web", "url": ss.WEB_ENGINES["duckduckgo"]["url"]},
                                   {"id": "bing", "name": "Bing", "kind": "web", "url": ss.WEB_ENGINES["bing"]["url"]}],
                          "selected": selected}
        e.selected = lambda: next(x for x in e._cfg()["list"] if x["id"] == selected)
        return e

    def test_duckduckgo_through_the_gateway(self):
        nd = Stub(sample("duckduckgo"))
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, 2)
        self.assertEqual(len(r["hits"]), 5)
        self.assertEqual(r["total"], 10)
        # the route's cost is BYTE (a float); the API answers in units (task 909d)
        self.assertEqual((r["cost"], r["bytes"], r["gateway"], r["ms"]), (1234 * units.UNITS_PER_BYTE, 5678, "Gateway-G", 321))
        self.assertEqual(r["engine"]["via"], "gateway")
        target, url, form, relays = nd.calls[0]
        self.assertEqual((target["type"], form, relays), ("web", "hits", 2))
        self.assertIn("q=wikipedia", url)
        self.assertEqual(target["max_response"], ss.HITS_MAX_RESPONSE)
        self.assertEqual(len(nd.calls), 1)

    def test_old_gateway_gets_the_page(self):
        nd = Stub(sample("duckduckgo"))
        nd.old = True
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertEqual(len(r["hits"]), 5)
        self.assertEqual([c[2] for c in nd.calls], ["hits", "source"])
        self.assertEqual(nd.calls[1][0]["max_response"], ss.WEB_MAX_RESPONSE)

    def test_bing_through_the_gateway(self):
        nd = Stub(sample("bing_desktop"))
        r = self.engines(nd, "bing").find("swiss alps weather", "all", 20, 0, None, None)
        self.assertEqual(len(r["hits"]), 10)
        self.assertIsNone(r["note"])

    def test_not_enough_byte_said_once(self):
        nd = Stub(fail="Balance is not enough for this request (no credit): up to 404521.16 BYTE promised for 400516 B over 1 hop")
        nd.routes = [{"hops": ["g1"]}, {"hops": ["g2"]}]
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertEqual(r["note"], "Not enough BYTE for this search · name-g1, name-g2")

    def test_internet_over_byte_off_is_said(self):
        nd = Stub(fail="Getting internet over BYTE is switched off on this device (Settings > Connection > Internet over BYTE)")
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertTrue(r["fallback"])
        self.assertIn("switched off", r["note"])
        self.assertEqual(r["hits"], [])

    def test_too_few_relays_offers_the_possible_number(self):
        pv = {"fallback": "too_few", "possible": {"relays": 1, "hops": ["x"]}, "short": "Only 1 of 3 relays reachable right now."}
        nd = Stub(fail="Only 1 of 3 relays reachable right now.", privacy=pv)
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertEqual(r["privacy"]["possible"]["relays"], 1)
        self.assertIn("1 of 3", r["note"])

    def test_next_gateway_when_the_first_fails(self):
        nd = Stub(sample("duckduckgo"), fail="<urlopen error [Errno -3] Try again>")
        nd.routes = [{"hops": ["relay", "bad"]}, {"hops": ["good"]}]
        r = self.engines(nd, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertEqual(len(r["hits"]), 5)
        self.assertEqual([c[0].get("node") for c in nd.calls], ["bad", "good"])
        nd2 = Stub(sample("duckduckgo"), fail="<urlopen error [Errno -3] Try again>")
        nd2.routes = [{"hops": ["bad"]}, {"hops": ["bad2"]}]
        r2 = self.engines(nd2, "duckduckgo").find("wikipedia", "all", 5, 0, None, None)
        self.assertTrue(r2["fallback"])
        self.assertIn("Try again", r2["note"])
        self.assertIn("name-bad", r2["note"])

    def test_google_and_mojeek_not_offered_and_dropped_from_a_list(self):
        self.assertNotIn("google", ss.WEB_ENGINES)
        self.assertNotIn("mojeek", ss.WEB_ENGINES)   # captcha page for every browser name (measured 16.12.2026, task 10b2)
        self.assertIsNone(ss.engine_of("https://www.google.com/search?q=x"))
        self.assertIsNone(ss.engine_of("https://www.mojeek.com/search?q=x"))
        e = ss.Engines.__new__(ss.Engines)
        e.node = type("N", (), {"cfg": {"search_engines": {"list": [
            {"id": "bytesearch", "name": "ByteSearch", "kind": "byte", "handle": "@bytesearch"},
            {"id": "mojeek", "name": "Mojeek", "kind": "web", "url": "https://www.mojeek.com/search?q={q}"},
            {"id": "google", "name": "Google", "kind": "web", "url": "https://www.google.com/search?q={q}"}], "selected": "google"}}})()
        c = e._cfg()
        self.assertEqual([x["id"] for x in c["list"]], ["bytesearch"])
        self.assertEqual(c["selected"], "bytesearch")


if __name__ == "__main__":
    unittest.main()
