"""Security audit 6373, decisions E4 / F4 / F5 (task 3812). Pure functions and one local HTTP server, no network.

- E4 route choice: `route_selection.edges` is linear in the links of the map (the back links are indexed once), `evaluate`
  looks up only the legs of its route (`edge`), `privacy.plan/options` build the map once per call; results are identical
  to the quadratic code of 0.130 (kept here as `_edges_old`); 300 offers x 60 links plan in well under a second (before:
  minutes); an offer above OFFER_LINKS_MAX (256, was 1000) confirms no edge; TOPO_MAX_BYTES bounds the map in bytes.
- F4 programs: the owner's host list was checked by name, then urlopen went wherever the name resolved; now the exit's
  public-only handlers check every resolved address (a listed name pointing to 127.0.0.1 is refused) and a redirect
  off the owner's list is refused.
- F5 updates: two stranger keys alternating on one network line made every manifest «news» (update.json rewritten,
  forwarded at the sender's rate); now a line replaces its stranger voice at most STRANGER_BURST times per
  STRANGER_REFILL_S, a followed publisher is never rated, and update.json is written at most every SAVE_DEBOUNCE_S for
  news from the network (a tap still writes at once).

    python -I -X utf8 tests/test_security_3812_rand.py
"""
import http.server
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import privacy, programs, update  # noqa: E402
from mesh import route_selection as rs  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.programs import rights  # noqa: E402


def _edges_old(topo: dict) -> dict:
    """route_selection.edges as it was up to 0.130 (quadratic: a scan of the peer's links per link)."""
    k = {}
    for a, offer in topo.items():
        for l in offer.get("links", []):
            b = l["to"]
            back = next((x for x in topo.get(b, {}).get("links", []) if x["to"] == a), None)
            if back is None:
                continue
            kind = l.get("kind")
            if back.get("kind") != kind:
                if {kind, back.get("kind")} != {"internet", "wifi"}:
                    continue
                kind = "internet"
            kbits = [x for x in (l.get("kbit"), back.get("kbit")) if x]
            rtts = [x for x in (l.get("rtt_ms"), back.get("rtt_ms")) if x]
            k[(a, b)] = {"kind": kind, "kbit": min(kbits) if kbits else None, "rtt_ms": max(rtts) if rtts else None}
    return k


def rand_map(rng, n, deg, dup=True):
    """A random map: n offers, about deg links each, 85 % confirmed by the other side, 10 % duplicate links, mixed
    kinds (wifi/internet mismatches included), prices, some paused relays."""
    ids = [f"{i:064x}" for i in range(n)]
    t = {i: {"name": i[:4], "price": rng.choice([0, 50, 100, 100, 100, 130]), "links": [],
             "relay_paused": rng.random() < 0.05} for i in ids}
    kinds = ["wifi", "internet", "bluetooth"]
    for a in ids:
        for _ in range(deg):
            b = rng.choice(ids)
            if b == a:
                continue
            ka = rng.choice(kinds)
            kb = ka if rng.random() < 0.8 else rng.choice(kinds)
            t[a]["links"].append({"to": b, "kind": ka, "kbit": rng.choice([None, 500, 5000, 50000]), "rtt_ms": rng.choice([None, 5, 50, 300])})
            if rng.random() < 0.85:
                t[b]["links"].append({"to": a, "kind": kb, "kbit": rng.choice([None, 500, 5000]), "rtt_ms": rng.choice([None, 20, 90])})
            if dup and rng.random() < 0.1:
                t[a]["links"].append({"to": b, "kind": rng.choice(kinds), "kbit": 777, "rtt_ms": 7})
    return t, ids


CFG = {"relays": 3, "min_mbit": 0, "max_mbit": None}


class E4RouteMap(unittest.TestCase):
    def test_same_result_as_the_quadratic_code(self):
        rng = random.Random(3812)
        for trial in range(40):
            t, ids = rand_map(rng, rng.randint(3, 40), rng.randint(1, 6))
            self.assertEqual(rs.edges(t), _edges_old(t), trial)
            s, d = rng.sample(ids, 2)
            for allowed in (rs.KINDS, ("wifi", "bluetooth")):
                ways = rs.routes(t, s, d, allowed)
                self.assertEqual(ways, _old_routes(t, s, d, allowed), trial)
                k = rs.edges(t)
                for w in ways[:25]:
                    want = _old_evaluate(t, s, w, 3, 10000)
                    self.assertEqual(rs.evaluate(t, s, w, 3, 10000), want)          # legs looked up one by one
                    self.assertEqual(rs.evaluate(t, s, w, 3, 10000, k=k), want)     # or from the map built once
            e = _edges_old(t)
            for a in ids[:6]:
                for b in ids[:6]:
                    self.assertEqual(rs.edge(t, a, b), e.get((a, b)))
            # privacy: the same random chain for the same seed, map built once or per call
            p1 = privacy.plan(t, s, d, CFG, rng=random.Random(trial))
            p2 = privacy.plan(t, s, d, CFG, rng=random.Random(trial), edges=rs.edges(t))
            self.assertEqual(p1, p2, trial)

    def test_300_offers_60_links_plan_in_well_under_a_second(self):
        # 300 throw-away offers with 60 confirmed links each: before, every candidate (200) rebuilt the quadratic map
        # (~0.1 s each on this PC: ~20 s for one route choice, minutes for the 400-link case of the audit)
        t, ids = rand_map(random.Random(1), 300, 60, dup=False)
        self.assertGreater(sum(len(a["links"]) for a in t.values()), 30000)
        t0 = time.perf_counter()
        ways = rs.routes(t, ids[0], ids[1])
        cands = [rs.evaluate(t, ids[0], w, 0, 50000) for w in ways]
        took = time.perf_counter() - t0
        self.assertEqual(len(cands), rs.MAX_ROUTES)
        self.assertLess(took, 1.0, f"routes + {len(cands)} evaluate took {took:.2f} s")
        t0 = time.perf_counter()
        p = privacy.plan(t, ids[0], ids[1], CFG, rng=random.Random(2))
        privacy.options(t, ids[0], ids[1], CFG, rng=random.Random(2))
        privacy.preview(t, ids[0], CFG)
        took = time.perf_counter() - t0
        self.assertTrue(p["hops"])
        self.assertLess(took, 1.0, f"privacy plan + options + preview took {took:.2f} s")

    def test_evaluate_without_the_map_raises_on_an_unconfirmed_leg(self):
        t = {"S": {"links": [{"to": "Z", "kind": "wifi", "kbit": 1000, "rtt_ms": 10}]}, "Z": {"links": []}}
        self.assertIsNone(rs.edge(t, "S", "Z"))
        with self.assertRaises(KeyError):
            rs.evaluate(t, "S", ["Z"], 0, 1000)
        t["Z"]["links"].append({"to": "S", "kind": "wifi", "kbit": 500, "rtt_ms": 30})
        self.assertEqual(rs.edge(t, "S", "Z"), {"kind": "wifi", "kbit": 500, "rtt_ms": 30})
        self.assertEqual(rs.evaluate(t, "S", ["Z"], 0, 1000)["bottleneck_kbit"], 500)

    def test_offer_above_the_links_bound_confirms_no_edge(self):
        # 1000 links (the bound up to 0.130) was only ever a forged hub; honest hubs carry a dozen, a town's dial-in
        # point a few hundred: the bound is a DoS bound with margin, not a cap
        self.assertLess(rs.OFFER_LINKS_MAX, 1000)
        self.assertGreaterEqual(rs.OFFER_LINKS_MAX, 128)
        n = rs.OFFER_LINKS_MAX + 1
        hub = {"links": [{"to": f"N{i}", "kind": "wifi", "kbit": 1000, "rtt_ms": 10} for i in range(n)]}
        t = {"H": hub}
        for i in range(n):
            t[f"N{i}"] = {"links": [{"to": "H", "kind": "wifi", "kbit": 1000, "rtt_ms": 10}]}
        self.assertEqual(rs.edges(t), {})
        self.assertIsNone(rs.edge(t, "N0", "H"))
        hub["links"].pop()   # exactly at the bound: every link counts
        self.assertEqual(len(rs.edges(t)), 2 * rs.OFFER_LINKS_MAX)

    def test_map_bound_in_bytes(self):
        # tens of MB: 20,000 honest offers (a dozen links, ~2 kB) fit, 20,000 forged 64 kB offers (1.3 GB) do not
        self.assertGreaterEqual(rs.TOPO_MAX_BYTES, 16 * 1024 * 1024)
        self.assertLessEqual(rs.TOPO_MAX_BYTES, 256 * 1024 * 1024)
        honest = {"id": "a" * 64, "x": "b" * 64, "sig": "c" * 128, "seq": 1, "time": 1.0, "price": 100, "name": "BYTE-pine3f",
                  "account": "d" * 64, "account_sig": "e" * 128,
                  "links": [{"to": f"{i:064x}", "kind": "wifi", "way": "wifi", "kbit": 50000, "rtt_ms": 12} for i in range(12)]}
        one = rs.map_bytes({"a" * 64: honest})
        self.assertLess(one, 3000)
        self.assertLessEqual(one * 20000, rs.TOPO_MAX_BYTES)
        self.assertGreater(20000 * 64 * 1024, rs.TOPO_MAX_BYTES)

    def test_candidates_speed_filter_in_one_pass(self):
        t, ids = rand_map(random.Random(5), 30, 4)
        k = rs.edges(t)
        best = privacy.best_mbit(k)
        for nid in ids:
            self.assertEqual(best.get(nid), privacy.relay_mbit(k, nid), nid)


def _old_routes(topo, start, dest, allowed):
    """routes() of 0.130 on the old map (the search itself is unchanged, only the map it reads)."""
    return rs.routes(topo, start, dest, allowed, k=_edges_old(topo))


def _old_evaluate(topo, start, hops, dest_price, bytes_estimate):
    return rs.evaluate(topo, start, hops, dest_price, bytes_estimate, k=_edges_old(topo))


class _Hits(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):   # noqa: N802
        _Hits.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"inner secret")

    def log_message(self, *a):
        pass


class _StubProgram:
    """Just what Program._net reads: grants, counters, allowance, the manager's master switch, a log."""

    def __init__(self, hosts):
        self.grants = rights.clean({"net": {"on": True, "hosts": hosts}})
        self.lock = threading.RLock()
        self.counters = {"denied": 0, "net_bytes": 0}
        self.lines = []
        self.mgr = type("M", (), {"net_allowed": staticmethod(lambda: True)})()
        self.allow = type("A", (), {"net": staticmethod(lambda g, n: None)})()

    def log(self, text, kind="program"):
        self.lines.append(text)

    def net(self, url):
        return programs.Program._net(self, {"op": "net", "url": url})


class F4ProgramNet(unittest.TestCase):
    def setUp(self):
        _Hits.hits = []
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _Hits)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.real_gai = socket.getaddrinfo

        def gai(host, port, *a, **kw):   # the listed public name resolves to the loopback (rebinding, a hosts file, a rogue DNS)
            if host == "api.public.example":
                return self.real_gai("127.0.0.1", port, *a, **kw)
            return self.real_gai(host, port, *a, **kw)
        socket.getaddrinfo = gai

    def tearDown(self):
        socket.getaddrinfo = self.real_gai
        self.srv.shutdown()
        self.srv.server_close()

    def test_listed_name_pointing_inside_is_refused_before_any_byte_leaves(self):
        p = _StubProgram(["api.public.example"])
        r = p.net(f"http://api.public.example:{self.port}/secret")
        self.assertIn("error", r, r)
        self.assertIn("only public internet hosts", r["error"])
        self.assertEqual(_Hits.hits, [], "the request reached the inner server")
        self.assertEqual(p.counters["denied"], 1)
        self.assertEqual(p.counters["net_bytes"], 0)

    def test_redirect_off_the_owner_list_is_refused(self):
        p = _StubProgram(["api.public.example"])
        h = programs._Redirects(p.grants)
        req = urllib.request.Request("https://api.public.example/x", headers={"Authorization": "Bearer s3cret"})
        for bad in ("https://evil.example/x", "http://127.0.0.1:8480/api/status", "ftp://api.public.example/x",
                    "http://localhost/x", "https://byte.local/x"):
            with self.assertRaises(programs._Refused, msg=bad):
                h.redirect_request(req, None, 302, "Found", {}, bad)
        ok = h.redirect_request(req, None, 302, "Found", {}, "https://sub.api.public.example/y")
        self.assertEqual(ok.full_url, "https://sub.api.public.example/y")


class F5UpdateRate(unittest.TestCase):
    FIRST = SigningKey()

    BURST = getattr(update, "STRANGER_BURST", 3)   # getattr: on the 0.130 code the core tests fail on behaviour, not on a name

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.saved = getattr(update, "STRANGER_REFILL_S", None)

    def tearDown(self):
        if self.saved is not None:
            update.STRANGER_REFILL_S = self.saved
        shutil.rmtree(self.d, ignore_errors=True)

    def state(self, data_dir=None):
        return update.UpdateState(data_dir, self.FIRST.id, app=59, platform="linux", start={self.FIRST.id: "first"})

    def test_two_stranger_keys_alternating_on_one_line_are_not_news_every_time(self):
        s = self.state()
        a, b = SigningKey(), SigningKey()
        news = [s.offer(update.sign_manifest([a, b][i % 2], 1 + i, 1, 1, 70 + i), line="p:one-connection") for i in range(40)]
        self.assertTrue(news[0])                                             # the line's first voice passes at once
        self.assertLessEqual(sum(news), 1 + self.BURST, news)     # then a burst, then nothing until a refill
        self.assertEqual(len(s.versions), 1)                                 # one line, one voice, as before
        # the same key pushing its serial up every message is the same flood
        s2 = self.state()
        k = SigningKey()
        news = [s2.offer(update.sign_manifest(k, 1 + i, 1, 1, 70 + i), line="p:one-connection") for i in range(40)]
        self.assertLessEqual(sum(news), 1 + self.BURST, news)
        # another line is another bucket
        self.assertTrue(s.offer(update.sign_manifest(SigningKey(), 1, 1, 1, 99), line="p:other-connection"))
        self.assertEqual(len(s.versions), 2)

    def test_followed_publisher_and_local_input_are_never_rated(self):
        s = self.state()
        news = [s.offer(update.sign_manifest(self.FIRST, 1 + i, 1, 1, 70 + i), line="p:one-connection") for i in range(40)]
        self.assertTrue(all(news), news)                                     # a real release: every serial is news
        k = SigningKey()
        news = [s.offer(update.sign_manifest(k, 1 + i, 1, 1, 70 + i)) for i in range(40)]   # no line: the user's own fetch
        self.assertTrue(all(news), news)

    def test_the_bucket_refills(self):
        update.STRANGER_REFILL_S = 0.05
        s = self.state()
        k = SigningKey()
        news = [s.offer(update.sign_manifest(k, 1 + i, 1, 1, 70 + i), line="p:one") for i in range(1 + self.BURST + 1)]
        self.assertFalse(news[-1], news)
        time.sleep(0.12)
        self.assertTrue(s.offer(update.sign_manifest(k, 50, 1, 1, 90), line="p:one"))

    def test_stranger_rebuild_notes_replaced_per_line_are_rated(self):
        s = self.state()
        m = update.sign_manifest(self.FIRST, 1, 1, 1, 70)
        self.assertTrue(s.offer(m))
        vid = update.open_manifest(m)["id"]
        got = {"source": "5" * 64, "linux": "6" * 64}
        news = [s.add_rebuild(update.versions.sign_rebuild(SigningKey(), s.versions[vid]["b"], got, t=i), line="p:one")
                for i in range(30)]
        self.assertTrue(news[0])
        self.assertLessEqual(sum(news), 1 + self.BURST, news)
        self.assertEqual(len(s.notes(vid)), 1)

    def test_update_json_is_written_at_most_every_few_seconds_for_network_news(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = self.state(d)
        writes = []
        real = os.replace

        def counting(src, dst):
            writes.append(dst)
            return real(src, dst)
        os.replace = counting
        try:
            for i in range(30):   # 30 manifests of a followed publisher within a moment: all news, one write
                self.assertTrue(s.offer(update.sign_manifest(self.FIRST, 1 + i, 1, 1, 70 + i), line="p:one"))
            self.assertLessEqual(len(writes), 1, writes)
            s.flush()
            self.assertEqual(len(writes), 2)
            with open(os.path.join(d, "update.json"), encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(len(saved["versions"]), 1)
            self.assertEqual(update.open_manifest(saved["versions"][0])["serial"], 30)
            s.set_follow("a" * 64, True, "Anna")   # the user's own tap writes at once
            self.assertEqual(len(writes), 3)
            s.flush()
            self.assertEqual(len(writes), 3)       # nothing pending
        finally:
            os.replace = real


if __name__ == "__main__":
    unittest.main()
