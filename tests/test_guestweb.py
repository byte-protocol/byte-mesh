"""BYTE pages and BYTE Search on the own hotspot (mesh/guestweb.py, mesh/welcome.py, task e3d3, owner 23.12.2026):
Host (own hotspot, welcome page) - Wi-Fi - Relay - Wi-Fi - Guest (WITH the app: a node of its own).
- a guest WITHOUT the app opens the host's own site by its page, by /site/<id>/ and by name.byte (captive DNS sends the
  name here), searches the host's index, and the host's accounts do not move (nothing is fetched for him over the mesh,
  nothing is paid);
- a copy the host sells at a rate is NOT handed out, and neither is a name that is not known here;
- a guest WITH the app reads the same site over the mesh, paid byte-exactly (no free pages, no NAT: the guest is a link
  of the node).

python -I -X utf8 -m unittest tests.test_guestweb -v
"""
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import guestweb, welcome  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_crawler import ABOUT, INDEX, free_ports, wait  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def get(url, host=None, referer=None):
    """(status, headers, body); redirects are not followed."""
    req = urllib.request.Request(url)
    if host:
        req.add_header("Host", host)
    if referer:
        req.add_header("Referer", referer)
    op = urllib.request.build_opener(NoRedirect)
    try:
        r = op.open(req, timeout=10)
        return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


class GuestWeb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        a_h, l_h, a_r, l_r, a_g = free_ports(5)
        key = os.urandom(32).hex()
        h = make_config(o, "Host", a_h, price=100, listen=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        nearby=off, crawler=crawl, join_key=key)
        r = make_config(o, "Relay", a_r, price=100, connect=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        listen=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}], nearby=off, crawler=crawl, join_key=key)
        g = make_config(o, "Guest", a_g, price=100, connect=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}],
                        nearby=off, crawler=crawl, join_key=key)
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("Guest", g))}
        gen = create_genesis("BYTE-guestweb-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(gen)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        site = os.path.join(o, "site")
        os.makedirs(site)
        paths = []
        index = INDEX.replace("</head>", "<link rel='stylesheet' href='/style.css'></head>")
        for n, t in (("index.html", index), ("about.html", ABOUT), ("style.css", "body{color:#123}")):
            with open(os.path.join(site, n), "w", encoding="utf-8") as f:
                f.write(t)
            paths.append(os.path.join(site, n))
        assert wait(lambda: len(cls.k["Guest"].topo) >= 3 and all(l.kbit for l in cls.k["Guest"].links.values()), 40), "topology"
        cls.view = cls.k["Host"].shares.create(paths, "Garden World", "Tomatoes and compost", rights=True)
        cls.sid = cls.view["id"]
        cls.w = welcome.Welcome(cls.k["Host"])
        cls.w.addrs, cls.w.ports = ("127.0.0.1",), (0,)
        cls.w.sync(True)
        cls.base = f"http://127.0.0.1:{cls.w.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.w.sync(False)
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def bal(self, n):
        return self.k[n].ledger.available()

    def test_1_guest_without_app_reads_the_own_site(self):
        H = self.k["Host"]
        b0, pages0 = self.bal("Host"), H.counters["pages_served"]
        code, _, body = get(self.base + "/")
        self.assertEqual(code, 200)
        self.assertIn(b"Garden World", body)                     # listed on the welcome page
        self.assertIn(f"/site/{self.sid[:16]}/".encode(), body)
        self.assertIn(b"Get BYTE", body)                         # the app download stays
        code, hd, body = get(f"{self.base}/site/{self.sid[:16]}/")
        self.assertEqual(code, 200)
        self.assertIn(b"Tomatoes", body)
        self.assertIn(b'<base href="/site/', body)               # relative links stay inside the site
        self.assertIn("sandbox", hd["Content-Security-Policy"])  # somebody else's code: sandboxed, nothing leaves the page
        code, _, body = get(f"{self.base}/site/{self.sid[:16]}/about.html")
        self.assertEqual((code, b"wormery" in body), (200, True))
        # a root-relative file of the site (/style.css) comes by its Referer
        code, hd, body = get(self.base + "/style.css", referer=f"{self.base}/site/{self.sid[:16]}/")
        self.assertEqual((code, body, hd["Content-Type"].startswith("text/css")), (200, b"body{color:#123}", True))
        code, _, _ = get(f"{self.base}/site/{self.sid[:16]}/nope.html")
        self.assertEqual(code, 404)
        code, _, _ = get(f"{self.base}/site/{self.sid[:16]}/..%2F..%2Fx")
        self.assertEqual(code, 404)
        self.assertEqual(H.counters["pages_served"], pages0)     # nothing came over the mesh
        self.assertEqual(self.bal("Host"), b0)                   # and nobody was paid
        self.assertGreaterEqual(H.counters["guest_pages"], 3)

    def test_2_search_over_the_own_index(self):
        code, _, body = get(self.base + "/search?q=garden")
        self.assertEqual(code, 200)
        self.assertIn(f"/site/{self.sid[:16]}/".encode(), body)
        code, _, body = get(self.base + "/search?q=zzzznothing")
        self.assertIn(b"Nothing found", body)
        self.assertIn(b"BYTE app", body)                         # what the page does not hold comes with the app
        code, _, body = get(self.base + "/search?q=%3Cscript%3E")
        self.assertNotIn(b"<script>", body)

    def test_3_name_byte_reaches_the_site_and_unknown_names_do_not(self):
        H = self.k["Host"]
        real = H.names.resolve
        H.names.resolve = lambda text, now=None, _depth=0: (
            {"status": "active", "targets": [{"kind": "content", "value": self.sid}], "path": "", "name": "gartenwelt"}
            if text.startswith("gartenwelt") else {"status": "free", "name": text})
        try:
            code, _, body = get(self.base + "/", host="gartenwelt.byte")
            self.assertEqual((code, b"Tomatoes" in body, b"<base" in body), (200, True, False))
            code, _, body = get(self.base + "/about.html", host="gartenwelt.byte")
            self.assertEqual((code, b"wormery" in body), (200, True))
            code, _, body = get(self.base + "/", host="nobody.byte")
            self.assertEqual(code, 404)
        finally:
            H.names.resolve = real

    def test_4_a_copy_sold_at_a_rate_is_not_handed_out(self):
        H = self.k["Host"]
        it = H.shares.store.items[self.sid]
        self.assertEqual(guestweb.readable(H)[0]["sid"], self.sid[:16])
        it["state"] = "saved"                                    # somebody else's site, kept here
        try:
            self.assertEqual(H.host_rate(), 100)                 # sold at the host rate (1:1)
            self.assertEqual(guestweb.readable(H), [])
            code, _, body = get(f"{self.base}/site/{self.sid[:16]}/")
            self.assertIn(b"BYTE app", body)                     # «comes with the app, paid per byte»
            self.assertNotIn(b"Tomatoes", body)
            H.cfg["host"] = {"free": True}                       # the host gives it away on purpose
            self.assertEqual(len(guestweb.readable(H)), 1)
        finally:
            it["state"] = "own"
            H.cfg.pop("host", None)

    def test_5_guest_with_app_reads_over_the_mesh_and_pays_byte_exact(self):
        G, R, H = self.k["Guest"], self.k["Relay"], self.k["Host"]
        self.assertTrue(wait(lambda: self.sid[:16] in ((G.topo.get(H.signing_key.id) or {}).get("host") or {}).get("sites", []), 20))
        g0, r0, h0 = self.bal("Guest"), self.bal("Relay"), self.bal("Host")
        pages0 = H.counters["pages_served"]
        res = G.browse({"type": "site", "node": H.signing_key.id, "sid": self.sid}, "about.html", "raw")
        self.assertIn("wormery", res["html"])
        cost = round(res["stat"]["cost"] * 100)                  # the receipt says BYTE, the ledger counts units (1 BYTE = 100)
        self.assertGreater(cost, 0)                              # a page over the mesh is never free
        self.assertTrue(wait(lambda: g0 - self.bal("Guest") == cost and self.bal("Relay") + self.bal("Host") - r0 - h0 == cost, 20),
                        (g0 - self.bal("Guest"), cost))
        self.assertEqual(g0 - self.bal("Guest"), cost, "the guest paid exactly what the receipt says")
        self.assertEqual((self.bal("Relay") - r0) + (self.bal("Host") - h0), cost, "the relay and the host earned exactly that")
        self.assertGreater(self.bal("Host") - h0, 0)             # the host earns its delivery, the relay its wage
        self.assertGreater(self.bal("Relay") - r0, 0)
        self.assertGreater(H.counters["pages_served"], pages0)   # this one DID come over the mesh


if __name__ == "__main__":
    unittest.main()
