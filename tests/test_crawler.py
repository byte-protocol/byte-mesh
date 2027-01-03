"""BYTE Search as a crawler (mesh/crawler.py, owner 12.12.2026):
Searcher -Wi-Fi- Relay -Wi-Fi- Host. The host publishes a whole site (two pages); nobody registers it anywhere.
- the site card reaches the searcher by itself and wakes its crawler;
- the crawler reads both pages over the relay (onion, cheapest route) and indexes the full text: a word that is only on
  the second page is found;
- the relay earned its 1:1 for the bytes it carried, the host earned its host rate for the bytes it delivered, the
  searcher owes both (data transfer is paid like every delivery);
- a second run reads nothing again (unchanged site).

python -m unittest tests.test_crawler -v
"""
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402

INDEX = ("<html><head><title>Garden World</title></head><body><h1>Garden World</h1>"
         "<p>Tomatoes, beans and herbs for small balconies. We grow everything in pots on a sunny city balcony and share what "
         "works: which soil to buy, how often to water in summer, when to sow and how to keep snails away without poison. "
         "Read <a href='about.html'>about our compost</a>.</p></body></html>")
ABOUT = ("<html><head><title>About compost</title></head><body><h1>Compost</h1>"
         "<p>Our wormery turns kitchen scraps into compost in eight weeks. Vermicompost is the secret: red worms eat peel, "
         "coffee grounds and cardboard, and the dark crumbly result feeds the tomatoes all season without any bought "
         "fertiliser. A box under the sink is enough for a family of four.</p></body></html>")


def free_ports(n):
    """n distinct free TCP ports on 127.0.0.1: fixed ports let a parallel test run of another module or agent join this net."""
    socks = [socket.socket() for _ in range(n)]
    try:
        for x in socks:
            x.bind(("127.0.0.1", 0))
        return [x.getsockname()[1] for x in socks]
    finally:
        for x in socks:
            x.close()


def wait(cond, secs=30):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


class Crawl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}   # the test runs the crawler itself (and checks the wake-up)
        a_h, l_h, a_r, l_r, a_s = free_ports(5)
        key = os.urandom(32).hex()      # a node of another run that reaches these ports is refused at the handshake
        h = make_config(o, "Host", a_h, price=100, listen=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        nearby=off, crawler=crawl, join_key=key)
        r = make_config(o, "Relay", a_r, price=100, connect=[{"host": "127.0.0.1", "port": l_h, "kind": "wifi"}],
                        listen=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}], nearby=off, crawler=crawl, join_key=key)
        s = make_config(o, "Searcher", a_s, price=100, connect=[{"host": "127.0.0.1", "port": l_r, "kind": "wifi"}],
                        nearby=off, crawler=crawl, search_service={"on": True}, join_key=key)   # only a search crawls (0.55)
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("Searcher", s))}
        g = create_genesis("BYTE-crawler-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        site = os.path.join(o, "site")
        os.makedirs(site)
        for n, t in (("index.html", INDEX), ("about.html", ABOUT)):
            with open(os.path.join(site, n), "w", encoding="utf-8") as f:
                f.write(t)
        S = cls.k["Searcher"]
        assert wait(lambda: len(S.topo) >= 3 and all(l.kbit for l in S.links.values()), 40), "topology"
        cls.view = cls.k["Host"].shares.create([os.path.join(site, "index.html"), os.path.join(site, "about.html")],
                                               "Garden World", "Tomatoes and compost", rights=True)
        cls.sid = cls.view["id"]

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_found_read_paid(self):
        S, R, H = self.k["Searcher"], self.k["Relay"], self.k["Host"]
        self.assertTrue(wait(lambda: self.sid in S.shares.store.items, 20), "the site card reached the searcher by itself")
        # the card is stored first and the crawler woken a moment later, by the thread that received it: the first poll
        # can land in between (pytest starts this test within milliseconds of the card), so wait for the wake-up, too
        self.assertTrue(wait(lambda: S.crawler.wake_at is not None, 5), "a new site card wakes the crawler")
        self.assertTrue(wait(lambda: self.sid[:16] in ((S.topo.get(H.signing_key.id) or {}).get("host") or {}).get("sites", []), 20),
                        "the host names the site in its signed offer")
        before = S.finder.find("wormery", wait=0)["hits"]
        self.assertFalse([h for h in before if "about.html" in h["url"]], "before the crawl only the card is known")
        res = S.crawler.run_once()
        self.assertEqual((res["read"], res["pages"]), (1, 2), res)
        self.assertGreater(res["bytes"], 0)
        r = S.finder.find("wormery", wait=0)
        self.assertIsNone(r["corrected"])
        self.assertTrue([h for h in r["hits"] if "about.html" in h["url"]], "a word only on the second page is found")
        # data transfer is paid: the relay carried the onion, the host delivered the pages
        self.assertTrue(wait(lambda: R.counters["relayed_bytes"] > 0, 10))
        self.assertGreater(R.receivable.get(S.signing_key.id, 0) + R.counters.get("earned", 0), 0, "the relay earned")
        self.assertGreater(H.receivable.get(R.signing_key.id, 0) + H.counters.get("earned", 0), 0, "the host earned")
        self.assertGreater(H.counters["pages_served"], 1)
        st = S.status()["crawler"]
        self.assertEqual(st["indexed"], 1)
        self.assertGreaterEqual(st["known"], 1)

    def test_0_only_a_search_crawls(self):
        """Since 0.55 the browser of an ordinary device does not crawl: ByteSearch is a service it asks over BYTE."""
        self.assertFalse(self.k["Host"].crawler.on)
        self.assertFalse(self.k["Relay"].crawler.on)
        self.assertTrue(self.k["Searcher"].crawler.on)

    def test_2_unchanged_not_read_again(self):
        S = self.k["Searcher"]
        if not S.crawler.done:
            S.crawler.run_once()
        res = S.crawler.run_once()
        self.assertEqual((res["read"], res["unchanged"], res["bytes"]), (0, 1, 0), res)

    def test_4_greedy_host_skipped(self):
        """A host that announces more than any markup allows is not read (the crawler runs unattended)."""
        S, H = self.k["Searcher"], self.k["Host"]
        hid = H.signing_key.id
        real = dict(S.topo[hid])
        try:
            S.topo[hid] = dict(real, host=dict(real["host"], rate=10 ** 9))
            self.assertNotIn(hid, S.crawler.hosts(self.sid, S.shares.store.items[self.sid]["card"]))
        finally:
            S.topo[hid] = real

    def test_3_readable_name(self):
        """A site with a name record (gartenwelt.byte) is indexed under that name."""
        S = self.k["Searcher"]
        S.names.aliases = lambda now=None: {self.sid: "gartenwelt.byte"}
        for v in S.crawler.done.values():
            v["modified"] = -1          # as if the card changed: read again, now under the name
        res = S.crawler.run_once()
        self.assertGreaterEqual(res["pages"], 1, res)
        urls = [h["url"] for h in S.finder.find("wormery", wait=0)["hits"]]
        self.assertIn("https://gartenwelt.byte/about.html", urls)


if __name__ == "__main__":
    unittest.main()
