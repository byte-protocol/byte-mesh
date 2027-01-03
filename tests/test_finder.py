"""Tests for the BYTE Search finder (mesh/finder.py): pages + Shares in one answer, filters, typos, suggestions while typing,
ranking (title, freshness, spam, per-owner cap), Reshare signal against Sybil attacks (chain, ring, star of fresh fakes
against real spreading).

python -I -X utf8 -m unittest tests.test_finder -v
"""
import os
import random
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import finder, shares  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_shares import png32  # noqa: E402

DAY = 86400


class Stub:
    """Just enough of a node for the finder and the Shares store."""

    def __init__(self, folder):
        self.data_dir, self.cfg, self.links, self.running = folder, {"search_peers": False}, {}, True
        self.signing_key = SigningKey()
        self.name = "stub"
        self.shares = shares.ShareNode(self)
        self.finder = finder.Finder(self)


def add_share(node, title, text, name, mime, data=None, vis="public", age_days=0, key=None):
    """A Share created by `key` (default: the node) - cards of other owners enter like gossip."""
    owner = key or node.signing_key
    store = shares.Store(tempfile.mkdtemp(), owner)
    b = shares.Builder(store, vis)
    b.start(name, mime)
    b.write(data or random.Random(hash(title) & 0xFFFF).randbytes(3000))
    sid = b.finish(title, text, icon=png32())
    it = store.items[sid]
    card = it["card"]
    if age_days:                                   # re-sign with an older date
        body = {k: v for k, v in card.items() if k != "sig"}
        body["modified"] = int(time.time() - age_days * DAY)
        card = dict(body, sig=shares._sign(owner, body))
    if owner is node.signing_key:
        node.shares.store.items[sid] = dict(it, state="own", card=card)
    else:
        assert node.shares.store.add_card(card)
    return sid


class FinderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.n = Stub(cls.d)
        n = cls.n
        cls.other = SigningKey()
        add_share(n, "Garden Soil Basics", "Compost, soil and seeds for the vegetable bed", "garden.mp4", "video/mp4", age_days=5)
        add_share(n, "Garden Soil Basics (old copy)", "Compost, soil and seeds", "garden-old.mp4", "video/mp4", age_days=700)
        add_share(n, "Tomato harvest song", "A song about tomatoes", "tomato.mp3", "audio/mpeg", age_days=30)
        add_share(n, "Tomato cover art", "Picture of tomatoes for the song", "tomato.png", "image/png", age_days=30)
        add_share(n, "Engine repair guide", "Diesel engine, brakes and gearbox", "engine.pdf", "application/pdf", age_days=10)
        add_share(n, "Spam spam", "soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil soil", "x.txt", "text/plain")
        for i in range(6):                         # one owner floods the list
            add_share(n, f"Flood garden {i}", "garden garden bed", f"f{i}.mp4", "video/mp4", key=cls.other)
        idx = n.finder.search.index
        filler = "garden soil compost vegetables seeds tomato plant harvest water roots leaves nitrogen bed rain spade greenhouse " * 2
        idx.add("https://garden.example/", "Garden Soil Guide", filler, ["https://garden.example/tomato"])
        idx.add("https://garden.example/tomato", "Growing tomatoes", "tomato plant harvest water roots " * 8, [])
        idx.add("https://cars.example/", "Car engine manual", "engine diesel brakes tyres gearbox clutch steering exhaust battery oil pistons wheels " * 2, [])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def titles(self, r):
        return [h["title"] for h in r["hits"]]

    def test_pages_and_shares_in_one_answer(self):
        r = self.n.finder.find("garden soil")
        kinds = {h["kind"] for h in r["hits"]}
        self.assertIn("page", kinds)
        self.assertIn("video", kinds)
        self.assertEqual(r["hits"][0]["title"], "Garden Soil Basics")          # exact words in the title, recent, beats the old copy
        self.assertTrue(all(h["text"] is not None for h in r["hits"]))

    def test_filters(self):
        f = self.n.finder
        self.assertTrue(all(h["kind"] == "video" for h in f.find("garden", "video")["hits"]))
        self.assertEqual([h["title"] for h in f.find("tomato", "audio")["hits"]], ["Tomato harvest song"])
        self.assertEqual([h["title"] for h in f.find("tomato", "image")["hits"]], ["Tomato cover art"])
        self.assertTrue(all(h["kind"] == "page" for h in f.find("tomato", "page")["hits"]))
        self.assertEqual([h["title"] for h in f.find("engine", "file")["hits"]], ["Engine repair guide"])
        self.assertIn("audio", f.find("tomato")["counts"])

    def test_typo_and_prefix(self):
        f = self.n.finder
        r = f.find("tomatoe sonk")
        self.assertTrue(r["corrected"])
        self.assertEqual(r["hits"][0]["title"], "Tomato harvest song")
        self.assertIn("Tomato harvest song", self.titles(f.find("tomat")))     # typing in progress

    def test_freshness_and_spam(self):
        r = self.n.finder.find("soil")
        order = self.titles(r)
        self.assertNotIn("Garden Soil Basics (old copy)", order)          # an old copy of the same title is hidden behind the newest
        self.assertLess(order.index("Garden Soil Basics"), order.index("Spam spam"))     # keyword stuffing loses

    def test_one_owner_cannot_flood(self):
        hits = self.n.finder.find("garden", "video")["hits"]
        self.assertLessEqual(sum(1 for h in hits if h["owner"] == self.other.id), finder.PER_OWNER)

    def test_empty_field_and_nothing_found(self):
        r = self.n.finder.find("")
        self.assertEqual(r["source"], "start")
        self.assertGreater(len(r["hits"]), 3)
        r = self.n.finder.find("zzzzqqqq")
        self.assertEqual(r["hits"], [])
        self.assertEqual(r["total"], 0)

    def test_suggestions(self):
        s = self.n.finder.suggest("gard")
        self.assertTrue(s and s[0]["text"].lower().startswith("garden"))
        s2 = self.n.finder.suggest("tomato s")
        self.assertIn("tomato song", [x["text"].lower() for x in s2])
        self.assertIn("Tomato harvest song", [x["text"] for x in self.n.finder.suggest("harv")])    # a word inside a title
        self.assertEqual(self.n.finder.suggest("g"), [])

    def test_hit_has_everything_the_app_draws(self):
        h = self.n.finder.find("tomato song", "audio")["hits"][0]
        for k in ("title", "text", "kind", "domain", "icon", "size", "time", "url", "reshares"):
            self.assertIn(k, h)
        self.assertTrue(h["url"].startswith("byte-share:"))
        self.assertTrue(h["icon"])


class Sybil(unittest.TestCase):
    """Reshare signal: only real spreading to independent, known nodes raises the ranking."""

    def setUp(self):
        self.t = [1_800_000_000.0]
        self.r = finder.Reshares(None, now=lambda: self.t[0])
        self.sid = "ab" * 32

    def node(self, aged=True):
        k = SigningKey()
        self.r.seen[k.id] = self.t[0] - (60 * DAY if aged else 0)
        return k

    def send(self, seeder, fetcher, sid=None):
        rec = finder.Reshares.make(fetcher, sid or self.sid, seeder.id, 1000, now=self.t[0])
        return self.r.add(rec)

    def test_receipts_are_checked(self):
        a, b = self.node(), self.node()
        rec = finder.Reshares.make(b, self.sid, a.id, 1000, now=self.t[0])
        self.assertTrue(self.r.add(rec))
        self.assertFalse(self.r.add(rec))                                  # once per fetcher
        forged = dict(rec, bytes=999999, fetcher=self.node().id)
        self.assertFalse(self.r.add(forged))
        self.assertFalse(self.r.add(finder.Reshares.make(a, self.sid, a.id, 5)))   # no self delivery

    def organic(self, sid):
        """origin -> 4 aged nodes, each of them -> 3 more aged nodes (branching)."""
        origin = self.node()
        first = [self.node() for _ in range(4)]
        for f in first:
            self.send(origin, f, sid)
            for _ in range(3):
                self.send(f, self.node(), sid)

    def test_real_spreading_rises_attacks_do_not(self):
        organic, chain, ring, star, star_big = ("%064x" % i for i in range(1, 6))
        self.organic(organic)
        fresh = [self.node(aged=False) for _ in range(100)]
        for a, b in zip(fresh, fresh[1:]):                                 # chain of 100 fresh fakes
            self.send(a, b, chain)
        ring_nodes = [self.node(aged=False) for _ in range(100)]
        for i, a in enumerate(ring_nodes):                                 # ring: everybody delivers to the next
            self.send(a, ring_nodes[(i + 1) % 100], ring)
        hub = self.node(aged=False)
        for _ in range(100):                                               # star: one fake delivers to 100 fresh fakes
            self.send(hub, self.node(aged=False), star)
        hub2 = self.node()                                                 # star from an aged hub to fresh fakes
        for _ in range(100):
            self.send(hub2, self.node(aged=False), star_big)
        s = {k: self.r.score(k) for k in (organic, chain, ring, star, star_big)}
        print("\nSybil scores:", {k[-1]: round(v, 3) for k, v in s.items()}, "(1=organic 2=chain 3=ring 4=star 5=aged hub + fresh fakes)")
        self.assertGreater(s[organic], 0.4)
        self.assertLess(s[chain], 0.02)
        self.assertLess(s[ring], 0.01)
        self.assertLess(s[star], 0.05)
        self.assertLess(s[star_big], s[organic] / 3)
        self.assertEqual(self.r.count(chain) + self.r.count(ring) + self.r.count(star), 0)
        self.assertGreaterEqual(self.r.count(organic), 8)

    def test_new_nodes_fade_in(self):
        origin = self.node()
        f = self.node(aged=False)
        self.send(origin, f)
        before = self.r.score(self.sid)
        self.t[0] += 14 * DAY
        self.assertGreater(self.r.score(self.sid), before)

    def test_aged_sleepers_are_caught_by_trust(self):
        """Aged fakes pass the age weight; only the trust walk from the seeds (rank_guard) stops them."""
        organic, star = "%064x" % 1, "%064x" % 2
        origin = self.node()
        first = [self.node() for _ in range(4)]
        for f in first:                                                    # real spreading, also on other Shares (relay history)
            for sid in (organic, "%064x" % 9):
                self.send(origin, f, sid)
                for _ in range(3):
                    self.send(f, self.node(), sid)
        hub = self.node()
        sleepers = [self.node() for _ in range(300)]                       # aged, 60 days, but only deal with each other
        for s in sleepers:
            self.send(hub, s, star)
        for a, b in zip(sleepers, sleepers[1:]):
            self.send(a, b, "%064x" % 8)
        before = {k: self.r.score(k) for k in (organic, star)}
        self.r.seeds = {origin.id}
        after = {k: self.r.score(k) for k in (organic, star)}
        print("\nAged sleepers, score without / with trust:", {k[-1]: (round(before[k], 3), round(after[k], 3)) for k in before})
        self.assertGreater(before[star], before[organic] * 0.9)            # age alone: the star is as good as real spreading (log damping only slows it)
        self.assertGreater(after[organic], 0.3)
        self.assertLess(after[star], 0.02)

    def test_identical_copy_counts_for_the_original(self):
        d = tempfile.mkdtemp()
        try:
            n = Stub(d)
            orig = add_share(n, "Summer clip", "dance video", "a.mp4", "video/mp4", data=b"same bytes " * 50, age_days=3)
            copy = add_share(n, "Summer clip BEST", "dance video", "b.mp4", "video/mp4", data=b"same bytes " * 50, age_days=0,
                             key=SigningKey())
            other = add_share(n, "Summer clip two", "dance video", "c.mp4", "video/mp4", data=b"different " * 50, age_days=0)
            docs = [d_[0] for d_ in n.finder._share_docs()]
            self.assertIn(orig, docs)
            self.assertNotIn(copy, docs)                                   # no own rank
            self.assertIn(other, docs)                                     # similar title but other content: untouched
            self.assertEqual(n.finder.reshares.copies[orig], [copy])
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_old_copies_fade(self):
        origin = self.node()
        for _ in range(10):
            self.send(origin, self.node())
        new = self.r.score(self.sid)
        self.t[0] += 60 * DAY
        self.assertLess(self.r.score(self.sid), new * 0.5)

    def test_ranking_uses_it(self):
        d = tempfile.mkdtemp()
        try:
            n = Stub(d)
            n.finder.reshares = self.r
            a = add_share(n, "Summer mix one", "dance mix", "a.mp3", "audio/mpeg", age_days=2)
            b = add_share(n, "Summer mix two", "dance mix", "b.mp3", "audio/mpeg", age_days=2)
            self.organic(b)
            r = n.finder.find("summer mix", "audio")
            self.assertEqual(r["hits"][0]["id"], b)
            self.assertGreater(r["hits"][0]["reshares"], 0)
            self.assertEqual(r["hits"][1]["id"], a)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
