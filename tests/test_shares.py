"""Tests for BYTE Shares (netz/shares.py): pieces, Merkle id, sealing, card, bundle, and three nodes locally
(owner Phone D - Bluetooth - Ultrabook - Wi-Fi - PC: PC gets a song over two hops, resumes, forwards, reports).

python -I -X utf8 -m unittest tests.test_shares -v
"""
import base64
import json
import os
import random
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:                                      # German checkout (netz) or English checkout (mesh): same tests for both
    from netz import shares  # noqa: E402
    from netz.guthaben import genesis_erzeugen as make_genesis  # noqa: E402
    from netz.knoten import Knoten  # noqa: E402
    from netz.krypto import Schluessel  # noqa: E402
    EN = False
except ImportError:                       # pragma: no cover
    from mesh import pricing, shares  # noqa: E402
    from mesh.balance import create_genesis as make_genesis  # noqa: E402
    from mesh.node import Node as Knoten  # noqa: E402
    from mesh.crypto import SigningKey as Schluessel  # noqa: E402
    EN = True

try:
    if EN:
        from mesh import search_pay, search_select
    else:
        from netz import search_pay, search_select
except ImportError:                       # pragma: no cover
    search_select = search_pay = None

HAS_CARD = search_select is not None
# a valid 32x32 PNG (one colour), built here so the test needs no file
def png32():
    import struct, zlib
    def ch(k, d):
        return struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    raw = b"".join(b"\x00" + b"\x20\xa8\xc0" * 32 for _ in range(32))
    return b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", 32, 32, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"")


def song(n=700_000, seed=5):
    return random.Random(seed).randbytes(n)


class Pieces(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.key = Schluessel()
        self.store = shares.Store(os.path.join(self.d, "s"), self.key)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def build(self, vis="public", data=None):
        b = shares.Builder(self.store, vis)
        b.start("lied.mp3")
        b.write(data or song())
        return b.finish("Mein Lied", "Selbst gemacht", icon=png32() if HAS_CARD else None)

    def test_pieces_and_id(self):
        sid = self.build()
        m = self.store.items[sid]["manifest"]
        self.assertEqual(len(m["files"][0]["chunks"]), 3)             # 700 000 B = 3 pieces of 256 KiB
        self.assertEqual(sid, shares.manifest_id(m))
        self.assertTrue(shares.valid_manifest(m, sid))
        self.assertEqual(self.store.read(sid, 0), song())

    def test_same_content_is_stored_once(self):
        self.build()
        n = sum(len(f) for _, _, f in os.walk(os.path.join(self.d, "s", "chunks")))
        self.build()
        self.assertEqual(n, sum(len(f) for _, _, f in os.walk(os.path.join(self.d, "s", "chunks"))))

    def test_tampering_is_caught(self):
        sid = self.build()
        m = json.loads(json.dumps(self.store.items[sid]["manifest"]))
        m["files"][0]["chunks"][0] = "0" * 64
        self.assertFalse(shares.valid_manifest(m))                    # signature no longer fits
        m = json.loads(json.dumps(self.store.items[sid]["manifest"]))
        m["meta"]["title"] = "Fake"
        self.assertFalse(shares.valid_manifest(m))
        h = self.store.items[sid]["manifest"]["files"][0]["chunks"][0]
        self.assertFalse(self.store.put_checked("f" * 64, b"x"))      # data that does not match its name
        self.assertFalse(self.store.put_checked(h, b"evil" * 10))

    def test_range_across_pieces(self):
        sid = self.build()
        a, b = shares.CHUNK - 10, shares.CHUNK + 5000
        self.assertEqual(self.store.read(sid, 0, a, b), song()[a:b])
        self.assertEqual(self.store.read(sid, 0, 699_990), song()[699_990:])

    def test_sealed_shares_are_unreadable_without_the_link_key(self):
        sid = self.build("private")
        it = self.store.items[sid]
        h = it["manifest"]["files"][0]["chunks"][0]
        raw = self.store.get_raw(h)
        self.assertNotIn(song()[:64], raw)
        self.assertNotIn("Mein Lied", json.dumps(it["manifest"]))     # title and names are sealed too
        self.assertEqual(self.store.read(sid, 0), song())
        other = shares.Store(os.path.join(self.d, "o"), Schluessel())
        with self.assertRaises(shares.ShareError):
            other.add_manifest(it["manifest"], "saved", key=os.urandom(32))
        other.add_manifest(it["manifest"], "saved", key=shares.unb64u(it["key"]))
        self.assertEqual(other.items[sid]["meta"]["title"], "Mein Lied")

    def test_link_roundtrip(self):
        sid, key = "ab" * 32, os.urandom(32)
        self.assertEqual(shares.parse_link("h\u00f6r mal\n" + shares.make_link(sid, key)), (sid, key))
        self.assertEqual(shares.parse_link(shares.make_link(sid)), (sid, None))
        self.assertIsNone(shares.parse_link("https://example.com"))

    def test_folder_keeps_its_structure(self):
        root = os.path.join(self.d, "album")
        os.makedirs(os.path.join(root, "cd1"))
        open(os.path.join(root, "cover.png"), "wb").write(png32())
        open(os.path.join(root, "cd1", "a.txt"), "wb").write(b"hello")
        names = [n for n, _ in shares.files_from_path(root)]
        self.assertEqual(names, ["album/cd1/a.txt", "album/cover.png"])

    def test_bad_names_and_icon(self):
        b = shares.Builder(self.store, "public")
        with self.assertRaises(shares.ShareError):
            b.start("../etc/passwd")
        b.start("a.txt")
        b.write(b"x")
        with self.assertRaises(shares.ShareError):
            b.finish("t", icon=b"x" * 5000)

    def test_bundle_for_offline_hand_over(self):
        sid = self.build()
        p = os.path.join(self.d, "lied.byteshare")
        self.store.export_bundle(sid, p)
        other = shares.Store(os.path.join(self.d, "o"), Schluessel())
        self.assertEqual(other.import_bundle(p), sid)
        self.assertEqual(other.read(sid, 0), song())
        self.assertTrue(other.view(sid)["complete"])

    def test_reports_hide(self):
        sid = self.build()
        for i in range(shares.REPORT_LIMIT):
            self.store.report(sid, f"node{i}", "not theirs")
        self.assertEqual(self.store.listing(), [])

    def test_site_bounds_hold_at_the_node(self):
        """A site (topic «site:<name>») may have SITE_FILES files and SITE_MAX_BYTES at most, at the node as in the app
        (before, only Publish in the app checked; a changed app could publish a site of 8 GB)."""
        b = shares.Builder(self.store, "public")
        for i in range(shares.SITE_FILES + 1):
            b.start(f"f{i}.txt")
            b.write(b"x")
        with self.assertRaisesRegex(shares.ShareError, "at most 500 files"):
            b.finish("Site", topics=("site:shop", "kind:page"))
        b = shares.Builder(self.store, "public")
        b.start("big.bin")
        b.write(b"x" * (shares.SITE_MAX_BYTES + 1))
        with self.assertRaisesRegex(shares.ShareError, "at most 25 MB"):
            b.finish("Site", topics=("site:shop",))
        b = shares.Builder(self.store, "public")            # the same bytes as a plain Share (no site topic) pass
        b.start("big.bin")
        b.write(b"x" * (shares.SITE_MAX_BYTES + 1))
        self.assertTrue(b.finish("Big file"))

    def test_reported_card_is_neither_handed_on_nor_taken_back(self):
        """A card hidden by REPORT_LIMIT reports leaves the link exchange and is refused when a neighbour sends it again
        (1.1.2027: a fresh node got the reported test page from the PC, which hid it itself)."""
        sid = self.build()
        card = self.store.items[sid]["card"]
        self.assertEqual([c["title"] for c in self.store.cards_for_neighbour()], [card["title"]])
        self.assertFalse(self.store.hidden(sid))
        for i in range(shares.REPORT_LIMIT):
            self.store.report(sid, f"node{i}", "not theirs")
        self.assertTrue(self.store.hidden(sid))
        self.assertEqual(self.store.cards_for_neighbour(), [])
        other = shares.Store(os.path.join(self.d, "o"), Schluessel())
        for i in range(shares.REPORT_LIMIT):
            other.report(sid, f"node{i}", "not theirs")
        self.assertFalse(other.add_card(card), "a card reported by enough nodes is not taken back from a neighbour")
        self.assertNotIn(sid, other.items)
        fresh = shares.Store(os.path.join(self.d, "f"), Schluessel())
        self.assertTrue(fresh.add_card(card), "without reports the card is a normal feed card")

    @unittest.skipUnless(HAS_CARD, "BYTE Search card module not present")
    def test_card_is_the_site_card_of_byte_search(self):
        sid = self.build()
        card = self.store.items[sid]["card"]
        self.assertTrue(search_select.card_valid(card))               # the very same check BYTE Search uses
        self.assertTrue(shares.card_ok(card))
        self.assertEqual(shares.card_share_id(card), sid)
        self.assertEqual(card["size"], 700_000)                       # the real size, not the size of the text
        self.assertLessEqual(len(shares.canonical(card)), search_select.CARD_MAX_BYTES)
        card2 = dict(card, title="Other")
        self.assertFalse(shares.card_ok(card2))

    @unittest.skipUnless(HAS_CARD, "BYTE Search card module not present")
    def test_simulated_credit_for_the_creator(self):
        text = ("Mein Lied ist ein selbst gemachtes Lied. " * 8) + " ".join(f"wort{i} und der die das" for i in range(40))
        b = shares.Builder(self.store, "public")
        b.start("notes.txt")
        b.write(text.encode())
        sid = b.finish("Liedtext", "Der Text zu meinem Lied")
        card = self.store.items[sid]["card"]
        ledger = search_pay.PayLedger(daily_pool=10)
        searcher = Schluessel()
        r = shares.simulate_credit(ledger, self.key, searcher, card, text)
        self.assertIn(r, ("ok", "thin", "not_text", "not_selected", "duplicate"))   # the ledger decides by its own rules
        self.assertTrue(all(t["simulated"] for t in ledger.transfers))


def konfig(ordner, name, port_app, **kw):
    c = {"name": name, "daten": os.path.join(ordner, name), "beitritt": "11" * 32, "token": "t",
         "app_port": port_app, "preis": 0, "einstellungen": {"profil": "guenstig"},
         "contacts_only": False, "pause_relay": False, "markup": 0,   # relaying on at 1:1 (factory: off, 1 %); chat without the contact gate (tests/test_contacts.py tests it)
         "privacy": {"relays": 0}}   # shares as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
    c.update(kw)
    if EN:
        tr = {"daten": "data_dir", "beitritt": "join_key", "preis": "price", "einstellungen": "settings", "verbinden": "connect",
              "hoeren": "listen", "app_port": "app_port"}
        c = {tr.get(k, k): v for k, v in c.items()}
        c["settings"] = {"profile": "cheapest"}
        for k in ("connect", "listen"):
            c[k] = [{("kind" if a == "art" else a): ("wifi" if v == "wlan" else v) for a, v in e.items()} for e in c.get(k, [])]
    p = os.path.join(ordner, name + ".json")
    json.dump(c, open(p, "w"))
    return p


def pcid(n):
    return (n.signing_key if EN else n.schluessel).id


def wait(cond, s=30):
    t0 = time.time()
    while time.time() - t0 < s:
        if cond():
            return True
        time.sleep(0.2)
    return False


class ThreeNodes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        o = cls.d
        pc = konfig(o, "PC", 18590, verbinden=[{"host": "127.0.0.1", "port": 18771, "art": "wlan"}])
        mac = konfig(o, "Ultrabook", 18591, hoeren=[{"host": "127.0.0.1", "port": 18771, "art": "wlan"},
                                                  {"host": "127.0.0.1", "port": 18772, "art": "bluetooth"}])
        nok = konfig(o, "Phone D", 18592, verbinden=[{"host": "127.0.0.1", "port": 18772, "art": "bluetooth"}])
        cls.k = {n: Knoten(p) for n, p in (("PC", pc), ("Ultrabook", mac), ("Phone D", nok))}
        g = make_genesis("BYTE-Sharetest", [[(cls.k[n].account if EN else cls.k[n].konto).id, 1_000_000] for n in cls.k])
        for x in cls.k.values():
            (x.set_genesis if EN else x.genesis_setzen)(g)
            if EN:
                pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start() if EN else x.starten()
        assert wait(lambda: len(cls.k["PC"].topo) >= 3 and len(cls.k["Phone D"].topo) >= 3 and all(l.kbit for k in cls.k.values() for l in k.links.values()))
        cls.sid = None

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            if EN:
                x.running = False
            else:
                x.laeuft = False
            for l in list(x.links.values()):
                l.close() if EN else l.schliessen()
        time.sleep(0.5)
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_1_song_from_phone_d_arrives_at_pc_over_two_hops(self):
        nok, pc, mac = self.k["Phone D"], self.k["PC"], self.k["Ultrabook"]
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [self._file("lied.mp3", song())], "title": "Mein Lied", "text": "Selbst gemacht", "rights": True})
        type(self).sid = sid = v["id"]
        self.assertEqual(v["files"][0]["kind"], "audio")
        # the feed: the signed card travels to the other nodes
        if HAS_CARD:
            self.assertTrue(wait(lambda: sid in pc.shares.store.items), "card did not reach the PC")
            self.assertEqual(pc.shares.api("GET", "/api/shares", {})["feed"][0]["title"], "Mein Lied")
        r = pc.shares.api("POST", "/api/shares/save", {"id": sid})
        self.assertTrue(wait(lambda: pc.shares.store.progress(sid)["done"]), pc.shares.store.progress(sid))
        self.assertEqual(pc.shares.store.read(sid, 0), song())
        self.assertEqual(pc.shares.api("GET", "/api/shares", {})["saved"][0]["complete"], True)
        # the relay cached what passed by and can serve it too
        self.assertTrue(any(mac.shares.store.has(h) for h in nok.shares.store.items[sid]["manifest"]["files"][0]["chunks"]))

    def test_2_streaming_range_from_the_node(self):
        pc = self.k["PC"]
        code, h, data = pc.shares.stream(self.sid, 0, "bytes=262140-262150")
        self.assertEqual((code, data), (206, song()[262140:262151]))
        self.assertEqual(h["Content-Range"], f"bytes 262140-262150/700000")
        code, h, data = pc.shares.stream(self.sid, 0, None)
        self.assertEqual((code, h["Content-Type"]), (200, "audio/mpeg"))   # whole file (under 2 MB per answer)

    def test_2b_play_without_saving_fetches_only_the_needed_piece(self):
        nok, mac = self.k["Phone D"], self.k["Ultrabook"]
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [self._file("klang.mp3", song(900_000, 9))], "title": "Klang", "rights": True})
        sid = v["id"]
        wait(lambda: sid in mac.shares.store.items)
        r = mac.shares.api("POST", "/api/shares/read", {"id": sid, "file": 0, "start": 300_000, "end": 300_100})
        self.assertEqual(base64.b64decode(r["data"]), song(900_000, 9)[300_000:300_100])
        self.assertEqual(mac.shares.store.progress(sid)["have"], 1)      # only piece no. 2 was fetched
        self.assertEqual(mac.shares.store.items[sid]["state"], "feed")   # and nothing was saved

    def test_3_resume_fetches_only_the_missing_pieces(self):
        nok, mac = self.k["Phone D"], self.k["Ultrabook"]
        pc = self.k["PC"]
        sid = self.sid
        m = pc.shares.store.items[sid]["manifest"]
        hs = m["files"][0]["chunks"]
        os.remove(pc.shares.store._p(hs[1]))                          # an interrupted transfer: one piece missing
        self.assertEqual(pc.shares.store.missing(sid), [hs[1]])
        pc.shares.resume()
        self.assertTrue(wait(lambda: pc.shares.store.progress(sid)["done"]))
        self.assertEqual(pc.shares.store.read(sid, 0), song())

    def test_4_private_share_and_forward_by_chat(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [self._file("geheim.txt", b"nur fuer dich " * 40)], "title": "Geheim", "vis": "private", "rights": True})
        sid = v["id"]
        self.assertTrue(v["link"].startswith("byte-share:" + sid + "#"))
        time.sleep(1)
        self.assertNotIn(sid, pc.shares.store.items)                  # private: not announced
        r = nok.shares.forward(sid, [pcid(pc)])
        self.assertIn(r["sent"][pcid(pc)], ("zugestellt", "delivered"))
        self.assertTrue(wait(lambda: sid in pc.shares.store.items))   # the card arrives, the content waits (pull only)
        time.sleep(1)
        self.assertFalse(pc.shares.store.progress(sid)["done"], "nothing is downloaded before the recipient asks")
        self.assertEqual(pc.shares.api("GET", "/api/shares", {})["inbox"][0]["id"], sid)
        pc.shares.start_download(sid)                                  # the recipient taps Download
        self.assertTrue(wait(lambda: pc.shares.store.progress(sid)["done"]))
        self.assertEqual(pc.shares.store.read(sid, 0), b"nur fuer dich " * 40)

    def test_5_nobody_has_it(self):
        with self.assertRaises(shares.ShareError):
            self.k["PC"].shares.resolve("ab" * 32)

    def test_6_forged_piece_from_a_relay_is_refused(self):
        pc = self.k["PC"]
        h = "cd" * 32
        self.assertFalse(pc.shares.store.put_checked(h, b"evil"))
        self.assertFalse(pc.shares.store.has(h))

    def test_7_report_reaches_the_neighbours(self):
        nok, pc, mac = self.k["Phone D"], self.k["PC"], self.k["Ultrabook"]
        pc.shares.api("POST", "/api/shares/report", {"id": self.sid, "reason": "not theirs"})
        self.assertTrue(wait(lambda: self.sid in mac.shares.store.reports and self.sid in nok.shares.store.reports))
        self.assertTrue(pc.shares.store.items[self.sid]["blocked"])
        self.assertEqual(pc.shares.store.listing(("saved",)) and [x for x in pc.shares.store.listing(("saved",)) if x["id"] == self.sid], [])

    def _file(self, name, data):
        d = tempfile.mkdtemp(dir=self.d)
        p = os.path.join(d, name)
        open(p, "wb").write(data)
        return p


class Rights(unittest.TestCase):
    def test_confirmation_needed(self):
        d = tempfile.mkdtemp()
        try:
            s = shares.ShareNode.__new__(shares.ShareNode)
            with self.assertRaises(shares.ShareError):
                shares.ShareNode.create(s, ["x"], "t", rights=False)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
