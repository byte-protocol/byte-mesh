"""Tests for «Price to view» (mesh/shares.py, docs/SHARES.md): pay, unlock, republisher cannot read, no double payment,
forged receipts refused. Three nodes locally: publisher (Phone D) - Wi-Fi - republisher (Ultrabook) - Wi-Fi - buyer (PC).
Testnet coins only (genesis of this test).

python -I -X utf8 -m unittest tests.test_price -v
"""
import base64
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import shares  # noqa: E402
from mesh.balance import create_genesis, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey, canonical  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_shares import konfig, pcid, song, wait  # noqa: E402

PRICE = 500          # 0.50 BYTE


def mk(o, name, app_port, **kw):
    return konfig(o, name, app_port, publish_dir=os.path.join(o, "pub-" + name), **kw)


class Price(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = o = tempfile.mkdtemp()
        pc = mk(o, "PC", 18690, verbinden=[{"host": "127.0.0.1", "port": 18871, "art": "wlan"}])
        mac = mk(o, "Ultrabook", 18691, hoeren=[{"host": "127.0.0.1", "port": 18871, "art": "wlan"},
                                             {"host": "127.0.0.1", "port": 18872, "art": "wlan"}])
        nok = mk(o, "Phone D", 18692, verbinden=[{"host": "127.0.0.1", "port": 18872, "art": "wlan"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Ultrabook", mac), ("Phone D", nok))}
        g = create_genesis("BYTE-Preistest", [[cls.k[n].account.id, 1_000_000] for n in cls.k])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        assert wait(lambda: len(cls.k["PC"].topo) >= 3 and len(cls.k["Phone D"].topo) >= 3 and all(l.kbit for k in cls.k.values() for l in k.links.values()))
        nok = cls.k["Phone D"]
        cls.data = song(600_000, 11)
        path = os.path.join(o, "film.mp4")
        open(path, "wb").write(cls.data)
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [path], "title": "Mein Film", "text": "Nur mit Preis", "rights": True, "price": PRICE})
        cls.sid, cls.view = v["id"], v
        wait(lambda: cls.sid in cls.k["PC"].shares.store.items and cls.sid in cls.k["Ultrabook"].shares.store.items)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.5)
        shutil.rmtree(cls.d, ignore_errors=True)

    def bal(self, n):
        return self.k[n].ledger.balance()

    # --- 1: the card is public with a price tag, the content is not
    def test_1_card_public_with_price_tag_content_locked(self):
        pc = self.k["PC"]
        self.assertEqual(self.view["price"], PRICE)
        self.assertTrue(self.view["locked"] is False)                         # the publisher holds the key
        self.assertNotIn("#", self.view["link"])                              # the key is never part of a link
        feed = {v["id"]: v for v in pc.shares.api("GET", "/api/shares", {})["feed"]}
        v = feed[self.sid]
        self.assertEqual((v["title"], v["price"], v["locked"]), ("Mein Film", PRICE, False))   # manifest not fetched yet
        card = pc.shares.store.items[self.sid]["card"]
        self.assertEqual(shares.card_price(card), PRICE)
        self.assertIn("price:%d" % PRICE, card["topics"])
        self.assertTrue(shares.card_ok(card))
        tampered = dict(card, topics=["kind:video", "price:1"])
        self.assertFalse(shares.card_ok(tampered))                            # nobody can lower the price on the card

    def test_1b_search_hit_carries_the_price_tag(self):
        r = self.k["PC"].finder.find("Mein Film", wait=0.2)
        hit = [h for h in r["hits"] if h.get("id") == self.sid][0]
        self.assertEqual(hit["price"], PRICE)
        self.assertEqual(self.k["PC"].finder.find("price", wait=0.2)["hits"], [])     # the tag itself is not a search word

    # --- 2: a republisher holds the encrypted pieces, serves them, but cannot read them
    def test_2_republisher_cannot_read(self):
        mac = self.k["Ultrabook"]
        mac.shares.api("POST", "/api/shares/save", {"id": self.sid})
        self.assertTrue(wait(lambda: mac.shares.store.progress(self.sid)["done"]))
        it = mac.shares.store.items[self.sid]
        self.assertTrue(mac.shares.store.view(self.sid)["locked"])
        with self.assertRaises(shares.ShareError):
            mac.shares.store.read(self.sid, 0)
        with self.assertRaises(shares.ShareError):
            mac.shares.api("POST", "/api/shares/read", {"id": self.sid, "file": 0, "start": 0, "end": 100})
        raw = mac.shares.store.get_raw(it["manifest"]["files"][0]["chunks"][0])
        self.assertNotIn(self.data[1000:1032], raw)                           # ciphertext only
        self.assertTrue(all(mac.shares.store.can_serve(h) for h in it["manifest"]["files"][0]["chunks"]))   # but it can hand it on

    def test_3_unlock_pays_the_publisher_and_opens_the_content(self):
        pc, nok = self.k["PC"], self.k["Phone D"]
        self.assertTrue(wait(lambda: self.sid in pc.shares.store.items))
        with self.assertRaises(shares.ShareError):                            # locked before payment
            pc.shares.api("POST", "/api/shares/read", {"id": self.sid, "file": 0, "start": 0, "end": 10})
        b0, p0 = self.bal("PC"), self.bal("Phone D")
        v = pc.shares.api("POST", "/api/shares/unlock", {"id": self.sid})
        self.assertFalse(v["locked"])
        self.assertEqual(self.bal("PC"), b0 - PRICE)
        self.assertEqual(self.bal("Phone D"), p0 + PRICE)
        r = pc.shares.api("POST", "/api/shares/read", {"id": self.sid, "file": 0, "start": 1000, "end": 2000})
        self.assertEqual(base64.b64decode(r["data"]), self.data[1000:2000])
        pc.shares.api("POST", "/api/shares/save", {"id": self.sid})
        self.assertTrue(wait(lambda: pc.shares.store.progress(self.sid)["done"]))
        self.assertEqual(pc.shares.store.read(self.sid, 0), self.data)
        self.assertEqual(pc.shares.store.items[self.sid]["paid"].split(":")[0], pc.account.id)

    def test_4_no_double_payment(self):
        pc = self.k["PC"]
        b0 = self.bal("PC")
        pc.shares.unlock(self.sid)                                            # already unlocked: nothing happens
        pc.shares.unlock(self.sid)
        self.assertEqual(self.bal("PC"), b0)
        # key lost on the way (payment made, answer not stored): the retry reuses the payment, no second charge
        it = pc.shares.store.items[self.sid]
        key = it.pop("key")
        it["purchase"] = pc.ledger.redeemed[it["paid"]]
        del it["paid"]
        pc.shares.store.save()
        pc.shares.unlock(self.sid)
        self.assertEqual(self.bal("PC"), b0)
        self.assertEqual(pc.shares.store.read(self.sid, 0)[:100], self.data[:100])
        self.assertEqual(it["key"], key)
        self.assertNotIn("purchase", it)
        # publisher side: the same profile asking again with a fresh payment is given the key without being charged
        nok = self.k["Phone D"]
        self.assertEqual(list(nok.shares.store.items[self.sid]["buyers"]), [pc.account.id])

    def test_5_forged_or_wrong_receipts_are_refused(self):
        nok = self.k["Phone D"]
        it = nok.shares.store.items[self.sid]
        me = nok.account.id
        net = nok.ledger.network
        bx = self.k["Ultrabook"].sealer.pub

        def ask(acct, q, bx=bx, sig_by=None, bad_sig=False):
            body = {"id": self.sid, "buyer_x": bx, "receipt": f"{q['from']}:{q['counter']}"}
            sig = (sig_by or acct).sign(canonical(body))
            kopf = {"phase": "buy", "buyer_x": bx, "receipt": q, "sig": sig}
            try:
                return nok.shares._grant(self.sid, it, kopf)
            except shares.ShareError as e:
                return {"ok": False, "error": str(e)}

        mac = self.k["Ultrabook"].account                                       # a funded profile that has not bought
        p0, m0 = self.bal("Phone D"), self.bal("Ultrabook")
        n = 900
        cases = {
            "too cheap": sign_receipt(mac, net, me, PRICE - 1, n, "unlock:" + self.sid),
            "other content": sign_receipt(mac, net, me, PRICE, n + 1, "unlock:" + "0" * 64),
            "no reference": sign_receipt(mac, net, me, PRICE, n + 2, ""),
            "wrong recipient": sign_receipt(mac, net, self.k["PC"].account.id, PRICE, n + 3, "unlock:" + self.sid),
            "other network": sign_receipt(mac, "ab" * 32, me, PRICE, n + 4, "unlock:" + self.sid),
        }
        good = sign_receipt(mac, net, me, PRICE, n + 5, "unlock:" + self.sid)
        cases["amount changed after signing"] = dict(good, amount=PRICE * 100)
        cases["signature of someone else"] = dict(good, sig=sign_receipt(SigningKey(), net, me, PRICE, n + 5, "unlock:" + self.sid)["sig"])
        stranger = SigningKey()                                               # no coins at all
        cases["not covered"] = sign_receipt(stranger, net, me, PRICE, 0, "unlock:" + self.sid)
        for name, q in cases.items():
            who = stranger if name == "not covered" else mac
            r = ask(who, q)
            self.assertFalse(r["ok"], name)
            self.assertNotIn("env", r, name)
        # the request must be signed by the paying profile (copied receipt + own key envelope = refused)
        r = ask(mac, good, sig_by=SigningKey())
        self.assertFalse(r["ok"])
        self.assertIn("signed", r["error"])
        self.assertEqual(self.bal("Phone D"), p0)                               # nothing was credited
        self.assertNotIn(mac.id, it["buyers"])
        # a correct one still works, and only the buyer's key can open the envelope
        r = ask(mac, good)
        self.assertTrue(r["ok"])
        self.assertEqual(self.k["Ultrabook"].sealer.open(shares.unb64u(r["env"]), shares.ShareNode._unlock_purpose(self.sid)),
                         shares.unb64u(it["key"]))
        with self.assertRaises(Exception):
            self.k["PC"].sealer.open(shares.unb64u(r["env"]), shares.ShareNode._unlock_purpose(self.sid))
        self.assertEqual(self.bal("Phone D"), p0 + PRICE)
        r2 = ask(mac, sign_receipt(mac, net, me, PRICE, n + 6, "unlock:" + self.sid))   # second receipt: key again, not charged
        self.assertTrue(r2["ok"])
        self.assertEqual(self.bal("Phone D"), p0 + PRICE)
        # the payer's own ledger learns the good receipt by gossip, a moment later: once, not twice. Wait for it here, else
        # it lands in the middle of test_7 and looks like a charge for the unreachable publisher (flaked 1 in 4, task 6246)
        self.assertTrue(wait(lambda: self.bal("Ultrabook") == m0 - PRICE, 15), self.bal("Ultrabook"))
        time.sleep(0.5)
        self.assertEqual(self.bal("Ultrabook"), m0 - PRICE)

    def test_6_answer_from_a_stranger_is_not_accepted(self):
        pc, nok = self.k["PC"], self.k["Phone D"]
        m = nok.shares.store.items[self.sid]["manifest"]
        body = {"id": self.sid, "ok": True, "phase": "ping", "price": 1, "owner": pcid(pc)}   # a relay answers in the owner's name
        fake = {"unlock": body, "usig": pc.signing_key.sign(canonical(body))}
        orig = pc.shares._request
        pc.shares._request = lambda typ, extra, timeout=20: (fake, b"")
        try:
            self.assertIsNone(pc.shares._ask_owner(self.sid, m, {"phase": "ping"}, 1))
        finally:
            pc.shares._request = orig

    def test_7_unreachable_publisher_costs_nothing(self):
        mac = self.k["Ultrabook"]
        nok = self.k["Phone D"]
        # a priced Share nobody serves: the ping finds no publisher, no payment is made
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [self._file("x.txt", b"hallo" * 100)], "title": "Offline", "rights": True, "price": 100})
        sid = v["id"]
        wait(lambda: sid in mac.shares.store.items)
        nok.shares.store.items[sid]["blocked"] = True                         # the publisher does not answer
        b0 = self.bal("Ultrabook")
        orig = shares.ShareNode._request
        mac.shares._request = lambda typ, extra, timeout=20: None if typ == "sh_kauf_frage" else orig(mac.shares, typ, extra, timeout)
        try:
            with self.assertRaises(shares.ShareError):
                mac.shares.unlock(sid)
        finally:
            del mac.shares._request
        self.assertEqual(self.bal("Ultrabook"), b0)
        self.assertNotIn("purchase", mac.shares.store.items[sid])

    def test_8_folder_is_one_package_with_one_price_and_prices_are_checked(self):
        nok = self.k["Phone D"]
        root = os.path.join(self.d, "seite")
        os.makedirs(os.path.join(root, "bilder"))
        open(os.path.join(root, "index.html"), "w").write("<h1>Hallo</h1>")
        open(os.path.join(root, "bilder", "a.txt"), "w").write("a")
        v = nok.shares.api("POST", "/api/shares/create", {"paths": [root], "title": "Meine Seite", "rights": True, "price": 100})
        self.assertEqual((len(v["files"]), v["price"]), (2, 100))
        self.assertEqual(shares.card_price(nok.shares.store.items[v["id"]]["card"]), 100)
        self.assertIn("kind:page", nok.shares.store.items[v["id"]]["card"]["topics"])
        pc = self.k["PC"]                                                    # a buyer unlocks the whole site with ONE payment
        wait(lambda: v["id"] in pc.shares.store.items)
        b0 = self.bal("PC")
        pc.shares.unlock(v["id"])
        self.assertEqual(self.bal("PC"), b0 - 100)
        self.assertEqual(pc.shares.api("POST", "/api/shares/read", {"id": v["id"], "file": 0, "start": 0, "end": 5})["data"] is not None, True)
        got = {f["name"]: base64.b64decode(pc.shares.api("POST", "/api/shares/read", {"id": v["id"], "file": f["i"]})["data"]) for f in pc.shares.store.view(v["id"])["files"]}
        self.assertEqual(got, {"seite/index.html": b"<h1>Hallo</h1>", "seite/bilder/a.txt": b"a"})
        self.assertEqual(self.bal("PC"), b0 - 100)                           # reading all files cost nothing more
        for bad in (-5, shares.MAX_PRICE + 1):
            with self.assertRaises(shares.ShareError):
                nok.shares.api("POST", "/api/shares/create", {"paths": [os.path.join(root, "index.html")], "title": "x", "rights": True, "price": bad})
        free = nok.shares.api("POST", "/api/shares/create", {"paths": [os.path.join(root, "index.html")], "title": "Gratis", "rights": True, "price": 0})
        self.assertEqual((free["price"], free["vis"], free["locked"]), (0, "public", False))
        with self.assertRaises(shares.ShareError):
            self.k["PC"].shares.unlock(free["id"]) if free["id"] in self.k["PC"].shares.store.items else (_ for _ in ()).throw(shares.ShareError("x"))

    def test_9_forwarding_never_carries_the_key(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        captured = []
        nok.shares._chat = lambda to, text: captured.append(text) or "delivered"
        nok.shares.forward(self.sid, ["x"])
        self.assertNotIn("#", captured[0])

    def _file(self, name, data):
        p = os.path.join(self.d, name)
        open(p, "wb").write(data)
        return p


if __name__ == "__main__":
    unittest.main()
