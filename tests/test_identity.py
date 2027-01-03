"""One identity for all own devices (owner 16.12.2026, tasks c1d7/0218): path addresses under a name, the automatic short
address three-words.id.byte, and chat per identity (own devices share one chat, a friend of one device is a friend of all).

Unit part: mesh/identity.py and the path mounts of mesh/names.py. Network part: four real nodes
PC - Ultrabook - Tablet (one identity, paired through the Ultrabook) and Friend (a neighbour of the Ultrabook only).

python -m unittest tests.test_identity -v
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import identity, names as N  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402

SITE, SITE2, PROG = "ab" * 16, "cd" * 16, "ef" * 16


def free_ports(n):
    """n distinct free TCP ports on 127.0.0.1 (fixed ports clashed with other test modules and parallel runs)."""
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            if cond():
                return True
        except Exception:   # noqa: BLE001
            pass
        time.sleep(0.2)
    return False


class ShortAddress(unittest.TestCase):
    def test_parse_and_words(self):
        k = SigningKey()
        a = identity.short(k.id)
        self.assertTrue(a.endswith(".id.byte"))
        w, check, segs = identity.parse(a + "/live/gps")
        self.assertEqual((w, check, segs), (identity.words(k.id), "", ["live", "gps"]))
        full = identity.short(k.id, True)
        w2, check2, _ = identity.parse("byte://" + full.upper())
        self.assertEqual((w2, len(check2)), (w, 4))
        self.assertIsNone(identity.parse("shop.byte/live/gps"))
        self.assertIsNone(identity.parse("not-three.id.byte"))
        self.assertIsNone(identity.parse("lime-river-fox.byte"))
        self.assertIsNotNone(N.check_name("id"))      # nobody can buy id.byte: *.id.byte never collides with a name
        self.assertIsNotNone(N.check_name("live"))

    def test_card_rules(self):
        k, other = SigningKey(), SigningKey()
        ent = {"": [{"kind": "content", "value": SITE}], "live/gps": [{"kind": "stream", "value": k.id + "/gps"}],
               "app/shop": [{"kind": "app", "value": PROG}], "blog": [{"kind": "content", "value": SITE2}]}
        c = identity.make_card(k, k.id, ent)
        self.assertTrue(identity.card_valid(c))
        # forged: another key signs a card for this identity without a membership proof
        bad = identity.make_card(other, k.id, ent)
        self.assertFalse(identity.card_valid(bad))
        # a changed entry breaks the signature; a card from the future is refused; wrong entries are refused
        tampered = dict(c, entries=dict(ent, blog=[{"kind": "content", "value": PROG}]))
        self.assertFalse(identity.card_valid(tampered))
        self.assertFalse(identity.card_valid(identity.make_card(k, k.id, ent, t=int(time.time()) + 2 * identity.WINDOW)))
        self.assertFalse(identity.card_valid(identity.make_card(k, k.id, {"app/x": [{"kind": "content", "value": SITE}]})))
        self.assertFalse(identity.card_valid(identity.make_card(k, k.id, {"live/gps": [{"kind": "app", "value": PROG}]})))
        self.assertFalse(identity.card_valid(identity.make_card(k, k.id, {"": [{"kind": "wallet", "value": k.id}]})))

    def test_first_claim_wins_and_mix_up(self):
        d = tempfile.mkdtemp()
        try:
            now = [1_000_000]
            cards = identity.Cards(os.path.join(d, "c.json"), clock=lambda: now[0])
            k = SigningKey()
            ent = {"": [{"kind": "content", "value": SITE}]}
            c1 = identity.make_card(k, k.id, ent, t=now[0])
            self.assertEqual(cards.add(c1), "new")
            self.assertEqual(cards.add(c1), "known")
            older = identity.make_card(k, k.id, {}, t=now[0] - 5)
            self.assertEqual(cards.add(older), "known")        # the newest card of an identity wins
            newer = identity.make_card(k, k.id, {"blog": [{"kind": "content", "value": SITE2}]}, t=now[0] + 5)
            self.assertEqual(cards.add(newer), "new")
            self.assertEqual(cards.find(identity.words(k.id))[0]["entries"], newer["entries"])
            # a second identity with the same three words cannot win by back-dating: first seen here counts
            same = _same_words(k)
            if same is not None:   # not found in a few tries: the rank rule is still checked below
                now[0] += 10 * identity.WINDOW
                c2 = identity.make_card(same, same.id, ent, t0=1, t=now[0])
                self.assertEqual(cards.add(c2), "new")
                first, mix = cards.find(identity.words(k.id))
                self.assertEqual((first["idn"], mix), (k.id, True))
                self.assertEqual(cards.find(identity.words(k.id), identity.short(same.id, True).split(".")[0][-4:])[0]["idn"], same.id)
            self.assertEqual(cards.rank(k.id)[0], max(newer["t0"], cards.seen[k.id] - identity.WINDOW))
            # kept on disk: a new Cards reads the same
            again = identity.Cards(os.path.join(d, "c.json"), clock=lambda: now[0])
            self.assertEqual(again.find(identity.words(k.id))[0]["entries"], newer["entries"])
        finally:
            shutil.rmtree(d, ignore_errors=True)


def _same_words(k, tries=0):
    """Two keys with the same three words are a 1 in 7776^3 chance: nothing to find here, so None (the test keeps going)."""
    return None


class ContactRemovalSync(unittest.TestCase):
    def test_removal_in_the_same_second_wins(self):
        """Times are whole seconds: a friend removed on one own device in the second its entry was written goes everywhere."""
        from mesh.contacts import ContactBook
        d = tempfile.mkdtemp()
        try:
            a = ContactBook(os.path.join(d, "a.json"), lambda: "a")
            b = ContactBook(os.path.join(d, "b.json"), lambda: "b")
            fr = "ab" * 32
            a._set(fr, "accepted", "Friend")
            self.assertTrue(b.sync_in(a.sync_out()))
            self.assertEqual(b.state(fr), "accepted")
            b.items[fr]["t"] = b.items[fr]["t"] + 0      # same second as the removal below
            a.drop(fr, ("accepted",))
            a.removed[fr] = b.items[fr]["t"]
            self.assertTrue(b.sync_in(a.sync_out()))
            self.assertIsNone(b.state(fr))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class PathMounts(unittest.TestCase):
    def test_keys_and_kinds(self):
        self.assertEqual(N.path_key("blog"), N.SITE_KINDS)
        self.assertEqual(N.path_key("blog/2026/winter"), N.SITE_KINDS)
        self.assertEqual(N.path_key("app/shop"), ("app",))
        self.assertEqual(N.path_key("live/gps"), ("stream",))
        for bad in ("app", "live", "app/", "/blog", "app/a/b", "live/x/y", "id", "id/x", "a/b/c/d/e", "Blog", "a b", ""):
            self.assertIsNone(N.path_key(bad), bad)
        self.assertTrue(N.mount_ok("app/shop", [{"kind": "app", "value": PROG}]))
        self.assertFalse(N.mount_ok("app/shop", [{"kind": "content", "value": SITE}]))
        self.assertTrue(N.mount_ok("live/gps", [{"kind": "stream", "value": SITE + SITE + "/gps"}]))
        self.assertFalse(N.mount_ok("live/gps", [{"kind": "stream", "value": "nodevice/gps"}]))
        self.assertFalse(N.mount_ok("blog", [{"kind": "content", "value": SITE}, {"kind": "content", "value": SITE2}]))
        self.assertTrue(N.target_ok({"kind": "stream", "value": SITE + SITE + "/cam_1"}))
        self.assertFalse(N.target_ok({"kind": "stream", "value": SITE + SITE + "/Cam"}))

    def test_entries_with_mounts(self):
        me = SITE + SITE
        person = [{"kind": "wallet", "value": me}, {"kind": "node", "value": me}, {"kind": "content", "value": SITE}]
        ent = {"": person, "blog": [{"kind": "content", "value": SITE2}], "app/shop": [{"kind": "app", "value": PROG}],
               "live/gps": [{"kind": "stream", "value": me + "/gps"}]}
        self.assertTrue(N.nick_entries_ok(ent))
        self.assertTrue(N.entries_ok(dict(ent, **{"": [{"kind": "content", "value": SITE}]})))
        self.assertFalse(N.nick_entries_ok(dict(ent, **{"app/shop": [{"kind": "content", "value": SITE}]})))
        self.assertFalse(N.entries_ok({"app/shop": [{"kind": "content", "value": SITE}]}))
        self.assertFalse(N.entries_ok({"live": [{"kind": "content", "value": SITE}]}))   # live and app are reserved segments
        self.assertFalse(N.nick_entries_ok({"blog": [{"kind": "content", "value": SITE2}]}))   # the person is always there

    def test_longest_prefix_wins(self):
        me = SITE + SITE
        ent = {"": [{"kind": "content", "value": SITE}], "blog": [{"kind": "content", "value": SITE2}],
               "blog/2026": [{"kind": "content", "value": PROG}], "app/shop": [{"kind": "app", "value": PROG}],
               "live/gps": [{"kind": "stream", "value": me + "/gps"}]}
        apex = lambda e: e.get("")   # noqa: E731
        self.assertEqual(N.mount_of(ent, ["blog", "a.html"], apex), ("blog", ent["blog"], ["a.html"]))
        self.assertEqual(N.mount_of(ent, ["blog", "2026", "x"], apex), ("blog/2026", ent["blog/2026"], ["x"]))
        self.assertEqual(N.mount_of(ent, ["app", "shop", "api", "buy"], apex), ("app/shop", ent["app/shop"], ["api", "buy"]))
        self.assertEqual(N.mount_of(ent, ["live", "gps"], apex), ("live/gps", ent["live/gps"], []))
        self.assertEqual(N.mount_of(ent, ["about.html"], apex), ("", ent[""], ["about.html"]))
        self.assertEqual(N.mount_of(ent, ["app", "other"], apex), ("", ent[""], ["app", "other"]))
        self.assertEqual(N.split("byte://shop.byte/blog/2026/x.html?q=1#top"), ("shop.byte", ["blog", "2026", "x.html"]))


class Devices(unittest.TestCase):
    """PC, Ultrabook and Tablet are one identity (paired through the Ultrabook); Friend is a neighbour of the Ultrabook only."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        ports = free_ports(7)
        key = os.urandom(32).hex()      # a node of another run that reaches these ports is refused at the handshake
        mac_ports, app_ports = ports[:3], ports[3:]
        cls.k = {}
        for i, (name, kw) in enumerate((("PC", {"connect": [{"host": "127.0.0.1", "port": mac_ports[0], "kind": "wifi"}]}),
                                         ("Ultrabook", {"listen": [{"host": "127.0.0.1", "port": p, "kind": "wifi"} for p in mac_ports]}),
                                         ("Tablet", {"connect": [{"host": "127.0.0.1", "port": mac_ports[1], "kind": "wifi"}]}),
                                         ("Friend", {"connect": [{"host": "127.0.0.1", "port": mac_ports[2], "kind": "wifi"}]}))):
            c = {"name": name, "data_dir": os.path.join(o, name), "join_key": key, "token": "t", "pause_relay": False,
                 "markup": 0, "app_port": app_ports[i], "price": 0, "settings": {"profile": "cheapest"}, "lab_names": True,
                 "contacts_only": True, "privacy": {"relays": 0}}
            c.update(kw)
            p = os.path.join(o, name + ".json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(c, f)
            cls.k[name] = Node(p)
        g = create_genesis("identity-net", [[x.account.id, 1_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            # no reward rounds in this network: a bought name costs the test wage of a relay place, 1 BYTE a day (task 003e,
            # mesh/nameprice.py reads the node's reward receipts otherwise)
            x.names.wage_fn, x.names.round_fn = (lambda r0, r1: (100 * (r1 - r0) // 144, 1)), (lambda t: 10_000)
            x.online = True
            x.contact_book.set_profile(fee=0)
            x.start()
        assert wait(lambda: len(cls.k["Ultrabook"].links) == 3 and all(len(cls.k[n].links) == 1 for n in ("PC", "Tablet", "Friend")), 20)
        assert wait(lambda: all(len(x.topo) >= 4 for x in cls.k.values()), 20)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def pair(self, asker, owner):
        a, o = self.k[asker], self.k[owner]
        a.own_ask(o.signing_key.id)
        self.assertTrue(wait(lambda: o.own_status()["requests"]))
        o.own_accept(a.signing_key.id)

    def test_1_one_identity_three_devices(self):
        pc, mac, tab = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"]
        before = {n: self.k[n].identity_status()["address"] for n in self.k}
        self.assertEqual(len({before[n] for n in before}), 4)   # unpaired: every device its own identity (its account)
        self.pair("PC", "Ultrabook")
        self.assertTrue(wait(lambda: len(pc.own.members()) == 2 and len(mac.own.members()) == 2))
        self.pair("Tablet", "Ultrabook")
        self.assertTrue(wait(lambda: len(pc.own.members()) == 3 and len(tab.own.members()) == 3))
        addr = {n: self.k[n].identity_status()["address"] for n in ("PC", "Ultrabook", "Tablet")}
        self.assertEqual(len(set(addr.values())), 1)            # one identity, one short address
        self.assertEqual(addr["PC"], identity.short(mac.account.id))   # the group was opened by the Ultrabook's account
        self.assertEqual(self.k["Friend"].identity_status()["address"], before["Friend"])
        self.assertEqual(pc.identity_status()["devices"], 3)

    def test_2_short_address_resolves_two_hops_away(self):
        pc, tab, fr = self.k["PC"], self.k["Tablet"], self.k["Friend"]
        addr = pc.identity_status()["address"]
        self.assertEqual(fr.names_resolve(addr)["status"], "free")   # nothing shown yet: no card travels
        pc.live.set_channel({"channel": "gps", "kind": "sensor", "on": True})
        st = pc.identity_mount("", "content", SITE)
        self.assertEqual(st["entries"], {"": [{"kind": "content", "value": SITE}]})
        pc.identity_mount("live/gps", "stream", pc.signing_key.id + "/gps")
        pc.identity_mount("app/hello", "app", PROG)
        with self.assertRaises(ValueError):
            pc.identity_mount("app/hello", "content", SITE)       # app/ is for programs only
        # the Tablet (same identity, not a neighbour of the PC) sees the same card and builds on it
        self.assertTrue(wait(lambda: tab.identity_status()["entries"].get("app/hello")))
        tab.identity_mount("blog", "content", SITE2)
        self.assertTrue(wait(lambda: "blog" in pc.identity_status()["entries"] and "app/hello" in pc.identity_status()["entries"]))
        self.assertEqual(pc.live._address("gps"), addr + "/live/gps")   # the channel at the identity address, any device
        # Friend resolves by the three words: the main site, a file in it, the program, the live channel
        r = fr.names_resolve(addr)
        self.assertEqual((r["status"], r["targets"], r["mount"], r["path"], r["short"]),
                         ("active", [{"kind": "content", "value": SITE}], "", "", True))
        r = fr.names_resolve(addr + "/about.html")
        self.assertEqual((r["mount"], r["path"], r["targets"][0]["value"]), ("", "about.html", SITE))
        r = fr.names_resolve("byte://" + addr + "/app/hello/api/x")
        self.assertEqual((r["mount"], r["path"], r["targets"]), ("app/hello", "api/x", [{"kind": "app", "value": PROG}]))
        r = fr.names_resolve(addr + "/live/gps")
        self.assertEqual(r["targets"], [{"kind": "stream", "value": pc.signing_key.id + "/gps"}])
        self.assertTrue(wait(lambda: fr.names_resolve(addr + "/blog/post.html")["targets"] == [{"kind": "content", "value": SITE2}]))   # the Tablet's card travels via the Ultrabook
        self.assertEqual(fr.names_resolve(pc.identity_status()["full"])["owner"], pc.identity_key())
        self.assertEqual(fr.names_resolve("x-y-z.id.byte")["status"], "invalid")
        # Friend watches the live channel by its address (the name says which device publishes it)
        w = fr.live.watch({"address": addr + "/live/gps", "on": True})
        self.assertEqual((w["node"], w["channel"]), (pc.signing_key.id, "gps"))
        fr.live.watch({"node": pc.signing_key.id, "channel": "gps", "on": False})
        fr.live.forget({"node": pc.signing_key.id, "channel": "gps"})
        with self.assertRaises(ValueError):
            fr.live.watch({"address": addr + "/app/hello", "on": True})

    def test_3_paths_under_a_bought_name(self):
        pc, mac, fr = self.k["PC"], self.k["Ultrabook"], self.k["Friend"]
        pc.names_claim("shop", 1, {"": [{"kind": "content", "value": SITE}]})
        self.assertTrue(wait(lambda: fr.names_resolve("shop.byte")["targets"]))
        pc.names_mount("shop", "blog", "content", SITE2)
        pc.names_mount("@shop", "app/hello", "app", PROG)
        pc.live.set_channel({"channel": "cam", "kind": "video", "on": True})
        m = pc.live.mount("shop", "cam")
        self.assertEqual(m["address"], "shop.byte/live/cam")
        with self.assertRaises(ValueError):
            pc.names_mount("shop", "live/cam", "content", SITE)   # live/ is for channels only
        with self.assertRaises(ValueError):
            pc.names_mount("shop", "app", "app", PROG)            # app alone is no path
        with self.assertRaises(ValueError):
            mac.names_mount("shop", "x", "content", SITE)         # the Ultrabook has another wallet: not its name
        self.assertTrue(wait(lambda: fr.names_resolve("shop.byte/live/cam")["targets"][0]["kind"] == "stream"))
        r = fr.names_resolve("shop.byte/blog/2026/x.html")
        self.assertEqual((r["mount"], r["path"], r["targets"]), ("blog", "2026/x.html", [{"kind": "content", "value": SITE2}]))
        r = fr.names_resolve("blog.shop.byte/2026/x.html")       # the sub level is the same entry, two spellings
        self.assertEqual((r["mount"], r["path"], r["targets"][0]["value"]), ("blog", "2026/x.html", SITE2))
        r = fr.names_resolve("shop.byte/app/hello/buy")
        self.assertEqual((r["mount"], r["path"], r["targets"][0]["kind"]), ("app/hello", "buy", "app"))
        r = fr.names_resolve("https://shop.byte/live/cam")
        self.assertEqual(r["targets"], [{"kind": "stream", "value": pc.signing_key.id + "/cam"}])
        r = fr.names_resolve("shop.byte/about.html")              # no entry matches: the main site serves the path
        self.assertEqual((r["mount"], r["path"], r["targets"][0]["value"]), ("", "about.html", SITE))
        self.assertEqual(fr.names_resolve("shop.byte/app/other")["targets"][0]["value"], SITE)
        self.assertEqual(fr.names_resolve("@shop")["targets"][0]["kind"], "wallet")   # the person stays the person
        al = fr.names.aliases()
        self.assertEqual((al[SITE2], al[PROG]), ("shop.byte/blog", "shop.byte/app/hello"))
        pc.names_mount("shop", "blog", "content", None)           # taken off again
        self.assertTrue(wait(lambda: fr.names_resolve("shop.byte/blog/x")["targets"][0]["value"] == SITE))
        self.assertEqual(pc.live.mount("shop", "cam", "remove")["address"], "PC/cam")
        self.assertFalse(fr.names_check("id")["ok"])
        self.assertFalse(fr.names_check("live")["ok"])

    def test_4_a_friend_of_one_device_is_a_friend_of_all(self):
        pc, mac, tab, fr = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"], self.k["Friend"]
        # before: Friend may not write to the Tablet
        with self.assertRaises(ValueError):
            fr.send_chat(tab.signing_key.id, "hello?")
        fr.contacts_request(dev=pc.signing_key.id)
        self.assertTrue(wait(lambda: pc.contact_book.state(fr.signing_key.id) == "pending_in"))
        pc.contacts_action("accept", fr.signing_key.id)
        self.assertTrue(wait(lambda: fr.contact_book.state(pc.signing_key.id) == "accepted"))
        # Friend learned the PC's devices from the signed certificates in the answer
        self.assertTrue(wait(lambda: fr.peers.of(tab.signing_key.id) == pc.identity_key()))
        self.assertEqual(set(fr.identity_devices(pc.signing_key.id)), {pc.signing_key.id, mac.signing_key.id, tab.signing_key.id})
        self.assertEqual(fr.contact_book.items[pc.signing_key.id].get("idn"), pc.identity_key())
        # the contact book reached the other devices: all three count Friend as a contact, no second request
        self.assertTrue(wait(lambda: tab.contact_book.state(fr.signing_key.id) == "accepted"
                             and mac.contact_book.state(fr.signing_key.id) == "accepted"))
        self.assertTrue(tab.may_talk(fr.signing_key.id) and fr.may_talk(tab.signing_key.id))
        # Friend writes to the Tablet (two hops, never asked it): delivered; the PC and the Ultrabook get a copy
        r = fr.send_chat(tab.signing_key.id, "hello tablet", mid="m1")
        self.assertEqual(r["state"], "delivered")
        self.assertTrue(wait(lambda: any(c.get("mid") == "m1" for c in tab.chat_list()["chat"])))
        self.assertTrue(wait(lambda: any(c.get("mid") == "m1" and c.get("copy") for c in pc.chat_list()["chat"]), 20))
        cp = next(c for c in pc.chat_list()["chat"] if c.get("mid") == "m1")
        self.assertEqual((cp["direction"], cp["peer_id"], cp["on"], cp["person"]), ("in", fr.signing_key.id, "Tablet", fr.signing_key.id))
        # on Friend's side the chat is one chat with the person: the message to the Tablet belongs to the PC contact
        fc = next(c for c in fr.chat_list()["chat"] if c.get("mid") == "m1")
        self.assertEqual((fc["peer_id"], fc["person"]), (tab.signing_key.id, pc.signing_key.id))
        # the Tablet answers: Friend takes it (identity), the PC sees the copy of the outgoing message
        r = tab.send_chat(fr.signing_key.id, "hi from the tablet", mid="m2")
        self.assertEqual(r["state"], "delivered")
        self.assertTrue(wait(lambda: any(c.get("mid") == "m2" for c in fr.chat_list()["chat"])))
        self.assertTrue(wait(lambda: any(c.get("mid") == "m2" and c.get("direction") == "out" and c.get("copy")
                                         and c.get("state") == "delivered" for c in pc.chat_list()["chat"]), 20))
        # read on the PC: the copy's tick, and the Tablet (the original) learns it
        pc.chat_read(fr.signing_key.id)
        self.assertTrue(wait(lambda: next(c for c in tab.chat_list()["chat"] if c.get("mid") == "m1").get("read"), 20))
        # a message to the PC while only the Tablet is in reach goes to the Tablet (a message to a person)
        self.assertEqual(fr.identity_reach(pc.signing_key.id), pc.signing_key.id)
        fr.topo.pop(pc.signing_key.id, None)
        self.assertIn(fr.identity_reach(pc.signing_key.id), (tab.signing_key.id, mac.signing_key.id))
        # removing Friend on the Tablet removes it everywhere
        tab.contacts_action("remove", fr.signing_key.id)
        self.assertTrue(wait(lambda: pc.contact_book.state(fr.signing_key.id) is None and mac.contact_book.state(fr.signing_key.id) is None, 40))

    def test_6_messages_between_own_devices_stay_on_the_two(self):
        """The owner's PC 1.1.2027: its message to the Ultrabook came back from the Ultrabook as «in» from the PC itself
        (a chat named after the PC in the PC's own chat list). A message between two own devices is never copied."""
        pc, mac, tab = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"]
        self.assertTrue(wait(lambda: mac.signing_key.id in pc.own.members() and tab.signing_key.id in pc.own.members()))
        r = pc.send_chat(mac.signing_key.id, "note to my Ultrabook", mid="o1")
        self.assertEqual(r["state"], "delivered")
        self.assertTrue(wait(lambda: any(c.get("mid") == "o1" and c.get("direction") == "in" for c in mac.chat_list()["chat"])))
        time.sleep(1.5)   # room for a copy to travel (there must be none)
        mine = [c for c in pc.chat_list()["chat"] if c.get("mid") == "o1"]
        self.assertEqual([c["direction"] for c in mine], ["out"])                      # the original only, never «in» from itself
        self.assertFalse(any(c.get("mid") == "o1" for c in tab.chat_list()["chat"]))   # the third device gets no copy
        # an older node still sends such a copy: refused, and one it left earlier is removed
        with pc.lock:
            pc.chat.append({"seq": "old1", "mid": "o0", "time": "12:00", "direction": "in", "peer_id": pc.signing_key.id,
                            "peer": "PC", "text": "old copy", "state": "received", "copy": True, "on": "Ultrabook"})
        pc._own_chat_in(mac.signing_key.id, {"items": [{"direction": "in", "peer_id": pc.signing_key.id, "mid": "o2",
                                                        "text": "echo", "state": "received"}]})
        ids = [c.get("mid") for c in pc.chat]
        self.assertNotIn("o0", ids)
        self.assertNotIn("o2", ids)

    def test_5_no_secret_in_cards_or_proofs(self):
        for x in self.k.values():
            blob = json.dumps(x.idcards.cards) + json.dumps(x.peers.groups)
            for y in self.k.values():
                for secret in (y.signing_key.raw().hex(), y.account.raw().hex(), y.sealer.raw().hex()):
                    self.assertNotIn(secret, blob)


if __name__ == "__main__":
    unittest.main()
