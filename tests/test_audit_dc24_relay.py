"""Audit of the relay / onion / invoice / payment / update / offer paths (task dc24, 25.12.2026). One class per finding:

 1. UnpaidInvoice      a neighbour that ignores invoices is relayed only INVOICE_WAIT_S long, then «unpaid invoice»
 2. DestinationPrice   a hosted destination compares the promise with its own price (not only the exit)
 3. AccountProof       the account an offer names counts as a chip relay place only with the account's signature
 4. SeedNoRelays       a free `upd_get` never makes this node fetch a release over PAID relays for a stranger
 5. BadSource          a source whose pieces broke the whole file rests long; direct links first next time
 6. TickCircuits       circuits are popped under the node lock (the tick iterates them under it)
 7. OfferSize          offers above 64 kB and over-long list fields are neither kept nor passed on
 8. Queries            vote_ask forwards only up to 64 kB; 2001 query ids no longer stop every query
 9. WebgateForwarded   X-Forwarded-For is not trusted unless `trust_proxy`
10. RelaySendFails     a send to the next hop that fails undoes the booking and tells the sender
11. PayUndelivered     a payment whose onion cannot be delivered is booked as an offline payment, never an `error`
12. Redelivery         a receipt delivered twice is told and counted once
13. InvoiceReference   the debtor pays only the creditor's own account and a relaying reference
14. Measurements       the measurements list is bounded
15. Journal            an own payment is fsync'd into the journal

python -X utf8 -m unittest tests.test_audit_dc24_relay -v
"""
import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import balance, internet_exit, lottery, pricing, privacy, reward, route_selection, transfer, units, update  # noqa: E402
from mesh import node as nodemod  # noqa: E402
from mesh.balance import create_genesis, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey, sym_decrypt  # noqa: E402
from mesh.node import Node, offer_shape_ok  # noqa: E402
from mesh.webgate import WebGate, web_server  # noqa: E402
from test_net_security import FakeLink, relay_onion, signed_offer  # noqa: E402

PORTS = iter(range(19100, 19180))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wifi(port):
    return {"host": "127.0.0.1", "port": port, "kind": "wifi"}


def config(folder, name, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "dc" * 32, "token": "t", "pause_relay": False,
         "markup": 0, "app_port": next(PORTS), "settings": {"profile": "cheapest"}, "contacts_only": False,
         "privacy": {"relays": 0}, "exit": {"active": False, "free": False, "markup": 1},
         "nearby": {"allowed": [], "on": False}, "lab_loopback": True}
    c.update(kw)
    os.makedirs(c["data_dir"], exist_ok=True)
    with open(os.path.join(c["data_dir"], "hotspot.json"), "w", encoding="utf-8") as f:   # never touch the PC hotspot
        json.dump({"enabled": False, "share": False}, f)
    p = os.path.join(folder, name + ".json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(c, f)
    return p


def node(folder, name, **kw):
    return Node(config(folder, name, **kw))


def wait(f, s=30):
    end = time.time() + s
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(0.1)
    return f()


def stop(nodes):
    for x in nodes:
        x.running = False
        for l in list(x.links.values()):
            l.close()
    time.sleep(0.3)


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-dc24-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)


# ---------- 1 ----------
class UnpaidInvoice(unittest.TestCase):
    """A -wifi- R -wifi- T, R at 1:1. A ignores every invoice: the first onions are relayed, after INVOICE_WAIT_S the next
    one is refused with «unpaid invoice»; as soon as A pays, it is served again."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-dc24-unpaid-")
        pr, pt = free_port(), free_port()
        cls.k = {"A": node(o, "A", connect=[wifi(pr)]), "R": node(o, "R", listen=[wifi(pr), wifi(pt)]),
                 "T": node(o, "T", connect=[wifi(pt)])}
        # test money in the unit of the process (the bundled block counts in eight decimals since 0.128, task fed9)
        tags = f" | {units.TAG} | {units.SUPPLY_TAG}" if units.DECIMALS == units.DECIMALS_NEW else ""   # the unit the process runs in (the bundled block), no flip
        g = create_genesis("BYTE-dc24-unpaid" + tags,
                           [[x.account.id, 10 ** 9 * units.UNITS_PER_BYTE] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            x.online = True
            x.start()
        a, t = cls.k["A"], cls.k["T"]
        assert wait(lambda: t.signing_key.id in a.topo and len(route_selection.edges(a.topo)) >= 4), "mesh did not come up"

    @classmethod
    def tearDownClass(cls):
        stop(cls.k.values())
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_ignored_invoices_stop_the_relaying_until_paid(self):
        a, r, t = self.k["A"], self.k["R"], self.k["T"]
        hops = [r.signing_key.id, t.signing_key.id]

        def ask():
            return a.request(hops, 0, {"kind": "pay_status", "id": "x"}, 2000, time_limit=20)
        old = nodemod.INVOICE_WAIT_S, nodemod.REINVOICE_S
        nodemod.INVOICE_WAIT_S, nodemod.REINVOICE_S = 1, 0.3
        a._invoice = lambda l, h: None   # A ignores every invoice
        try:
            head, _, st = ask()
            self.assertTrue(head.get("ok"), head)
            self.assertGreater(st["cost"], 0)
            self.assertTrue(wait(lambda: r.unpaid_since.get(a.signing_key.id), 10), "R noted the unpaid debt")
            self.assertTrue(ask()[0].get("ok"), "inside the wait A is still served")
            time.sleep(1.5)
            with self.assertRaises(ValueError) as cm:
                ask()
            self.assertIn("unpaid invoice", str(cm.exception))
            owed = r.receivable[a.signing_key.id]
            self.assertGreater(owed, 0)
            with self.assertRaises(ValueError):   # still refused, the debt did not grow
                ask()
            self.assertEqual(r.receivable[a.signing_key.id], owed)
            # A pays again: the refusal re-sends the invoice, A answers it, R serves A at once
            del a._invoice
            time.sleep(0.5)
            try:
                ask()
            except ValueError:
                pass
            self.assertTrue(wait(lambda: a.signing_key.id not in r.unpaid_since, 15), "A paid, the note is gone")
            self.assertLess(r.receivable[a.signing_key.id], 100)
            self.assertTrue(ask()[0].get("ok"), "served again")
        finally:
            nodemod.INVOICE_WAIT_S, nodemod.REINVOICE_S = old
            a.__dict__.pop("_invoice", None)


# ---------- 2 ----------
class DestinationPrice(Base):
    def setUp(self):
        super().setUp()
        site = os.path.join(self.folder, "site")
        os.makedirs(site)
        with open(os.path.join(site, "index.html"), "w", encoding="utf-8") as f:
            f.write("<html><head><title>Shop</title></head><body><h1>Shop</h1><p>tomatoes and compost for everybody</p></body></html>")
        self.n = node(self.folder, "H", services=[{"name": "shop", "title": "Shop", "folder": site, "price": 100}],
                      host={"markup": 0, "free": False}, exit={"active": True, "free": False, "markup": 1})
        self.l = FakeLink(SigningKey().id, "S")
        self.n.links[self.l.id] = self.l

    def ask(self, req, z, max_reply=65536):
        key = os.urandom(32)
        self.l.sent.clear()
        s = {"type": "dest", "promised": z, "bytes": 10, "reply_key": key.hex(), "request": req, "max_reply": max_reply}
        self.n._destination(self.l, {"type": "data", "rid": "d1", "promised": z, "bytes": 10}, s, b"", z, 10)
        parts = sorted((h["nr"], raw) for h, raw in self.l.sent if h.get("type") == "reply")
        return internet_exit.read_reply(b"".join(sym_decrypt(key, nr, c, b"BYTE-reply") for nr, c in parts))[0]

    def test_a_promise_below_the_price_gets_nothing(self):
        head = self.ask({"kind": "page", "service": "shop", "form": "card"}, 0)
        self.assertFalse(head.get("ok"))
        self.assertEqual(head["text"], "Promise below my price")
        self.assertEqual(self.n.receivable.get(self.l.id, 0), 0, "nothing earned, nothing owed")
        self.assertEqual(self.n.counters["pages_served"], 0)
        head = self.ask({"kind": "site", "sid": "abc", "path": ""}, 50)        # host rate 1:1 = 100
        self.assertEqual(head["text"], "Promise below my price")
        head = self.ask({"kind": "web", "url": "http://example.org/", "form": "size"}, 100)   # exit 1:1 + 1 % = 101
        self.assertEqual(head["text"], "Promise below my exit price")

    def test_the_honest_promise_is_served(self):
        head = self.ask({"kind": "page", "service": "shop", "form": "card"}, 100)
        self.assertTrue(head.get("ok"), head)
        self.assertIn("card", head)
        self.assertGreater(self.n.receivable.get(self.l.id, 0), 0)
        self.assertEqual(self.n._dest_want({"kind": "payment"}, "payment"), 0)   # payments, messages, pieces: free
        self.assertEqual(self.n._dest_want({"kind": "update"}, "update"), 0)


# ---------- 3 ----------
class AccountProof(Base):
    def test_a_claimed_chip_account_without_proof_is_no_relay_candidate(self):
        kh, ah = SigningKey(), SigningKey()     # honest node H with its account on a lab chip place
        kx, ky = SigningKey(), SigningKey()     # X names H's account without proof, Y with a wrong proof
        n = node(self.folder, "N", lab_places={ah.id: "L:H"})
        n.set_genesis(create_genesis("BYTE-dc24-proof", [[n.account.id, 1000]]))
        me = n.signing_key.id
        link = lambda to: {"to": to, "kind": "wifi", "kbit": 50000, "rtt_ms": 5}   # noqa: E731
        ids = [kh.id, kx.id, ky.id]
        offers = [
            signed_offer(kh, [link(me)] + [link(i) for i in ids if i != kh.id], name="H", account=ah.id,
                         account_sig=ah.sign(nodemod.ACCOUNT_PROOF_TEXT + kh.id.encode())),
            signed_offer(kx, [link(me)] + [link(i) for i in ids if i != kx.id], name="X", account=ah.id),
            signed_offer(ky, [link(me)] + [link(i) for i in ids if i != ky.id], name="Y", account=ah.id,
                         account_sig=ah.sign(nodemod.ACCOUNT_PROOF_TEXT + kh.id.encode())),   # H's proof, not Y's
        ]
        src = FakeLink(SigningKey().id, "src")
        n._take_offers(src, offers)
        self.assertEqual(set(n.topo) - {me}, set(ids), "every offer is kept and passed on as signed")
        self.assertEqual(n.account_unproven, {kx.id, ky.id})
        m = n._route_map()
        self.assertEqual(m[kh.id]["account"], ah.id)
        self.assertIsNone(m[kx.id]["account"])
        self.assertIsNone(m[ky.id]["account"])
        c = privacy.candidates(m, me, None, privacy.clean({}), place_of=n._relay_place_of())
        self.assertIn(kh.id, c)
        self.assertEqual(c[kh.id]["place"], "L:H")
        # since 0.127 (task fed9) a chipless device is drawn too, as ITSELF: the claimed account gives it no chip place
        self.assertEqual(c[kx.id]["place"], kx.id)
        self.assertEqual(c[ky.id]["place"], ky.id)
        old = privacy.CHIP_RELAYS_ONLY
        privacy.CHIP_RELAYS_ONLY = True
        try:   # the chain of chips (22.12.-25.12.): the unproven claim is no candidate at all
            c = privacy.candidates(m, me, None, privacy.clean({}), place_of=n._relay_place_of())
            self.assertNotIn(kx.id, c)
            self.assertNotIn(ky.id, c)
        finally:
            privacy.CHIP_RELAYS_ONLY = old
        # the own offer carries the proof and checks; the shape check knows the field
        own = n.offer()
        self.assertTrue(Node.account_proven(own))
        self.assertFalse(Node.account_proven(dict(own, id=kx.id)))
        self.assertFalse(offer_shape_ok(dict(own, account_sig=5)))
        self.assertTrue(offer_shape_ok(signed_offer(kh, [], account=ah.id)), "an older offer without the field is still taken")
        self.assertFalse(Node.account_proven(signed_offer(kh, [], account=ah.id)), "but its account counts for nothing")


# ---------- 4 ----------
RELEASE = SigningKey()


class SeedNoRelays(Base):
    def test_a_file_for_others_is_never_fetched_over_paid_relays(self):
        n = node(self.folder, "N", update_pub=RELEASE.id, update_start={RELEASE.id: "release"}, update_platform="windows",
                 update_part_wait_s=1, update_over_relays=True)
        files = {"linux": {"url": "byte-linux-2.zip", "sha256": "ab" * 32, "size": 3000}}
        m = update.sign_manifest(RELEASE, 7, 1, 1, 2, files=files)
        self.assertTrue(n.updates.offer(m))
        b = n.updates.body
        self.assertTrue(b and n.updates.entry("linux"), "the release names a linux file this node does not hold")
        # a route to a holder over a relay: N -link- Relay -- Holder
        kr, kh = SigningKey(), SigningKey()
        rl = FakeLink(kr.id, "Relay")
        n.links[rl.id] = rl
        me = n.signing_key.id
        link = lambda to: {"to": to, "kind": "wifi", "kbit": 50000, "rtt_ms": 5}   # noqa: E731
        n._take_offers(rl, [signed_offer(kr, [link(me), link(kh.id)], name="Relay", account=SigningKey().id),
                            signed_offer(kh, [link(kr.id)], name="Holder", account=SigningKey().id)])
        self.assertEqual(n._upd_relay_sources(), [("relay", kh.id)], "over relays the holder would be a source")
        n._upd_sources = lambda: []   # no neighbour holds the file (the Relay link is only a way, not a holder)
        calls = []

        def never(*a, **k):
            calls.append(a)
            raise AssertionError("a paid request for a stranger's file")
        n.request = never
        asker = FakeLink(SigningKey().id, "Asker")
        n._upd_get(asker, {"s": b["serial"], "p": "linux", "o": 0, "v": b["id"]})
        self.assertEqual([h["n"] for h, _ in asker.sent if h.get("type") == "upd_part"], [0], "the asker hears: not here")
        self.assertTrue(wait(lambda: "linux" not in n._seed_busy, 30), "the seeding attempt ended")
        self.assertEqual(calls, [], "no onion over paid relays for a file this node only hands on")
        self.assertFalse(any(e["type"] == "error" and "update" in e["text"] for e in n.events), n.events[-3:])


# ---------- 5 ----------
class BadSource(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="byte-dc24-src-")
        self.data = os.urandom(10 * 1000 + 7)
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.final = os.path.join(self.d, "in", "file.bin")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def piece(self, i, data):
        raw = data[i * 1000:(i + 1) * 1000]
        return raw, hashlib.sha256(raw).hexdigest()

    def test_sources_of_a_broken_whole_rest_long_and_direct_links_come_first(self):
        bad = bytearray(self.data)
        bad[5500] ^= 1   # one bit in piece 5: the piece hash the bad source sends fits its own piece
        pf = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        src = transfer.Sources()

        def fetch(k, i):
            if k == ("relay", "b"):
                return self.piece(i, bytes(bad))
            if i < 5:
                return self.piece(i, self.data)
            return None   # a has only the first half
        self.assertTrue(transfer.pull(pf, src, lambda: ["a", ("relay", "b")], fetch))
        self.assertEqual(pf.by[0], "a")
        self.assertEqual(pf.by[9], ("relay", "b"))
        self.assertIsNone(pf.finish(src), "the whole file does not match the trusted hash")
        self.assertFalse(os.path.exists(pf.part))
        self.assertEqual(src.order(["a", ("relay", "b"), "c"]), ["c"], "every involved source rests, a fresh link is first")
        self.assertGreater(src.rest_left(["a", ("relay", "b")]), transfer.BAD_SOURCE_REST_S - 60)
        # the list of who delivered what survives a restart (part + list kept)
        pf2 = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        self.assertTrue(pf2.put(0, *self.piece(0, self.data), source=("relay", "z")))
        pf2.save()
        pf3 = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        self.assertEqual(pf3.by, {0: ("relay", "z")})
        s2 = transfer.Sources()
        s2.fail("x", rest=1000)
        self.assertGreater(s2.rest_left(["x"]), 900)
        s2.fail("y")
        self.assertLess(s2.rest_left(["y"]), 5)


# ---------- 6 ----------
class TickCircuits(Base):
    def test_pops_beside_the_tick_do_not_break_its_loop(self):
        n = node(self.folder, "R")
        back = FakeLink(SigningKey().id, "S")
        nxt = FakeLink(SigningKey().id, "T")
        n.links[back.id], n.links[nxt.id] = back, nxt
        N = 3000
        for i in range(N):
            n.circuits[(nxt.id, f"r{i}")] = {"back": back.id, "rid": f"b{i}", "t": time.time() - (700 if i % 2 else 0),
                                             "z": 1, "rp": 0, "bytes": 1, "reply": 0, "max": 10, "cap": 10 ** 6}
        errors = []

        def popper():
            for i in range(N):
                try:
                    if i % 3:
                        n._error_back(nxt, {"rid": f"r{i}", "text": "gone"})
                    else:
                        n._reply(nxt, {"rid": f"r{i}", "nr": 0, "end": True}, b"x")
                except Exception as e:   # noqa: BLE001
                    errors.append(e)

        def ticker():   # the tick's loop over old return paths, as in Node._tick
            try:
                while len(n.circuits) > 0:
                    t_now = time.time()
                    with n.lock:
                        for k in [k for k, w in n.circuits.items() if t_now - w["t"] > 600]:
                            del n.circuits[k]
            except Exception as e:   # noqa: BLE001
                errors.append(e)
        th = [threading.Thread(target=popper), threading.Thread(target=ticker)]
        for x in th:
            x.start()
        for x in th:
            x.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(n.circuits, {})


# ---------- 7 ----------
class OfferSize(Base):
    def test_big_offers_and_long_lists_are_not_taken(self):
        k = SigningKey()
        self.assertTrue(offer_shape_ok(signed_offer(k, [], services=[{"name": f"s{i}", "price": 0} for i in range(200)])))
        self.assertFalse(offer_shape_ok(signed_offer(k, [], services=[{"name": f"s{i}", "price": 0} for i in range(201)])))
        self.assertFalse(offer_shape_ok(signed_offer(k, [], popular=["x"] * 201)))
        self.assertFalse(offer_shape_ok(signed_offer(k, [], members=[{}] * 201)))
        self.assertFalse(offer_shape_ok(signed_offer(k, [], live=[{}] * 201)))
        self.assertFalse(offer_shape_ok(signed_offer(k, [], way_prices={f"w{i}": 100 for i in range(51)})))
        self.assertTrue(offer_shape_ok(signed_offer(k, [], way_prices={f"w{i}": 100 for i in range(50)})))
        n = node(self.folder, "N")
        src = FakeLink(SigningKey().id, "src")
        big = signed_offer(k, [], name="x" * 70000)             # a valid shape, 70 kB signed
        n._take_offers(src, [big])
        self.assertNotIn(k.id, n.topo)
        self.assertEqual(src.sent, [], "nothing passed on")
        n._take_offers(src, [signed_offer(k, [], name="small", seq=2)])
        self.assertIn(k.id, n.topo)


# ---------- 8 ----------
class Queries(Base):
    def setUp(self):
        super().setUp()
        self.n = node(self.folder, "N")
        self.l1, self.l2 = FakeLink(SigningKey().id, "L1"), FakeLink(SigningKey().id, "L2")
        self.n.links[self.l1.id], self.n.links[self.l2.id] = self.l1, self.l2

    def forwarded(self, link, type_, rid):
        return any(h.get("type") == type_ and h.get("rid") == rid for h, _ in link.sent)

    def test_a_flood_of_query_ids_no_longer_stops_real_queries(self):
        for i in range(2001):
            self.n._addr_query(self.l1, {"rid": f"q{i}", "idx": [1, 2, 3], "ttl": 1})
            self.n._names_query(self.l1, {"rid": f"n{i}", "name": "hanspeter", "ttl": 1})
        self.assertLessEqual(len(self.n.addr_seen), nodemod.QUERY_SEEN_MAX)
        self.assertLessEqual(len(self.n.name_seen), nodemod.QUERY_SEEN_MAX)
        self.n._addr_query(self.l2, {"rid": "real", "idx": [1, 2, 3], "ttl": 2})
        self.assertTrue(self.forwarded(self.l1, "addr_query", "real"), "the real query still travels")
        self.n._names_query(self.l2, {"rid": "realn", "name": "hanspeter", "ttl": 2})
        self.assertTrue(self.forwarded(self.l1, "names_query", "realn"))
        self.assertNotIn("q0", self.n.addr_seen, "the oldest made room")
        self.assertIn("real", self.n.addr_seen)

    def test_vote_ask_forwards_small_payloads_only(self):
        self.n._vote_ask(self.l1, {"qid": "big", "ttl": 3, "body": {"x": "a" * 70000}})
        self.assertFalse(any(h.get("type") == "vote_ask" for h, _ in self.l2.sent))
        self.n._vote_ask(self.l1, {"qid": "small", "ttl": 3, "body": {"x": "a"}})
        self.assertTrue(any(h.get("type") == "vote_ask" and h["qid"] == "small" and h["ttl"] == 2 for h, _ in self.l2.sent))


# ---------- 9 ----------
class WebgateForwarded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-dc24-web-")
        cls.web_port = free_port()
        cls.gw = WebGate(config(o, "Gateway", web_port=cls.web_port, welcome=500, privacy={"online_min": 0, "relays": 0}))
        g = create_genesis("BYTE-dc24-web", [[cls.gw.account.id, 1_000_000]])
        cls.gw.set_genesis(g)
        cls.gw.online = True
        cls.gw.start()
        cls.srv = web_server(cls.gw)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        stop([cls.gw])
        shutil.rmtree(cls.folder, ignore_errors=True)

    def hello(self, xff):
        k = SigningKey()
        body = json.dumps({"name": "Guest", "t": int(time.time() * 1000), "n": os.urandom(6).hex()}).encode()
        rq = urllib.request.Request(f"http://127.0.0.1:{self.web_port}/api/hello", data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Byte-Id": k.id, "X-Forwarded-For": xff,
            "X-Byte-Sig": k.sign(b"BYTE-web|/api/hello|" + body)})
        try:
            with urllib.request.urlopen(rq, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            return json.loads(e.read())

    def test_made_up_forwarded_headers_take_no_extra_gifts(self):
        gifts = sum(1 for i in range(4) if self.hello(f"10.0.0.{i}").get("balance") == 50000)
        self.assertEqual(gifts, 3, "the welcome gift counts per real address (WELCOME_PER_IP_DAY)")
        self.gw.cfg["trust_proxy"] = True   # behind a proxy the owner trusts, the header is the client
        try:
            self.assertEqual(self.hello("10.0.0.9").get("balance"), 50000)
        finally:
            self.gw.cfg.pop("trust_proxy", None)


# ---------- 10 ----------
class RelaySendFails(Base):
    def test_a_failed_send_to_the_next_hop_undoes_the_booking_and_tells_the_sender(self):
        r = node(self.folder, "R")
        s, t = FakeLink(SigningKey().id, "S"), FakeLink(SigningKey().id, "T")

        def broken(header, raw=b"", wait=True):
            raise OSError("link closed")
        t.send = broken
        r.links[s.id], r.links[t.id] = s, t
        inner = os.urandom(3000)
        b = 0
        while True:
            raw = relay_onion(r, t.id, "n1", pricing.RATE_BASE, 0, b, inner, 1000)   # 1:1 in the unit of the bundled block (task fed9)
            if len(raw) == b:
                break
            b = len(raw)
        r._data(s, {"type": "data", "rid": "r1", "promised": pricing.RATE_BASE, "bytes": b}, raw)
        errs = [h["text"] for h, _ in s.sent if h.get("type") == "error"]
        self.assertEqual(len(errs), 1, s.sent)
        self.assertIn("next hop not reachable", errs[0])
        self.assertEqual(r.receivable.get(s.id, 0), 0, "nothing owed for an onion that never left")
        self.assertEqual(r.payable.get(t.id, 0), 0)
        self.assertEqual(r.onward.get(t.id, 0), 0)
        self.assertNotIn((t.id, "n1"), r.circuits)


# ---------- 11 ----------
class PayUndelivered(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp(prefix="byte-dc24-pay-")
        port = free_port()
        cls.p, cls.a = node(o, "P", connect=[wifi(port)]), node(o, "A", listen=[wifi(port)])
        g = create_genesis("BYTE-dc24-pay", [[cls.p.account.id, 100000], [cls.a.account.id, 100000]])
        for x in (cls.p, cls.a):
            x.set_genesis(g)
            x.online = True
            x.start()
        assert wait(lambda: cls.a.signing_key.id in cls.p.topo and cls.p.topo[cls.a.signing_key.id].get("account"), 30)

    @classmethod
    def tearDownClass(cls):
        stop([cls.p, cls.a])
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_an_undelivered_payment_is_booked_once_and_never_an_error(self):
        p, a = self.p, self.a

        def lost(*args, **kw):
            raise TimeoutError("no reply")
        p.request = lost
        try:
            r = p.pay(a.signing_key.id, 30000, ref="order:7")
        finally:
            del p.request
        self.assertNotIn("error", r)
        self.assertEqual(r["head"], {"accepted": False, "reason": "unsent", "text": "not delivered: no reply"})
        self.assertEqual(r["stat"]["state"], balance.OFFLINE)
        self.assertEqual(r["stat"]["cost"], 0)
        rid = r["stat"]["rid"]
        self.assertEqual(p.pay_out[rid]["ref"], "order:7")
        self.assertEqual(p.pay_out[rid]["state"], balance.OFFLINE)
        self.assertTrue(p.pay_out[rid].get("unsent"))
        self.assertTrue(any(e["type"] == "sent" and e.get("rid") == rid and e.get("state") == balance.OFFLINE for e in p.events))
        self.assertEqual(p.ledger.available(), 70000, "debited once")
        self.assertEqual(p.counters["payments_out"], 30000)
        r2 = p.pay(a.signing_key.id, 30000, ref="order:7")   # the app asks again (it saw no answer): no second payment
        self.assertTrue(r2["stat"]["repeat"])
        self.assertEqual(r2["stat"]["rid"], rid)
        self.assertEqual(p.ledger.available(), 70000)
        # the receipt spreads by gossip all the same: the recipient gets the money
        self.assertTrue(wait(lambda: a.ledger.balance() == 130000, 20), a.ledger.balance())


# ---------- 12 ----------
class Redelivery(Base):
    def test_a_receipt_delivered_twice_is_told_and_counted_once(self):
        payer = SigningKey()
        n = node(self.folder, "N")
        g = create_genesis("BYTE-dc24-twice", [[payer.id, 100000], [n.account.id, 0]])
        n.set_genesis(g)
        n.online = True
        q = sign_receipt(payer, g["network"], n.account.id, 5000, 0)
        r1 = n._accept_payment({"receipt": q}, None)
        self.assertTrue(r1["accepted"], r1)
        r2 = n._accept_payment({"receipt": q}, None)
        self.assertTrue(r2["accepted"], r2)
        self.assertEqual(r2["state"], balance.SECURE)
        self.assertEqual(len([e for e in n.events if e["type"] == "received"]), 1)
        self.assertEqual(n.counters["payments_in"], 5000)
        self.assertEqual(n.ledger.available(), 5000)


# ---------- 13 ----------
class InvoiceReference(Base):
    def test_the_debtor_pays_only_the_creditors_account_and_a_relaying_reference(self):
        d = node(self.folder, "D")
        d.set_genesis(create_genesis("BYTE-dc24-inv", [[d.account.id, 100000]]))
        d.online = True
        c = FakeLink(SigningKey().id, "C")
        d.links[c.id] = c
        d.payable[c.id] = 1000
        mine = SigningKey().id
        paid = lambda: [h for h, _ in c.sent if h.get("type") == "payment"]   # noqa: E731
        good_ref = lottery.relay_reference(-1, "ab" * 8)
        d._invoice(c, {"account": reward.RULE_ACCOUNT, "ref": good_ref, "amount": 500})       # the rule account: never
        d._invoice(c, {"account": mine, "ref": "note:hello", "amount": 500})                   # a dictated note: never
        d._invoice(c, {"account": mine, "ref": "route:7", "amount": 500})
        d._invoice(c, {"account": 7, "ref": good_ref, "amount": 500})
        self.assertEqual(paid(), [])
        self.assertEqual(d.ledger.available(), 100000)
        self.assertEqual(d.payable[c.id], 1000)
        kc = SigningKey()
        d.topo[c.id] = signed_offer(kc, [], name="C", account=mine)   # the neighbour's offer names its account
        d._invoice(c, {"account": SigningKey().id, "ref": good_ref, "amount": 500})            # another one: never
        self.assertEqual(paid(), [])
        d._invoice(c, {"account": mine, "ref": good_ref, "amount": 500})
        self.assertEqual(len(paid()), 1)
        self.assertEqual(paid()[0]["receipt"]["to"], mine)
        self.assertEqual(paid()[0]["receipt"]["reference"], good_ref)
        self.assertEqual(d.ledger.available(), 99500)
        self.assertEqual(d.payable[c.id], 500)


# ---------- 14 ----------
class Measurements(Base):
    def test_the_list_is_bounded(self):
        n = node(self.folder, "N")
        for i in range(nodemod.MEASUREMENTS_MAX + 200):
            n._note_measurement({"i": i})
        self.assertEqual(len(n.measurements), nodemod.MEASUREMENTS_MAX)
        self.assertEqual(n.measurements[-1]["i"], nodemod.MEASUREMENTS_MAX + 199)


# ---------- 15 ----------
class Journal(Base):
    def test_an_own_payment_is_synced_to_disk(self):
        n = node(self.folder, "N")
        n.set_genesis(create_genesis("BYTE-dc24-journal", [[n.account.id, 100000]]))
        n.save_ledger(full=True)   # the snapshot: from here on the journal is appended
        with mock.patch("os.fsync") as f:
            n.save_ledger()        # nothing new: no sync
            self.assertFalse(f.called)
            n.ledger.pay(SigningKey().id, 500, "")
            n.save_ledger()
            self.assertTrue(f.called, "an own receipt in the journal is synced")


if __name__ == "__main__":
    unittest.main()
