"""Network and relay security (task 61b2, analysis 17.12.2026, agent 2: net, relays, route choice, gateway, chip check).

Each test was red on main 7a8a9f1 and is green after the fix:
1. Chip place: a key the chip attested may itself sign a certificate. Signed by such a key, a made-up «leaf» carried any
   attestation it liked (boot loader locked, the app's name, the challenge of any account) and its place was the attested
   key (certs[1]): one phone, even an unlocked one, made a new relay-reward place per key. Now an attestation extension
   in any certificate but the leaf refuses the chain (mesh/attest.py verify_chain).
2. Offers: a signed offer with a wrong shape (time as text, links not a list, a link without `to`) was taken and spread;
   the node's tick (`t_now - a["time"]`) and every route search (`l["to"]`) then raised: one message stopped offers,
   outbox and expiry on every node it reached. Now node.offer_shape_ok refuses it before it is kept or passed on; an offer
   from the future no longer stays for ever (expiry by the time it was taken here).
3. Own device: «owner» in an offer is the sender's own word. A stranger naming MY owner counted as one of my devices: the
   privacy slider went to 0 and the connection ran direct (the stranger learnt my address, W10 bypassed). Now only a
   device in my signed own-devices group is «own».
4. Relay: negative `relay_price` let a sender pass the price check with a promise of 0 (free relaying, a negative debt to
   the next hop); a `bytes` count below the onion's real size made a big onion cost like a tiny one. Now refused.
5. Reply: a reply larger than the largest reply promised (max_reply) ran through the relay without limit (the relay owed
   the next hop for every byte, the sender had promised only max_reply); now the relay stops the circuit and the sender
   stops reading.

python -I -X utf8 -m unittest discover -s tests -p test_net_security.py -v
"""
import base64
import datetime
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from mesh import attest, link as linkmod, pricing, route_selection  # noqa: E402
from mesh.crypto import SigningKey, canonical, seal  # noqa: E402
from mesh import node as nodemod  # noqa: E402
from mesh.node import Node  # noqa: E402

offer_shape_ok = getattr(nodemod, "offer_shape_ok", lambda a: True)   # main before 61b2 had no check (the red run)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_attest import b64, key_description, make_chain  # noqa: E402

NET = "net-test"


class ForgedLeaf(unittest.TestCase):
    def test_leaf_signed_by_an_attested_key_is_refused(self):
        attacker = SigningKey()
        # a real attested key of the attacker's phone: unlocked boot loader, so no place of its own
        chain, roots, real_key, _ = make_chain(attest.challenge(NET, attacker.id), locked=False, boot=2)
        honest = attest.check_record(attest.sign_record(attacker, NET, b64(chain), 1000), NET, roots)
        self.assertTrue(honest["ok"])
        self.assertFalse(honest["own_place"])
        real_cert = x509.load_der_x509_certificate(chain[0])
        places = set()
        for i in range(3):   # every fresh account: a forged leaf with a locked, verified boot and the app's name
            acc = SigningKey()
            fake_key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
            fake = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"forged {i}")]))
                    .issuer_name(real_cert.subject).public_key(fake_key.public_key()).serial_number(100 + i)
                    .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                    .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(attest.OID_ATTESTATION),
                                                              key_description(attest.challenge(NET, acc.id))), critical=False)
                    .sign(real_key, hashes.SHA256()))   # the chip's key of the app signs what the attacker wants
            forged = [fake.public_bytes(serialization.Encoding.DER)] + chain
            c = attest.check_record(attest.sign_record(acc, NET, b64(forged), 1000), NET, roots)
            self.assertFalse(c["ok"] and c.get("own_place"), f"forged leaf got a place: {c}")
            self.assertFalse(c["ok"], c)
            self.assertIn("attestation", c["why"])
            places.add(c.get("place"))
        self.assertEqual(places, {None})

    def test_real_chain_still_counts(self):
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(NET, acc.id))
        c = attest.check_record(attest.sign_record(acc, NET, b64(chain), 1000), NET, roots)
        self.assertTrue(c["ok"] and c["own_place"], c)


PORTS = iter(range(18740, 18760))


def node(folder, name, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "61" * 32, "token": "t", "pause_relay": False,
         "markup": 0, "app_port": next(PORTS), "settings": {"profile": "cheapest"}, "contacts_only": False,
         "privacy": {"relays": 3}, "nearby": {"allowed": ["wifi", "lan"], "on": False}}
    c.update(kw)
    os.makedirs(c["data_dir"], exist_ok=True)
    with open(os.path.join(c["data_dir"], "hotspot.json"), "w", encoding="utf-8") as f:   # never touch the PC hotspot
        json.dump({"enabled": False, "share": False}, f)
    p = os.path.join(folder, name + ".json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(c, f)
    return Node(p)


class FakeSock:
    def __init__(self, ip):
        self.ip = ip

    def getpeername(self):
        return (self.ip, 4000)

    def getsockname(self):
        return ("192.168.77.2", 4001)


class FakeLink:
    def __init__(self, nid, name, ip="192.168.77.9"):
        self.id, self.kind, self.open, self.kbit, self.rtt_ms = nid, "wifi", True, 50000, 5
        self.sock, self.peer, self.version, self.sent = FakeSock(ip), {"id": nid, "name": name}, {}, []
        self.bytes_in = self.bytes_out = 0

    def send(self, header, raw=b"", wait=True):
        self.sent.append((header, raw))
        return True

    send_soon = send


def signed_offer(key, links, **kw):
    a = {"id": key.id, "x": "00" * 32, "name": kw.pop("name", "X"), "seq": kw.pop("seq", 1), "time": int(time.time()),
         "price": 100, "links": links}
    a.update(kw)
    a["sig"] = key.sign(b"BYTE-offer|" + canonical({k: v for k, v in a.items() if k != "sig"}))
    return a


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-61b2-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)


class Offers(Base):
    def test_malformed_offers_are_not_taken(self):
        n = node(self.folder, "A")
        src = FakeLink(SigningKey().id, "src")
        bad = [signed_offer(SigningKey(), [], time="soon"),                       # tick: t_now - "soon"
               signed_offer(SigningKey(), "links"),                               # edges(): for l in "links"
               signed_offer(SigningKey(), [{"kind": "wifi"}]),                    # edges(): l["to"]
               signed_offer(SigningKey(), [], seq="9"),                           # old["seq"] >= "9"
               signed_offer(SigningKey(), [], price="100"),
               signed_offer(SigningKey(), [], exit={"price": "x"}),
               signed_offer(SigningKey(), [], members=["not a member"]),               # member_host: m.get
               signed_offer(SigningKey(), [], relay_from="all"),                  # 0.190 relay_from: a list of ids
               signed_offer(SigningKey(), [], relay_from=[{"id": 1}]),
               signed_offer(SigningKey(), [], relay_from=["a" * 64] * 10000)]     # one per link at most
        for a in bad:
            self.assertFalse(offer_shape_ok(a), a)
        n._take_offers(src, bad)
        self.assertEqual([k for k in n.topo if k != n.signing_key.id], [], "a malformed offer was kept")
        self.assertFalse(any(h.get("type") == "offers" for h, _ in src.sent))
        # route search and the tick's expiry work on what is kept
        route_selection.edges(n.topo)
        self.assertTrue(offer_shape_ok(n.offer()), "a node's own offer must pass")
        good = signed_offer(SigningKey(), [{"to": n.signing_key.id, "kind": "wifi", "kbit": 1, "rtt_ms": 1}])
        self.assertTrue(offer_shape_ok(good))
        self.assertTrue(offer_shape_ok(signed_offer(SigningKey(), [], relay_from=[n.signing_key.id])), "a short list of ids passes")
        n._take_offers(src, [good])
        self.assertIn(good["id"], n.topo)

    def test_offer_from_the_future_expires(self):
        n = node(self.folder, "A")
        k = SigningKey()
        n._take_offers(FakeLink(SigningKey().id, "src"), [signed_offer(k, [], time=int(time.time()) + 10 ** 7)])
        self.assertIn(k.id, n.topo)
        n.offer_taken[k.id] = time.time() - 120   # taken two minutes ago, never renewed
        n._expire_offers(time.time())
        self.assertNotIn(k.id, n.topo)


class MapBound(Base):
    def test_fake_keys_cannot_fill_the_memory(self):
        # task 7bad (open point of 61b2): every fresh key made one more entry in topo, known_offers and first_seen, without
        # end. Now the map keeps at most TOPO_MAX / KNOWN_MAX and forgets the offers taken longest ago; a living node
        # (here: its offer renewed last) and the open links stay.
        import mesh.node as nodemod
        n = node(self.folder, "A")
        old = (nodemod.TOPO_MAX, nodemod.KNOWN_MAX)
        nodemod.TOPO_MAX, nodemod.KNOWN_MAX = 50, 80
        try:
            src = FakeLink(SigningKey().id, "src")
            n.links[src.id] = src
            n._send_offer()   # the own offer is in the map
            friend = SigningKey()
            n._take_offers(src, [signed_offer(friend, [])])
            for i in range(6):
                n._take_offers(src, [signed_offer(SigningKey(), []) for _ in range(40)])
                n._take_offers(src, [signed_offer(friend, [], seq=2 + i)])   # the friend renews every 5 s
            self.assertLessEqual(len(n.topo), 50)
            self.assertLessEqual(len(n.known_offers), 80)
            self.assertLessEqual(len(n.first_seen), 130 + 1)
            self.assertIn(friend.id, n.topo, "a living node is never pushed out by a flood slower than its renewals")
            self.assertIn(n.signing_key.id, n.topo, "the own offer stays")
            route_selection.edges(n.topo)
        finally:
            nodemod.TOPO_MAX, nodemod.KNOWN_MAX = old


class OwnDevice(Base):
    def test_stranger_naming_my_owner_gets_relays_like_anyone(self):
        """Until 22.12.2026 a stranger that wrote my owner into its offer could pass as my device (W10 bypassed, task 61b2);
        since the owner's decision of 22.12. there is no own-device case at all: every destination gets its relays, drawn at
        random among the devices with a verified chip, whatever `owner` says. The relays here have lab chip places, the
        stranger has none and is not drawn (it is the destination anyway)."""
        a = node(self.folder, "A", lab_loopback=True)
        x = SigningKey()   # a stranger with a direct Wi-Fi link to A and three relays R1, R2, R3 around
        rel = [SigningKey() for _ in range(3)]
        me = a.signing_key.id
        a.links[x.id] = FakeLink(x.id, "X")
        for r in rel:
            a.links[r.id] = FakeLink(r.id, "R")
        a.cfg["lab_places"] = {r.id: "L:" + r.id[:8] for r in rel}
        my_owner = a.offer().get("owner") or a.account.id   # 0.111: no owner field in the own offer (task 803e); the
        # stranger's (old-version) offer below still claims to share it, which must not make it an own device
        lk = lambda *ids: [{"to": i, "kind": "wifi", "kbit": 50000, "rtt_ms": 5} for i in ids]   # noqa: E731
        a.topo[x.id] = signed_offer(x, lk(me, *[r.id for r in rel]), owner=my_owner, account=my_owner)
        for r in rel:
            a.topo[r.id] = signed_offer(r, lk(me, x.id, *[q.id for q in rel if q is not r]), account=r.id)
        a._relay_can_pay = lambda _bytes: None   # the relays' balances are not this test's question (can_pay, 1.1.2027)
        r = a.routes_for("send", {"type": "payment", "node": x.id}, 100)
        info = r["privacy"]
        self.assertNotIn("own_device", info)
        self.assertEqual(info.get("used"), 3, info)
        self.assertEqual(len(r["chosen"]["hops"]), 4)
        self.assertEqual(info["level"]["color"], "green")
        self.assertIsNotNone(a.privacy_path(x.id, route_selection.KINDS))
        a.topo[rel[0].id] = signed_offer(rel[0], lk(me, x.id, *[q.id for q in rel if q is not rel[0]]), seq=2)   # no account
        r = a.routes_for("send", {"type": "payment", "node": x.id}, 100)   # no verified chip known: drawn as itself since 0.128 (task fed9)
        self.assertEqual(len(r["chosen"]["hops"]), 4)
        self.assertEqual(r["privacy"].get("used"), 3)
        from mesh import privacy as privacymod
        old = privacymod.CHIP_RELAYS_ONLY
        privacymod.CHIP_RELAYS_ONLY = True
        try:   # the chain of chips (22.12.-25.12.2026): the device without a known chip is not drawn
            a.__dict__.pop("_privacy_chains", None)
            r = a.routes_for("send", {"type": "payment", "node": x.id}, 100)
            self.assertIsNone(r["chosen"])
            self.assertEqual(r["privacy"]["fallback"], "too_few")
            self.assertEqual(r["privacy"]["possible"]["relays"], 2)
        finally:
            privacymod.CHIP_RELAYS_ONLY = old


def relay_onion(k, to, rid, promised, relay_price, nbytes, inner, max_reply=1000):
    from mesh.link import pack
    return seal(k.sealer.pub, pack({"type": "relay", "to": to, "rid": rid, "promised": promised, "relay_price": relay_price,
                                    "bytes": nbytes, "max_reply": max_reply, "store": False}, inner), b"BYTE-onion")





class Relay(Base):
    def setUp(self):
        super().setUp()
        self.r = node(self.folder, "R")
        self.s = FakeLink(SigningKey().id, "S")
        self.t = FakeLink(SigningKey().id, "T")
        self.r.links[self.s.id], self.r.links[self.t.id] = self.s, self.t

    def send(self, promised, relay_price, nbytes=None, size=3000, rid="r0", max_reply=1000):
        inner = os.urandom(size)
        b = nbytes
        if b is None:   # the real size, as node.request settles it (the digits of `bytes` are part of the size)
            b = 0
            while True:
                raw = relay_onion(self.r, self.t.id, "n" + rid, promised, relay_price, b, inner, max_reply)
                if len(raw) == b:
                    break
                b = len(raw)
        raw = relay_onion(self.r, self.t.id, "n" + rid, promised, relay_price, b, inner, max_reply)
        self.r._data(self.s, {"type": "data", "rid": rid, "promised": promised, "bytes": b}, raw)
        return raw

    def forwarded(self):
        return [h for h, _ in self.t.sent if h.get("type") == "data"]

    def refused(self):
        return [h["text"] for h, _ in self.s.sent if h.get("type") == "error"]

    def test_honest_onion_is_relayed(self):
        self.send(pricing.RATE_BASE, 0)
        self.assertEqual(len(self.forwarded()), 1, self.refused())

    def test_negative_relay_price_is_refused(self):
        self.send(0, -pricing.RATE_BASE)
        self.assertEqual(self.forwarded(), [])
        self.assertTrue(self.refused())
        self.assertGreaterEqual(min(self.r.payable.values(), default=0), 0)

    def test_bytes_below_the_real_size_are_refused(self):
        self.send(pricing.RATE_BASE, 0, nbytes=10, size=50_000)
        self.assertEqual(self.forwarded(), [])
        self.assertTrue(self.refused())

    def test_reply_beyond_the_promise_stops_the_circuit(self):
        raw = self.send(pricing.RATE_BASE, 0, max_reply=1000)
        self.assertEqual(len(self.forwarded()), 1, self.refused())
        rid = self.forwarded()[0]["rid"]
        self.r._reply(self.t, {"type": "reply", "rid": rid, "nr": 0, "end": False}, os.urandom(800))
        self.r._reply(self.t, {"type": "reply", "rid": rid, "nr": 1, "end": False}, os.urandom(200_000))
        back = [h for h, raw in self.s.sent if h.get("type") == "reply"]
        self.assertEqual(len(back), 1, "only the reply within the promise goes back")
        self.assertNotIn((self.t.id, rid), self.r.circuits)
        self.assertEqual(self.r.receivable.get(self.s.id, 0), pricing.RATE_BASE * (len(raw) + 800))


if __name__ == "__main__":
    unittest.main()
