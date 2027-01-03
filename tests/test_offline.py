"""BYTE files (mesh/offline.py): a message or a payment as one portable file, no network at all.

A packs a message and a payment for B while A and B have no link; B opens the files: the message is in B's chat, the
payment is held as an offline payment and turns secure by the existing online check. The same file twice is a no-op, a
changed byte or a file for another key is refused with a clear reason, a file for another device is kept by the carrier
and handed on over the normal send path once that device is in reach. Only the owner's interface may pack and unpack.

python -I -X utf8 -m unittest discover -s tests -p test_offline.py
"""
import base64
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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import apps as appsmod, balance, offline  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.1):
    t = time.time() + secs
    while time.time() < t:
        if cond():
            return True
        time.sleep(step)
    return False


def make_nodes(folder, names, contacts_only=False):
    out = {}
    for name in names:
        d = os.path.join(folder, name)
        os.makedirs(d)
        with open(os.path.join(d, "hotspot.json"), "w") as f:
            json.dump({"enabled": False, "share": False, "offers": []}, f)
        c = {"name": name, "data_dir": d, "join_key": "4a" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False,
             "markup": 0, "app_port": free_port(), "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": [], "on": False},
             "contacts_only": contacts_only, "lab_loopback": True, "witnesses": 3, "keys_at_rest": "plain",
             "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
        p = os.path.join(folder, name + ".json")
        with open(p, "w") as f:
            json.dump(c, f)
        out[name] = Node(p)
    return out


def meet(a, b):
    """A met B once (its signed offer stayed in known_offers): what a device knows after one contact over BYTE."""
    a.known_offers[b.signing_key.id] = {"id": b.signing_key.id, "x": b.sealer.pub, "account": b.account.id, "name": b.name}


class Files(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-offline-")
        self.n = make_nodes(self.folder, ("A", "B", "C"))
        self.g = create_genesis("BYTE-offline-test", [[self.n["A"].account.id, 100000]])
        for x in self.n.values():
            x.set_genesis(self.g)
        self.a, self.b, self.c = self.n["A"], self.n["B"], self.n["C"]
        meet(self.a, self.b)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_message_a_to_b_without_a_link(self):
        a, b = self.a, self.b
        self.assertEqual((a.links, b.links), ({}, {}))
        p = a.offline.pack("message", b.signing_key.id, "Hello over a stick")
        raw = base64.b64decode(p["data"])
        self.assertTrue(raw.startswith(b"BYTE1"))
        self.assertEqual(p["bytes"], len(raw))
        self.assertTrue(p["name"].endswith(".byte"))
        self.assertNotIn(b"Hello", raw)                          # never plaintext in the file
        self.assertNotIn(bytes.fromhex(b.signing_key.id), raw)    # nor the recipient's id
        self.assertEqual(a.chat[-1]["state"], "saved to a BYTE file")
        r = b.offline.unpack(p["data"])
        self.assertEqual(r["kind"], "message")
        self.assertEqual(r["from_id"], a.signing_key.id)
        self.assertEqual(r["line"], "Message from A added to your chat")
        m = [c for c in b.chat if c["direction"] == "in"]
        self.assertEqual([(c["text"], c["peer_id"], c["peer"]) for c in m], [("Hello over a stick", a.signing_key.id, "A")])
        # duplicate: nothing changes
        d = b.offline.unpack(p["data"])
        self.assertTrue(d["duplicate"])
        self.assertEqual(len([c for c in b.chat if c["direction"] == "in"]), 1)
        # B can answer A by file now: A's card came in the file
        back = b.offline.pack("message", a.signing_key.id, "Got it")
        self.assertEqual(a.offline.unpack(back["data"])["line"], "Message from B added to your chat")

    def test_payment_is_an_offline_payment_then_secure_by_the_existing_check(self):
        a, b = self.a, self.b
        p = a.offline.pack("payment", b.signing_key.id, amount=30000, note="for the bread")
        self.assertEqual(a.ledger.available(), 70000, "the payer's money is gone at once")
        rid = [k for k, v in a.pay_out.items() if v.get("file") == p["id"]][0]
        self.assertEqual(a.pay_out[rid]["state"], balance.OFFLINE)
        r = b.offline.unpack(p["data"])
        self.assertEqual(r["kind"], "payment")
        self.assertEqual(r["result"]["state"], balance.OFFLINE)
        self.assertEqual(r["result"]["amount"], 30000)
        self.assertEqual(r["result"]["rid"], rid)
        self.assertEqual(r["line"], "Payment of 300.00 BYTE received from A · it becomes final when you are online")
        st = b.status()
        self.assertEqual(st["balance"], 0)
        self.assertEqual(st["pending_in"]["total"], 30000)
        self.assertEqual(b._pay_status({"id": rid})["state"], balance.OFFLINE)
        # the same file again: a no-op, not a second payment
        self.assertTrue(b.offline.unpack(p["data"])["duplicate"])
        self.assertEqual(b.status()["pending_in"]["total"], 30000)
        # online later: the existing online check makes it secure (nothing new in the rules)
        b.online = True
        b._waiting_accepted(b.ledger.check_waiting(True))
        self.assertEqual(b.ledger.available(), 30000)
        self.assertEqual(b._pay_status({"id": rid})["state"], balance.SECURE)

    def test_tampered_foreign_and_not_a_file(self):
        a, b, c = self.a, self.b, self.c
        p = a.offline.pack("message", b.signing_key.id, "secret")
        raw = bytearray(base64.b64decode(p["data"]))
        raw[-5] ^= 1
        with self.assertRaises(offline.OfflineError) as cm:
            b.offline.unpack(base64.b64encode(bytes(raw)).decode())
        self.assertIn("changed or damaged", str(cm.exception))
        raw = bytearray(base64.b64decode(p["data"]))
        raw[6] = 2                                   # kind byte flipped to «payment»
        with self.assertRaises(offline.OfflineError):
            b.offline.unpack(base64.b64encode(bytes(raw)).decode())
        for bad in ("", "not base64 !!", base64.b64encode(b"hello world, no BYTE file here at all........").decode()):
            with self.assertRaises(offline.OfflineError) as cm:
                b.offline.unpack(bad)
            self.assertEqual(str(cm.exception), "This is not a BYTE file")
        # a file for B opened by C (another key, same tag forced): refused, not carried
        raw = bytearray(base64.b64decode(p["data"]))
        raw[7:15] = offline.tag_of(c.sealer.pub)
        with self.assertRaises(offline.OfflineError):
            c.offline.unpack(base64.b64encode(bytes(raw)).decode())
        self.assertEqual(len([x for x in b.chat if x["direction"] == "in"]), 0)
        # an unknown recipient and an empty message are plain errors
        with self.assertRaises(offline.OfflineError):
            a.offline.pack("message", "ab" * 32, "x")
        with self.assertRaises(offline.OfflineError):
            a.offline.pack("message", b.signing_key.id, "  ")
        with self.assertRaises(offline.OfflineError):
            a.offline.pack("payment", b.signing_key.id, amount=10 ** 9)

    def test_owner_only(self):
        for path in ("/api/offline/pack", "/api/offline/unpack"):
            self.assertEqual(appsmod.group_of(path, "POST"), "owner")
            every = {"pay": {"on": True, "per_day": 0, "per_call": 0}, "services": True, "send": True, "settings": True, "read": True}
            self.assertFalse(appsmod.allowed(every, "POST", path)[0])

    def test_app_interface(self):
        a, b = self.a, self.b
        sa, sb = app_server(a), app_server(b)
        for s in (sa, sb):
            threading.Thread(target=s.serve_forever, daemon=True).start()

        def api(node, path, body, token="t"):
            r = urllib.request.Request(f"http://127.0.0.1:{node.cfg['app_port']}{path}", data=json.dumps(body).encode(),
                                       headers={"X-Byte-Token": token, "Content-Type": "application/json"})
            try:
                return json.loads(urllib.request.urlopen(r, timeout=5).read())
            except urllib.error.HTTPError as e:
                return dict(json.loads(e.read()), status=e.code)
        try:
            p = api(a, "/api/offline/pack", {"kind": "message", "to": b.signing_key.id, "text": "over http"})
            self.assertTrue(p["data"] and p["bytes"] > 0 and p["name"].endswith(".byte"), p)
            self.assertEqual(api(b, "/api/offline/unpack", {"data": p["data"]})["line"], "Message from A added to your chat")
            self.assertEqual(api(b, "/api/offline/unpack", {"data": "xx"})["status"], 400)
            self.assertEqual(api(b, "/api/offline/unpack", {"data": p["data"]}, token="wrong")["status"], 403)
            q = api(a, "/api/offline/pack", {"kind": "payment", "to": b.signing_key.id, "amount": 500})
            self.assertEqual(api(b, "/api/offline/unpack", {"data": q["data"]})["result"]["state"], balance.OFFLINE)
            g = api(a, "/api/offline/pack", {"kind": "payment", "to": b.signing_key.id, "amount": "700", "gift": True})   # units as digits, as the app sends them
            self.assertEqual(api(b, "/api/offline/unpack", {"data": g["data"]})["result"]["amount"], 700)
            self.assertEqual(a.counters["gifted_out"], 700)
        finally:
            for s in (sa, sb):
                s.shutdown()
                s.server_close()


class PackNeverWaits(unittest.TestCase):
    """W11 (1.1.2027): a second pack of a payment hung. Packing twice, to two recipients and while the first payment is
    still unconfirmed answers at once, also while a carried file is being handed on over a slow link."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-offline-pack-")
        self.n = make_nodes(self.folder, ("A", "B", "C"))
        g = create_genesis("BYTE-offline-pack", [[self.n["A"].account.id, 100000]])
        for x in self.n.values():
            x.set_genesis(g)
        meet(self.n["A"], self.n["B"])
        meet(self.n["A"], self.n["C"])

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_twice_two_recipients_and_unconfirmed(self):
        a, b, c = self.n["A"], self.n["B"], self.n["C"]
        t = time.time()
        p1 = a.offline.pack("payment", b.signing_key.id, amount=1000)
        p2 = a.offline.pack("payment", b.signing_key.id, amount=1000)
        self.assertEqual(b.offline.unpack(p1["data"])["result"]["state"], balance.OFFLINE)   # the first one unconfirmed at B
        p3 = a.offline.pack("payment", c.signing_key.id, amount="2000")
        p4 = a.offline.pack("payment", b.signing_key.id, amount=1000)
        self.assertLess(time.time() - t, 5)
        self.assertEqual(len({p["id"] for p in (p1, p2, p3, p4)}), 4)
        self.assertEqual(a.ledger.available(), 100000 - 5000)
        for p in (p2, p4):
            self.assertEqual(b.offline.unpack(p["data"])["result"]["state"], balance.OFFLINE)
        self.assertEqual(b.status()["pending_in"]["total"], 3000)

    def test_pack_while_a_carried_file_is_handed_on(self):
        a, b, c = self.n["A"], self.n["B"], self.n["C"]
        meet(b, a)
        m = b.offline.pack("message", a.signing_key.id, "for A")
        # C carries a file for A and A is «in reach» over a link that answers only after 8 s
        c.offline.fwd_lock.acquire()
        try:
            self.assertTrue(c.offline.unpack(m["data"])["carried"])
        finally:
            c.offline.fwd_lock.release()
        c.topo[a.signing_key.id] = {"id": a.signing_key.id, "x": a.sealer.pub, "account": a.account.id, "name": "A"}
        c.routes_for = lambda *x, **k: {"chosen": {"hops": [a.signing_key.id]}, "list": []}
        slow = threading.Event()

        def request(*x, **k):
            slow.set()
            time.sleep(8)
            return {"ok": True}, b"", {}
        c.request = request
        meet(c, b)
        threading.Thread(target=c.offline.forward, daemon=True).start()
        self.assertTrue(slow.wait(5))
        t = time.time()
        r = c.offline.pack("message", b.signing_key.id, "while handing on")
        self.assertLess(time.time() - t, 2, "pack waited for the hand-over of a carried file")
        self.assertTrue(r["data"])
        t = time.time()
        self.assertTrue(b.offline.unpack(r["data"])["line"])
        self.assertLess(time.time() - t, 2)


class CarryForward(unittest.TestCase):
    """A packs for B; C (linked to B, never to A) opens it: kept, then handed on over the normal send path."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-offline-carry-")
        self.n = make_nodes(self.folder, ("A", "B", "C"))
        a, b, c = self.n["A"], self.n["B"], self.n["C"]
        port = free_port()
        b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        c.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        g = create_genesis("BYTE-offline-carry", [[a.account.id, 100000]])
        for x in self.n.values():
            x.set_genesis(g)
        meet(a, b)
        b.start()
        c.start()

    def tearDown(self):
        for x in self.n.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_carry_and_forward(self):
        a, b, c = self.n["A"], self.n["B"], self.n["C"]
        m = a.offline.pack("message", b.signing_key.id, "via C")
        p = a.offline.pack("payment", b.signing_key.id, amount=2000)
        self.assertTrue(wait(lambda: b.signing_key.id in c.topo and b.signing_key.id in c.links, 30))
        c.offline.fwd_lock.acquire()   # no hand-over yet: first look at what C keeps
        try:
            r = c.offline.unpack(m["data"])
            self.assertTrue(r["carried"])
            self.assertIn("for another device", r["line"])
            self.assertTrue(c.offline.unpack(p["data"])["carried"])
        finally:
            c.offline.fwd_lock.release()
        self.assertEqual(c.offline.state()["carrying"], 2)
        self.assertEqual([x for x in c.chat if x["direction"] == "in"], [])          # C cannot read it
        self.assertTrue(wait(lambda: c.offline.forward() >= 0 and c.offline.state()["carrying"] == 0, 20))
        self.assertEqual([x["text"] for x in b.chat if x["direction"] == "in"], ["via C"])
        self.assertEqual(b.status()["pending_in"]["total"], 2000)
        # opened at B already: the same file from a second carrier changes nothing
        self.assertTrue(b.offline.unpack(m["data"])["duplicate"])


if __name__ == "__main__":
    unittest.main()
