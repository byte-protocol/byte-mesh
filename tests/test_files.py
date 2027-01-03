"""Files are never sent, the contact gets them (mesh/filegrant.py, owner 12.12.2026 08:36, docs/FILES.md):
Owner -Wi-Fi- Relay -Wi-Fi- Getter, and Other at the relay (a device the file is not shared with).
- the owner shares a file with Getter: a signed card arrives, nothing is downloaded before Getter asks;
- Getter pulls it over the relay (onion, reply encrypted end to end): same bytes, the relay earned 1:1, the owner
  earned nothing, Getter paid the relay;
- the card is bound to Getter: Other with the same file id gets nothing (not transferable);
- an interrupted download continues with the missing pieces only; while the owner is out of reach the card waits and
  the download starts by itself once a route is back;
- the owner revokes: the card turns «revoked», further pieces are refused; an expired card is refused too;
- a forged or foreign card is not taken; only contacts can be given a file.

python -m unittest tests.test_files -v
"""
import hashlib
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import filegrant  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_identity import free_ports  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


def wait(cond, secs=30):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


class Files(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        # free ports: the fixed 1896x were shared with test_internet_p2p and with a suite running in parallel (task 6246)
        pa, pb, pc, pd, l1, l2 = free_ports(6)
        ow = make_config(o, "Owner", pa, price=100, listen=[{"host": "127.0.0.1", "port": l1, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        re_ = make_config(o, "Relay", pb, price=100, connect=[{"host": "127.0.0.1", "port": l1, "kind": "wifi"}],
                          listen=[{"host": "127.0.0.1", "port": l2, "kind": "wifi"}], nearby=off, crawler=crawl)
        ge = make_config(o, "Getter", pc, price=100, connect=[{"host": "127.0.0.1", "port": l2, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        ot = make_config(o, "Other", pd, price=100, connect=[{"host": "127.0.0.1", "port": l2, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        cls.k = {n: Node(p) for n, p in (("Owner", ow), ("Relay", re_), ("Getter", ge), ("Other", ot))}
        g = create_genesis("BYTE-files-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])   # units: 50 M BYTE each
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        # every device knows the whole mesh (before: only Getter was waited for, test_2 asks from Other)
        assert wait(lambda: all(len(x.topo) >= 4 and x.links and all(l.kbit for l in x.links.values())
                                for x in cls.k.values()), 40), "topology"
        cls.data = os.urandom(5 * filegrant.CHUNK + 1234)          # six pieces, the last one short
        cls.path = os.path.join(o, "holiday-video.mp4")
        with open(cls.path, "wb") as f:
            f.write(cls.data)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.files.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def _share(self, expiry="never", data=None):
        O, G = self.k["Owner"], self.k["Getter"]
        path = self.path
        if data is not None:
            path = os.path.join(self.folder, "note-%d.txt" % len(data))
            with open(path, "wb") as f:
                f.write(data)
        c = O.files.share_path(G.signing_key.id, path, expiry=expiry, mime="video/mp4")
        self.assertTrue(wait(lambda: c["gid"] in G.files.inc, 20), "the card reaches the contact")
        return c["gid"]

    def test_1_card_then_pull_over_relay_paid_by_getter(self):
        O, R, G, X = (self.k[n] for n in ("Owner", "Relay", "Getter", "Other"))
        gid = self._share()
        c = G.files.card_in(gid)
        self.assertEqual((c["name"], c["size"], c["state"], c["pct"]), ("holiday-video.mp4", len(self.data), "offered", 0))
        self.assertTrue(c["owner_online"])
        self.assertNotIn(gid, X.files.inc, "only the contact gets the card")
        time.sleep(1)
        self.assertFalse(os.path.exists(G.files._part_path(gid)), "nothing is downloaded before the contact asks")
        self.assertEqual(O.files.card_out(gid)["card"], "delivered")
        relayed0, owner_recv0 = R.counters["relayed_bytes"], O.receivable.get(R.signing_key.id, 0)
        G.files.pull(gid)
        self.assertTrue(wait(lambda: G.files.inc[gid]["state"] == "done", 40), G.files.card_in(gid))
        c = G.files.card_in(gid)
        with open(G.files.inc[gid]["path"], "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), hashlib.sha256(self.data).hexdigest())
        self.assertEqual(c["pct"], 100)
        self.assertEqual(c["relays"], 1, "over the relay (Getter has no direct link to Owner)")
        self.assertGreater(c["cost"], len(self.data), "Getter pays the relay 1:1 for every byte (plus the onion)")
        self.assertGreater(R.counters["relayed_bytes"] - relayed0, len(self.data))
        self.assertGreater(R.receivable.get(G.signing_key.id, 0) + R.counters.get("earned", 0), 0, "the relay earned")
        self.assertEqual(O.receivable.get(R.signing_key.id, 0), owner_recv0, "the owner takes nothing for its file")
        self.assertEqual(O.files.card_out(gid)["state"], "fetched")

    def test_2_not_transferable(self):
        X = self.k["Other"]
        gid = self._share(data=b"only for Getter " * 50)
        w = X.routes_for("send", {"type": "file", "node": self.k["Owner"].signing_key.id}, 2000)["chosen"]
        head, raw, _ = X.request(w["hops"], 0, {"kind": "file", "gid": gid, "i": 0}, 70000)
        self.assertFalse(head.get("ok"))
        self.assertIn("another contact", head["text"])
        self.assertEqual(raw, b"")

    def test_3_resume_after_interruption_and_waiting_for_owner(self):
        O, G = self.k["Owner"], self.k["Getter"]
        gid = self._share()
        real_serve, served = O.files.serve, []

        def flaky(a, sender, proven):
            if len(served) >= 3:
                raise ValueError("link gone")         # the owner drops away after three pieces
            served.append(a["i"])
            return real_serve(a, sender, proven)
        O.files.serve = flaky
        real_route = G.files._owner_route
        try:
            G.files.pull(gid)
            self.assertTrue(wait(lambda: len(G.files.inc[gid]["have"]) == 3 and G.files.inc[gid]["state"] == "queued", 30))
            # the owner is out of reach: the card waits and says so
            G.files._owner_route = lambda owner: (None, {"note": "No route to this device"})
            time.sleep(filegrant.LOOP_S + 1)
            c = G.files.card_in(gid)
            self.assertEqual((c["state"], c["pct"]), ("queued", 50))
            self.assertEqual(c["note"], "No route to this device")
        finally:
            O.files.serve = real_serve
            G.files._owner_route = real_route
        after = []
        O.files.serve = lambda a, s, p: (after.append(a["i"]), real_serve(a, s, p))[1]
        try:   # back in reach: the download continues by itself, only the missing pieces
            self.assertTrue(wait(lambda: G.files.inc[gid]["state"] == "done", 40), G.files.card_in(gid))
        finally:
            O.files.serve = real_serve
        self.assertEqual(sorted(after), [3, 4, 5])
        with open(G.files.inc[gid]["path"], "rb") as f:
            self.assertEqual(f.read(), self.data)

    def test_4_revoke_and_expiry(self):
        O, G = self.k["Owner"], self.k["Getter"]
        gid = self._share(data=b"revoke me " * 100)
        O.files.revoke(gid)
        self.assertTrue(wait(lambda: G.files.inc[gid]["state"] == "revoked", 20), "the contact's card turns revoked")
        self.assertFalse(os.path.exists(O.files._out_path(gid)), "the owner's copy is gone")
        G.files.inc[gid]["state"] = "queued"                      # even a contact that ignores the revocation gets nothing
        G.files._pull(gid)
        self.assertEqual(G.files.inc[gid]["state"], "revoked")
        gid2 = self._share(expiry="hour", data=b"expires " * 100)
        self.assertGreater(G.files.card_in(gid2)["exp"], time.time() + 3000)
        O.files.out[gid2]["grant"]["exp"] = int(time.time()) - 1  # an hour later
        self.assertEqual(O.files.card_out(gid2)["state"], "expired")
        G.files.pull(gid2)
        self.assertTrue(wait(lambda: G.files.inc[gid2]["state"] == "expired", 20), G.files.card_in(gid2))

    def test_5_forged_cards_and_contacts_only(self):
        O, G, X = self.k["Owner"], self.k["Getter"], self.k["Other"]
        gid = self._share(data=b"real " * 10)
        e = O.files.out[gid]
        self.assertTrue(filegrant.check_grant(e["grant"], e["sig"]))
        forged = dict(e["grant"], to=X.signing_key.id)             # the card re-addressed to somebody else
        self.assertFalse(filegrant.check_grant(forged, e["sig"]))
        with self.assertRaises(ValueError):
            X.files.take_card({"grant": forged, "sig": e["sig"]}, O.signing_key.id, True)
        with self.assertRaises(ValueError):                         # a valid card, but not for X
            X.files.take_card({"grant": e["grant"], "sig": e["sig"]}, O.signing_key.id, True)
        with self.assertRaises(ValueError):                         # sender not proven
            G.files.take_card({"grant": e["grant"], "sig": e["sig"]}, O.signing_key.id, False)
        real = O.may_talk
        O.may_talk = lambda dev: dev == G.signing_key.id
        try:
            with self.assertRaises(ValueError):
                O.files.share_path(X.signing_key.id, self.path)
        finally:
            O.may_talk = real

    def test_6_app_upload_in_pieces_and_save(self):
        """The app hands the file to its own node in pieces (begin / put / finish), the contact saves it back out."""
        O, G = self.k["Owner"], self.k["Getter"]
        import base64
        blob = os.urandom(300_000)
        up = O.files.api("POST", "/api/files/begin", {"to": G.signing_key.id, "name": "../report.pdf", "size": len(blob),
                                                      "mime": "application/pdf", "expiry": "day"})["up"]
        for i in range(0, len(blob), 100_000):
            O.files.api("POST", "/api/files/put", {"up": up, "data": base64.b64encode(blob[i:i + 100_000]).decode()})
        c = O.files.api("POST", "/api/files/finish", {"up": up})
        self.assertEqual((c["name"], c["mine"]), ("report.pdf", True), "the path part of a name is dropped")
        self.assertTrue(wait(lambda: c["gid"] in G.files.inc, 20))
        G.files.api("POST", "/api/files/pull", {"gid": c["gid"]})
        self.assertTrue(wait(lambda: G.files.inc[c["gid"]]["state"] == "done", 40))
        d = G.files.api("POST", "/api/files/data", {"gid": c["gid"]})
        self.assertEqual(base64.b64decode(d["data"]), blob)
        v = G.files.api("GET", "/api/files", {"peer": O.signing_key.id})
        self.assertIn(c["gid"], [x["gid"] for x in v["files"]])
        self.assertEqual(v["expiry"], ["never", "hour", "day", "week"])


if __name__ == "__main__":
    unittest.main()
