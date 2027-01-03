"""Own devices: pairing by signed certificates between real nodes (PC - Ultrabook - Tablet, PC and Tablet are not neighbors).

python -m unittest tests.test_own_devices -v
"""
import copy
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh.owndevices import short_code  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=15):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


class Pairing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        pc = make_config(o, "PC", 18690, connect=[{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}])
        mac = make_config(o, "Ultrabook", 18691, listen=[{"host": "127.0.0.1", "port": 18671, "kind": "wifi"},
                                                       {"host": "127.0.0.1", "port": 18672, "kind": "wifi"}])
        tab = make_config(o, "Tablet", 18692, connect=[{"host": "127.0.0.1", "port": 18672, "kind": "wifi"}])
        stranger = make_config(o, "Stranger", 18693, connect=[{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Ultrabook", mac), ("Tablet", tab), ("Stranger", stranger))}
        for x in cls.k.values():
            x.start()
        assert wait(lambda: len(cls.k["Ultrabook"].links) == 3 and len(cls.k["PC"].links) == 1)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def pair(self, asker, owner):
        """asker wants to join owner: the owner sees the request with the code and confirms."""
        a, o = self.k[asker], self.k[owner]
        a.own_ask(o.signing_key.id)
        self.assertTrue(wait(lambda: o.own_status()["requests"]))
        req = o.own_status()["requests"][0]
        self.assertEqual(req["name"], asker)
        self.assertEqual(req["code"], a.own_status()["waiting"][0]["code"])   # same four digits on both screens
        o.own_accept(a.signing_key.id)

    def test_1_nothing_belongs_to_anyone_at_first(self):
        s = self.k["PC"].own_status()
        self.assertEqual(s["devices"], [])
        self.assertEqual(s["near"], [])     # no list of devices nearby (15.12.): an own device joins by QR / short code

    def test_2_pairing_needs_both_sides(self):
        pc, mac = self.k["PC"], self.k["Ultrabook"]
        # without the owner's click on the other device nothing is paired
        pc.own_ask(mac.signing_key.id)
        time.sleep(1)
        self.assertEqual(pc.own_status()["devices"], [])
        self.assertEqual(mac.own_status()["devices"], [])
        mac.own.decline(pc.signing_key.id)
        pc.own.decline(mac.signing_key.id)
        # a grant nobody asked for is refused
        with self.assertRaises(ValueError):
            mac.own.grant(pc.signing_key.id)

    def test_3_pair_pc_and_laptop_then_tablet_by_gossip(self):
        pc, mac, tab = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"]
        self.pair("PC", "Ultrabook")
        self.assertTrue(wait(lambda: len(pc.own_status()["devices"]) == 2 and len(mac.own_status()["devices"]) == 2))
        self.assertEqual(pc.own.group(), mac.own.group())
        self.assertEqual(pc.own.group(), mac.account.id)          # the group is the owner wallet of the first device
        self.pair("Tablet", "Ultrabook")
        # the PC is not a neighbor of the Tablet and learns it through the Ultrabook
        self.assertTrue(wait(lambda: {d["name"] for d in pc.own_status()["devices"]} == {"PC", "Ultrabook", "Tablet"}))
        self.assertTrue(wait(lambda: len(tab.own_status()["devices"]) == 3))
        names = {d["name"]: d for d in pc.own_status()["devices"]}
        self.assertTrue(names["PC"]["self"] and names["Ultrabook"]["online"])
        self.assertFalse(self.k["Stranger"].own_status()["devices"])
        self.assertNotIn("Stranger", {d["name"] for d in pc.own_status()["devices"]})

    def test_4_no_secret_leaves_a_device(self):
        for x in self.k.values():
            if os.path.exists(x.own.path):
                blob = open(x.own.path, encoding="utf-8").read()
                for y in self.k.values():
                    for secret in (y.signing_key.raw().hex(), y.account.raw().hex(), y.sealer.raw().hex()):
                        self.assertNotIn(secret, blob)
            self.assertNotIn(x.signing_key.raw().hex(), json.dumps(x.own_status()))

    def test_5_forgeries_are_refused(self):
        pc, stranger = self.k["PC"], self.k["Stranger"]
        certs, revokes = pc.own.snapshot()
        n = len(certs)
        # a stranger adds itself with its own signature only: the chain does not lead to the group
        fake = {"group": pc.own.group(), "device": stranger.signing_key.id, "name": "Stranger", "os": "linux",
                "by": stranger.signing_key.id, "t": int(time.time()), "root": False}
        from mesh.crypto import canonical
        fake["sig_by"] = stranger.signing_key.sign(b"BYTE-own-add|" + canonical(fake))
        fake["sig_dev"] = stranger.signing_key.sign(b"BYTE-own-join|" + canonical(fake))
        pc.own.merge([fake], [])
        self.assertNotIn(stranger.signing_key.id, pc.own.members())
        # a changed name breaks the signatures
        bad = copy.deepcopy(certs[-1])
        bad["name"] = "Hacked"
        bad["t"] += 1
        self.assertFalse(pc.own.merge([bad], []))
        self.assertEqual(len(pc.own.snapshot()[0]), n)
        # a node pretends to be the owner with a made-up group: it does not become a member
        self.assertEqual(short_code("a", "b", "n"), short_code("b", "a", "n"))
        self.assertNotEqual(short_code("a", "b", "n"), short_code("a", "b", "m"))

    def test_6_remove_a_device_everywhere(self):
        pc, mac, tab = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"]
        mac.own_remove(tab.signing_key.id)
        self.assertTrue(wait(lambda: {d["name"] for d in pc.own_status()["devices"]} == {"PC", "Ultrabook"}))
        self.assertEqual(tab.own_status()["devices"], [])           # the removed device no longer belongs

    def test_7_a_removed_device_can_be_added_again(self):
        """Remove, then pair again: the new certificate is newer than the revocation, so the device belongs again
        everywhere (task a4bd, 20.12.2026: the real PC was removed by a wrong tap and could not come back)."""
        pc, mac, tab = self.k["PC"], self.k["Ultrabook"], self.k["Tablet"]
        time.sleep(1.1)                                            # certificate times are whole seconds
        self.pair("Tablet", "Ultrabook")
        self.assertTrue(wait(lambda: {d["name"] for d in mac.own_status()["devices"]} == {"PC", "Ultrabook", "Tablet"}))
        self.assertTrue(wait(lambda: {d["name"] for d in pc.own_status()["devices"]} == {"PC", "Ultrabook", "Tablet"}))
        self.assertTrue(wait(lambda: len(tab.own_status()["devices"]) == 3))
        self.assertEqual(tab.own.group(), mac.account.id)


class Invitations(unittest.TestCase):
    """Devices that are no neighbors yet: QR text (carries the address) and short code, plus the wallet binding."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        pc = make_config(o, "PC", 18710, listen=[{"host": "127.0.0.1", "port": 18681, "kind": "wifi"}])
        phone = make_config(o, "Phone", 18711)
        mac = make_config(o, "Ultrabook", 18712, connect=[{"host": "127.0.0.1", "port": 18681, "kind": "wifi"}])
        stranger = make_config(o, "Stranger", 18713, connect=[{"host": "127.0.0.1", "port": 18681, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Phone", phone), ("Ultrabook", mac), ("Stranger", stranger))}
        for x in cls.k.values():
            x.start()
        assert wait(lambda: len(cls.k["PC"].links) == 2)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_0_preview_names_the_inviter_and_joins_nothing(self):
        """Security audit 6373 D5 (task 3812): before a scanned or pasted code joins, the page asks «Join the devices of
        <name>?». own_preview reads the invitation without joining: the inviter's id and name (a neighbour's real name,
        otherwise its anonymous BYTE name), whether it is reachable; a short code names nobody, only how many neighbours
        would be asked. Nothing is paired and no request is made by the preview."""
        from mesh import anonname
        pc, phone, mac = self.k["PC"], self.k["Phone"], self.k["Ultrabook"]
        inv = pc.own_invite(True)
        p = phone.own_preview(inv["text"])            # the Phone is no neighbour of the PC: only what the code says
        self.assertEqual((p["kind"], p["device"], p["short"]), ("qr", pc.signing_key.id, pc.signing_key.id[:8]))
        self.assertEqual(p["name"], anonname.anon(pc.signing_key.id))
        self.assertFalse(p["known"] or p["reachable"] or p["member"])
        self.assertEqual(p["addresses"], ["127.0.0.1:18681"])
        q = mac.own_preview(inv["link"])              # the Ultrabook is linked to the PC: its real name, reachable
        self.assertEqual((q["name"], q["known"], q["reachable"]), ("PC", True, True))
        self.assertEqual(phone.own_preview("k7mp-2xqa"), {"kind": "code", "neighbors": 0})
        self.assertEqual(mac.own_preview("K7MP-2XQA")["kind"], "code")
        with self.assertRaises(ValueError):
            pc.own_preview(inv["text"])               # the own invitation
        with self.assertRaises(ValueError):
            phone.own_preview("hello")
        time.sleep(0.5)
        self.assertEqual(pc.own_status()["requests"], [])
        self.assertEqual(phone.own_status()["waiting"], [])
        self.assertEqual(pc.own_status()["devices"], [])

    def test_1_qr_joins_a_device_that_is_not_a_neighbor(self):
        pc, phone = self.k["PC"], self.k["Phone"]
        self.assertNotIn(pc.signing_key.id, phone.links)
        inv = pc.own_invite(True)
        self.assertTrue(inv["text"].startswith("byte-own:1:" + pc.signing_key.id))
        # the same invitation as a link (task cb9a): opened on the phone it joins like the QR text, nothing typed
        self.assertTrue(inv["link"].startswith("byte://own/1/" + pc.signing_key.id + "/"))
        self.assertEqual(inv["link"].rsplit("/", 1)[1], inv["text"].rsplit(":", 1)[1])
        phone.own_join(inv["link"])
        self.assertTrue(wait(lambda: {d["name"] for d in pc.own_status()["devices"]} == {"PC", "Phone"}))
        self.assertTrue(wait(lambda: len(phone.own_status()["devices"]) == 2))
        self.assertEqual(phone.own.group(), pc.account.id)         # the group is the wallet of the inviting device
        self.assertEqual(phone.own_status()["wallet"], pc.account.id)
        # single use: the same QR does not let a second device in
        self.k["Stranger"].own_join(inv["text"])
        time.sleep(1.5)
        self.assertNotIn("Stranger", {d["name"] for d in pc.own_status()["devices"]})

    def test_2_short_code_needs_the_click_and_only_the_inviter_asks(self):
        pc, mac, stranger = self.k["PC"], self.k["Ultrabook"], self.k["Stranger"]
        inv = pc.own_invite(False)
        self.assertEqual(len(inv["code"]), 9)
        mac.own_join(inv["code"].lower())
        self.assertTrue(wait(lambda: pc.own_status()["requests"]))
        self.assertEqual(pc.own_status()["requests"][0]["name"], "Ultrabook")
        self.assertNotIn("Ultrabook", {d["name"] for d in pc.own_status()["devices"]})   # not paired without the click
        self.assertEqual(stranger.own_status()["requests"], [])                        # other neighbors are not bothered
        pc.own_accept(mac.signing_key.id)
        self.assertTrue(wait(lambda: {d["name"] for d in pc.own_status()["devices"]} == {"PC", "Phone", "Ultrabook"}))
        with self.assertRaises(ValueError):
            mac.own_join("AAA-BB")            # too short

    def test_3_wrong_code_pairs_nothing(self):
        pc, stranger = self.k["PC"], self.k["Stranger"]
        pc.own_invite(False)
        stranger.own_join("ZZZZ-ZZZZ")
        time.sleep(1.5)
        self.assertEqual(pc.own_status()["requests"], [])
        self.assertNotIn("Stranger", {d["name"] for d in pc.own_status()["devices"]})

    def test_4_wallet_proof_checks_from_outside(self):
        from mesh.owndevices import wallet_of
        pc = self.k["PC"]
        certs, _ = pc.own.snapshot()
        self.assertEqual(wallet_of(certs), pc.account.id)
        forged = [dict(c, group=self.k["Stranger"].account.id, by=self.k["Stranger"].account.id) for c in certs if c["root"]]
        self.assertIsNone(wallet_of(forged))                  # a made-up wallet id has no valid root signature

    def test_9_qr_without_an_address_still_pairs_a_neighbor(self):
        """The PC app has no listen address of its own (the QR text carries an empty address list, byte-own:1:<id>::<secret>);
        a neighbor that is already linked must still be able to join with it (task a4bd, 20.12.2026: the real PC refused
        the Ultrabook with «This is not a BYTE invitation»)."""
        pc, stranger = self.k["PC"], self.k["Stranger"]
        self.assertIn(pc.signing_key.id, stranger.links)
        self.assertNotIn("Stranger", {d["name"] for d in pc.own_status()["devices"]})
        addrs = pc._lan_addresses
        pc._lan_addresses = lambda: []
        try:
            inv = pc.own_invite(True)
        finally:
            pc._lan_addresses = addrs
        self.assertIn("::", inv["text"])
        stranger.own_join(inv["text"])
        self.assertTrue(wait(lambda: "Stranger" in {d["name"] for d in pc.own_status()["devices"]}))
        self.assertTrue(wait(lambda: stranger.own.group() == pc.account.id))


if __name__ == "__main__":
    unittest.main()
