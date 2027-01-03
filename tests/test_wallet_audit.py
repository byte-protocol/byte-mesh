"""Wallet audit 22.12.2026 (task eedf): the group of own devices against a stolen member, the rights of foreign apps,
the app budget in one step, and a payment asked twice with the same reference.

python -m unittest tests.test_wallet_audit -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import apps as appsmod  # noqa: E402
from mesh import balance, owndevices  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.crypto import SigningKey, canonical  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402
from mesh.owndevices import OwnDevices  # noqa: E402
from tests.test_core_api import call  # noqa: E402
from tests.test_payment_state import free_port, wait  # noqa: E402


def device(folder, name):
    """One device: node key, account key, its OwnDevices book."""
    node, account = SigningKey(), SigningKey()
    return {"name": name, "node": node, "account": account,
            "own": OwnDevices(os.path.join(folder, name + ".json"), node, account, lambda n=name: n)}


def add(owner, new):
    """`owner` adds `new` the way the nodes do it (own_ask -> grant -> accept_grant -> own_done)."""
    nonce = "n" + new["name"]
    new["own"].ask(owner["node"].id, nonce)
    owner["own"].asked_by(new["node"].id, new["name"], "test", nonce)
    cert, certs, revokes = owner["own"].grant(new["node"].id)
    cert = new["own"].accept_grant(cert, certs, revokes, owner["node"].id)
    owner["own"].merge([cert], [])
    return cert


def sync(*devs):
    """Every device hands its certificates and revocations to every other one (own_sync), until nothing moves."""
    moved = True
    while moved:
        moved = False
        for a in devs:
            certs, revokes = list(a["own"].certs), list(a["own"].revokes)
            for b in devs:
                if b is not a and b["own"].merge(certs, revokes):
                    moved = True


def forged_cert(signer, group, dev, by, t, root=False):
    body = {"group": group, "device": dev.id, "name": "x", "os": "test", "by": by.id, "t": t, "root": root}
    c = dict(body, sig_by=by.sign(b"BYTE-own-add|" + canonical(body)), sig_dev=dev.sign(b"BYTE-own-join|" + canonical(body)))
    if root:
        c["sig_root"] = dev.sign(b"BYTE-own-root|" + canonical(body))
    return c


def forged_revoke(by, group, dev_id, t):
    body = {"group": group, "device": dev_id, "by": by.id, "t": t}
    return dict(body, sig=by.sign(b"BYTE-own-revoke|" + canonical(body)))


def names(d):
    return sorted(c["name"] for c in d["own"].members().values())


class StolenDevice(unittest.TestCase):
    """PC opens the group (first device = the wallet), adds Phone and Tablet. Then the Phone is stolen."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-own-audit-")
        self.pc, self.phone, self.tab = (device(self.folder, n) for n in ("PC", "Phone", "Tablet"))
        add(self.pc, self.phone)
        add(self.pc, self.tab)
        sync(self.pc, self.phone, self.tab)
        for d in (self.pc, self.phone, self.tab):
            self.assertEqual(names(d), ["PC", "Phone", "Tablet"])
        self.assertTrue(self.pc["own"].is_root())
        self.assertFalse(self.phone["own"].is_root())

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_1_a_member_cannot_certify_itself_not_even_far_in_the_future(self):
        g = self.pc["own"].group()
        for t in (int(time.time()), int(time.time()) + 10 ** 6):
            c = forged_cert(self.phone["node"], g, self.phone["node"], self.phone["node"], t)
            self.assertFalse(self.pc["own"].merge([c], []))
            self.assertFalse(self.phone["own"].merge([c], []))   # not even in its own book
        self.assertEqual(len(self.pc["own"].certs), 3)

    def test_2_only_the_first_device_removes_and_a_thief_cannot_throw_the_pc_out(self):
        g = self.pc["own"].group()
        with self.assertRaises(ValueError) as e:
            self.phone["own"].revoke(self.tab["node"].id)
        self.assertIn("Only the device that opened this group", str(e.exception))
        # the thief forges a revocation of the PC and of the tablet by hand
        for victim in (self.pc, self.tab):
            r = forged_revoke(self.phone["node"], g, victim["node"].id, int(time.time()))
            self.pc["own"].merge([], [r])
            self.tab["own"].merge([], [r])
        sync(self.pc, self.phone, self.tab)
        for d in (self.pc, self.phone, self.tab):
            self.assertEqual(names(d), ["PC", "Phone", "Tablet"], "a revocation by a non-first device counts nothing")

    def test_3_the_pc_removes_the_stolen_phone_for_good(self):
        g = self.pc["own"].group()
        self.pc["own"].revoke(self.phone["node"].id)
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.pc), ["PC", "Tablet"])
        self.assertEqual(names(self.tab), ["PC", "Tablet"])
        self.assertEqual(names(self.phone), [], "the removed device is out of the group")
        # the thief tries to come back: a certificate by the tablet (not the first device) is forged with the phone's
        # consent only, or the thief adds a device of its own; nothing of it counts anywhere
        later = int(time.time()) + 100
        back = forged_cert(self.tab["node"], g, self.phone["node"], self.tab["node"], later)
        laptop = SigningKey()
        own_dev = forged_cert(self.phone["node"], g, laptop, self.phone["node"], later)
        for d in (self.pc, self.tab, self.phone):
            d["own"].merge([back, own_dev], [])
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.pc), ["PC", "Tablet"])
        self.assertEqual(names(self.tab), ["PC", "Tablet"])
        self.assertEqual(names(self.phone), [])
        # whatever order the revocations arrive in: the same group everywhere (tablet got the PC's revoke last)
        fresh = device(self.folder, "Fresh")
        add(self.pc, fresh)
        sync(self.pc, self.tab, fresh)
        self.assertEqual(names(fresh), ["Fresh", "PC", "Tablet"])

    def test_4_a_device_leaves_by_itself_and_the_first_device_does_not(self):
        self.tab["own"].leave()
        self.assertEqual(names(self.tab), [])
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.pc), ["PC", "Phone"])
        self.assertEqual(names(self.phone), ["PC", "Phone"])
        with self.assertRaises(ValueError):
            self.pc["own"].leave()
        # and it may be added again later by the first device (certificate newer than its leaving)
        time.sleep(1.1)
        add(self.pc, self.tab)
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.phone), ["PC", "Phone", "Tablet"])

    def test_5_only_the_first_device_adds(self):
        other = device(self.folder, "Watch")
        other["own"].ask(self.phone["node"].id, "n1")
        self.phone["own"].asked_by(other["node"].id, "Watch", "test", "n1")
        with self.assertRaises(ValueError) as e:
            self.phone["own"].grant(other["node"].id)
        self.assertIn("Only the device that opened this group adds devices: PC", str(e.exception))
        self.assertEqual(names(self.phone), ["PC", "Phone", "Tablet"])

    def test_6_certificates_of_strangers_and_of_the_future_fill_nothing(self):
        n = len(self.pc["own"].certs)
        stranger = device(self.folder, "Stranger")
        s2 = device(self.folder, "Stranger2")
        add(stranger, s2)   # a real group of somebody else
        self.assertFalse(self.pc["own"].merge(stranger["own"].certs, stranger["own"].revokes))
        # a root certificate of the own group dated far ahead (the PC's own key, a wrong clock): refused
        g = self.pc["own"].group()
        far = forged_cert(self.pc["node"], g, SigningKey(), self.pc["node"], int(time.time()) + 10 ** 6)
        self.assertFalse(self.pc["own"].merge([far], []))
        self.assertEqual(len(self.pc["own"].certs), n)
        # a device without a group takes only a chain made for itself
        lone = device(self.folder, "Lone")
        self.assertFalse(lone["own"].merge(self.pc["own"].certs, []))
        self.assertEqual(lone["own"].members(), {})

    def test_8_a_flood_of_revocations_cannot_hide_the_real_one(self):
        """The stolen phone pushes hundreds of self-signed revocations; the PC's real one must still reach the tablet
        (found by the verifier: the sync message kept the first 200 only)."""
        g = self.pc["own"].group()
        junk = [forged_revoke(self.phone["node"], g, self.tab["node"].id, 1000 + i) for i in range(400)]
        junk += [forged_revoke(self.phone["node"], g, self.phone["node"].id, 2000 + i) for i in range(400)]   # «leaving» 400 times
        self.pc["own"].merge([], junk)
        self.tab["own"].merge([], junk)
        self.assertLessEqual(len(self.pc["own"].revokes), 1, "at most the newest self-revocation of the phone is kept")
        self.assertEqual(names(self.tab), ["PC", "Tablet"] if self.pc["own"].revokes else ["PC", "Phone", "Tablet"])
        time.sleep(1.1)
        self.pc["own"].revoke(self.phone["node"].id)
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.tab), ["PC", "Tablet"])
        self.assertEqual(names(self.pc), ["PC", "Tablet"])
        self.assertLessEqual(len(self.tab["own"].certs), 6)
        self.assertLessEqual(len(self.tab["own"].revokes), 3)

    def test_9_after_leaving_a_device_opens_or_joins_another_group(self):
        """The PC is lost for good: the tablet leaves and opens a new group, the phone joins it."""
        self.tab["own"].leave()
        self.phone["own"].leave()
        sync(self.pc, self.phone, self.tab)
        self.assertEqual(names(self.tab), [])
        add(self.tab, self.phone)        # the tablet opens a new group (it is the first device there) and adds the phone
        self.assertTrue(self.tab["own"].is_root())
        self.assertEqual(names(self.tab), ["Phone", "Tablet"])
        self.assertEqual(names(self.phone), ["Phone", "Tablet"])
        self.assertEqual(self.tab["own"].group(), self.tab["account"].id)
        # the old group's sync reaches them still: it changes nothing
        self.tab["own"].merge(self.pc["own"].certs, self.pc["own"].revokes)
        self.assertEqual(names(self.tab), ["Phone", "Tablet"])
        self.assertEqual(names(self.pc), ["PC"])

    def test_10_a_clock_far_ahead_is_said_not_swallowed(self):
        new = device(self.folder, "Watch")
        new["own"].ask(self.pc["node"].id, "n9")
        self.pc["own"].asked_by(new["node"].id, "Watch", "test", "n9")
        cert, certs, revokes = self.pc["own"].grant(new["node"].id)
        cert = dict(cert, t=cert["t"] + 2 * owndevices.FUTURE_SKEW)   # the PC's clock two hours ahead
        body = {k: cert[k] for k in ("group", "device", "name", "os", "by", "t", "root")}
        cert["sig_by"] = self.pc["node"].sign(b"BYTE-own-add|" + canonical(body))
        with self.assertRaises(ValueError) as e:
            new["own"].accept_grant(cert, certs, revokes, self.pc["node"].id)
        self.assertIn("ahead of this device's clock", str(e.exception))
        self.assertEqual(names(new), [])

    def test_7_the_proof_of_an_invitation_is_compared_in_constant_time_and_still_works(self):
        secret = self.pc["own"].invite(qr=True)
        proof = owndevices.invite_proof(secret, "nonce1", self.tab["node"].id)
        self.assertEqual(self.pc["own"].check_invite("nonce1", self.tab["node"].id, proof), (secret, True))
        self.assertIsNone(self.pc["own"].check_invite("nonce1", self.tab["node"].id, "0" * len(proof)))
        self.assertIsNone(self.pc["own"].check_invite("nonce1", self.tab["node"].id, None))


class AppRights(unittest.TestCase):
    """What a foreign app with a token of its own may call (mesh/apps.py)."""

    def test_handing_over_the_device_is_the_owner_s_alone(self):
        full = appsmod.clean_rights({"settings": True, "services": True, "send": True, "pay": {"on": True}})
        for path in ("/api/own/invite", "/api/own/remove", "/api/own/leave", "/api/update/follow", "/api/update/install",
                     "/api/stake", "/api/identity/mount", "/api/wallet/submit", "/api/place", "/api/apps/approve", "/api/genesis"):
            self.assertEqual(appsmod.group_of(path, "POST"), "owner", path)
            self.assertFalse(appsmod.allowed(full, "POST", path)[0], path)
        self.assertEqual(appsmod.group_of("/api/own", "GET"), "owner")       # the own devices with their addresses
        self.assertFalse(appsmod.allowed(full, "GET", "/api/own")[0])

    def test_reading_stays_reading_and_a_post_on_a_read_path_needs_settings(self):
        ro = appsmod.clean_rights({})
        for path in ("/api/update", "/api/place", "/api/wallet/balance", "/api/hotspot", "/api/status", "/api/events"):
            self.assertEqual(appsmod.group_of(path, "GET"), "read", path)
            self.assertTrue(appsmod.allowed(ro, "GET", path)[0], path)
        self.assertEqual(appsmod.group_of("/api/hotspot", "POST"), "settings")
        self.assertFalse(appsmod.allowed(ro, "POST", "/api/hotspot")[0])
        st = appsmod.clean_rights({"settings": True})
        self.assertTrue(appsmod.allowed(st, "POST", "/api/hotspot")[0])
        self.assertTrue(appsmod.allowed(st, "POST", "/api/settings")[0])
        self.assertTrue(appsmod.allowed(st, "POST", "/api/place/sign")[0])
        self.assertEqual(appsmod.group_of("/api/pay", "POST"), "pay")
        self.assertEqual(appsmod.group_of("/api/send", "POST"), "send")
        self.assertEqual(appsmod.group_of("/api/chat", "POST"), "service")

    def test_budget_is_checked_and_booked_in_one_step_and_given_back(self):
        folder = tempfile.mkdtemp(prefix="byte-apps-audit-")
        try:
            a = appsmod.Apps(os.path.join(folder, "apps.json"))
            r = a.pair_request("Shop", {"pay": {"on": True, "per_day": 100, "per_call": 60}}, "s" * 16)
            a.approve(r["id"])
            pid = r["id"]
            self.assertEqual(a.reserve(pid, 60), (True, ""))
            ok, why = a.reserve(pid, 60)
            self.assertFalse(ok)
            self.assertIn("daily limit", why)
            a.release(pid, 60)           # the first payment failed: budget back
            self.assertEqual(a.reserve(pid, 60), (True, ""))
            self.assertEqual(a.view()["apps"][0]["spent_today"], 60)
            ok, why = a.reserve(pid, 61)
            self.assertIn("at most 60", why)
            a.release(pid, 10 ** 9)       # never below zero
            self.assertEqual(a.view()["apps"][0]["spent_today"], 0)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class PaymentReference(unittest.TestCase):
    """P pays A over a direct link: the same `ref` asked twice is ONE payment; an app sees its own messages only."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-payref-")
        cls.nodes = {}
        port = free_port()
        for name in ("A", "P"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "4a" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False,
                 "app_port": free_port(), "listen": [{"host": "127.0.0.1", "port": port, "kind": "wifi"}] if name == "A" else [],
                 "connect": [] if name == "A" else [{"host": "127.0.0.1", "port": port, "kind": "wifi"}],
                 "nearby": {"interval": 1, "allowed": [], "on": False}, "contacts_only": False, "lab_loopback": True,
                 "witnesses": 3, "keys_at_rest": "plain", "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            path = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(path, "w"))
            cls.nodes[name] = Node(path)
        g = create_genesis("BYTE-payref-test", [[cls.nodes["P"].account.id, 100000], [cls.nodes["A"].account.id, 100000]])
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.start()
        cls.port = cls.nodes["A"].cfg["app_port"]
        cls.s = app_server(cls.nodes["A"])
        import threading
        threading.Thread(target=cls.s.serve_forever, daemon=True).start()
        a, p = cls.nodes["A"], cls.nodes["P"]
        assert wait(lambda: a.signing_key.id in p.topo and p.topo.get(a.signing_key.id, {}).get("account"), 30)

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_the_same_reference_pays_once(self):
        a, p = self.nodes["A"], self.nodes["P"]
        r1 = p.pay(a.signing_key.id, 30000, ref="order:1")
        self.assertIn(r1["stat"]["state"], (balance.SECURE, balance.OFFLINE), r1)
        self.assertNotIn("repeat", r1["stat"])
        self.assertEqual(p.ledger.available(), 70000)
        r2 = p.pay(a.signing_key.id, 30000, ref="order:1")   # the app asks again (lost answer, a second tap)
        self.assertTrue(r2["stat"]["repeat"])
        self.assertEqual(r2["stat"]["rid"], r1["stat"]["rid"])
        self.assertEqual(r2["stat"]["state"], r1["stat"]["state"])
        self.assertEqual(p.ledger.available(), 70000, "no second payment")
        self.assertEqual(p.pay_out[r1["stat"]["rid"]]["ref"], "order:1")
        r3 = p.pay(a.signing_key.id, 30000, ref="order:2")   # another reference: another payment
        self.assertNotIn("repeat", r3["stat"])
        self.assertEqual(p.ledger.available(), 40000)
        r4 = p.pay(a.signing_key.id, 30000)                   # without a reference: as before
        self.assertEqual(p.ledger.available(), 10000)
        self.assertNotIn("ref", p.pay_out[r4["stat"]["rid"]])
        # a reference on its way is refused instead of paid twice
        p._pay_inflight.add("order:3")
        with self.assertRaises(ValueError):
            p.pay(a.signing_key.id, 1000, ref="order:3")
        p._pay_inflight.discard("order:3")

    def test_2_an_app_reads_its_own_messages_only(self):
        a = self.nodes["A"]
        ids = {}
        for name in ("Shop", "Poll"):
            secret = "s" * 16
            code, _, r = call(self.port, "/api/apps/pair", {"name": name, "rights": {"kinds": [name.lower()]}, "secret": secret}, plain=True)
            self.assertEqual(code, 200, r)
            code, _, v = call(self.port, "/api/apps/approve", {"id": r["id"]})
            self.assertEqual(code, 200, v)
            code, _, c = call(self.port, "/api/apps/pair", {"id": r["id"], "secret": secret}, plain=True)
            ids[name] = (r["id"], c["token"])
        a.event("app_message", "for the shop", app=ids["Shop"][0], kind="shop", body={"order": 1})
        a.event("app_message", "for the poll", app=ids["Poll"][0], kind="poll", body={"vote": "a"})
        a.event("sent", "Payment 1.00 to X", amount=100, state=balance.SECURE)
        for name, other in (("Shop", "Poll"), ("Poll", "Shop")):
            aid, tok = ids[name]
            code, _, ev = call(self.port, "/api/events?since=0", token=tok, app=aid)
            self.assertEqual(code, 200, ev)
            msgs = [e for e in ev["events"] if e["type"] == "app_message"]
            self.assertEqual([e["app"] for e in msgs], [aid], f"{name} sees only its own message")
            self.assertTrue(any(e["type"] == "sent" for e in ev["events"]), "other events stay visible")
        code, _, ev = call(self.port, "/api/events?since=0")   # the owner sees everything
        self.assertEqual(len([e for e in ev["events"] if e["type"] == "app_message"]), 2)
        # an app with the right «settings» may not hand the device to somebody else
        code, _, r = call(self.port, "/api/apps/pair", {"name": "Tool", "rights": {"settings": True}, "secret": "t" * 16}, plain=True)
        call(self.port, "/api/apps/approve", {"id": r["id"]})
        _, _, c = call(self.port, "/api/apps/pair", {"id": r["id"], "secret": "t" * 16}, plain=True)
        for path, body in (("/api/own/invite", {"qr": True}), ("/api/stake", {"amount": 100}), ("/api/update/follow", {"id": "x"}),
                           ("/api/own", None)):
            code, _, e = call(self.port, path, body, token=c["token"], app=r["id"])
            self.assertEqual(code, 403, (path, e))
        code, _, e = call(self.port, "/api/settings", {"wage": 100}, token=c["token"], app=r["id"])
        self.assertNotEqual(code, 403, e)

    def test_3_an_app_s_budget_is_charged_once_per_payment(self):
        a, p = self.nodes["A"], self.nodes["P"]
        self.assertTrue(wait(lambda: p.signing_key.id in a.topo and a.topo.get(p.signing_key.id, {}).get("account"), 30))
        code, _, r = call(self.port, "/api/apps/pair", {"name": "Shop2", "rights": {"pay": {"on": True, "per_day": 50000, "per_call": 30000}},
                                                        "secret": "p" * 16}, plain=True)
        call(self.port, "/api/apps/approve", {"id": r["id"]})
        _, _, c = call(self.port, "/api/apps/pair", {"id": r["id"], "secret": "p" * 16}, plain=True)
        tok, aid = c["token"], r["id"]
        spent = lambda: next(x["spent_today"] for x in a.apps.view()["apps"] if x["id"] == aid)
        code, _, e = call(self.port, "/api/pay", {"to": p.signing_key.id, "amount": 30000, "ref": "shop:1"}, token=tok, app=aid)
        self.assertEqual(code, 200, e)
        self.assertEqual(spent(), 30000)
        code, _, e = call(self.port, "/api/pay", {"to": p.signing_key.id, "amount": 30000, "ref": "shop:1"}, token=tok, app=aid)
        self.assertEqual(code, 200, e)
        self.assertTrue(e["stat"]["repeat"])
        self.assertEqual(spent(), 30000, "a repeat costs no budget")
        code, _, e = call(self.port, "/api/pay", {"to": "no-such-device", "amount": 10000, "ref": "shop:2"}, token=tok, app=aid)
        self.assertEqual(code, 400, e)
        self.assertEqual(spent(), 30000, "a refused payment costs no budget")
        code, _, e = call(self.port, "/api/pay", {"to": p.signing_key.id, "amount": 30000, "ref": "shop:3"}, token=tok, app=aid)
        self.assertEqual(code, 403, e)   # the daily limit (50000) holds
        self.assertIn("daily limit", e["error"])
        self.assertEqual(a.ledger.available(), 70000)


if __name__ == "__main__":
    unittest.main()
