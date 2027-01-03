"""Contacts with friend requests (mesh/contacts.py, docs/CONTACTS.md): real nodes on 127.0.0.1, no speaker, no microphone.

- request to a device nearby, accept -> both sides accepted; decline; withdraw; block (later requests dropped silently);
- the core refuses calls of non-contacts (incoming invite dropped, outgoing start refused); after acceptance the call rings;
- chat of a non-contact is not delivered, chat after acceptance arrives;
- QR contact code: the scan makes both contacts at once; own devices count as contacts;
- spam guard: at most 5 requests per sender per hour; profile name + picture (max 64 kB); Phone way default off.
Mechanics only: these nodes ask no fee and keep their test names (`lab_names`); the fee, the declined state, «Visible to
people nearby» and the anonymous names are in tests/test_contact_fee.py.

python -I -X utf8 -m unittest tests.test_contacts -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import contacts as contactsmod, nearby  # noqa: E402
from mesh.call import audio as audiomod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_calls import free_port, wait  # noqa: E402

WAYS = ["wifi", "lan", "bluetooth"]


class Contacts(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-contacts-")
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.running = False
            n.calls.running = False
            if n.calls.call:
                try:
                    n.calls.hangup()
                except ValueError:
                    pass
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def node(self, name):
        c = {"name": name, "data_dir": os.path.join(self.folder, name), "join_key": "45" * 32, "token": "t",
             "app_port": free_port(), "price": 0, "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": WAYS},
             "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
             "lab_names": True, "lab_loopback": True}
        p = os.path.join(self.folder, name + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(c, f)
        n = Node(p)
        n.nearby.drivers = {w: nearby.ExternalDriver(w) for w in WAYS + ["call", "mobile"]}
        n.calls.audio_factory = lambda role: audiomod.LoopAudio()
        n.contact_book.set_profile(fee=0)      # no balance in these tests: requests are free here
        self.nodes.append(n)
        return n

    def pair(self, a, b):
        port = free_port()
        b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})

    def start(self, a, b):
        places = {n.account.id: "L:" + n.name for n in self.nodes}   # relays only with a verified chip (22.12.2026): lab places
        for n in self.nodes:
            n.cfg["lab_places"] = places
            n.online = True
            n.start()
        self.assertTrue(wait(lambda: b.signing_key.id in a.links and a.links[b.signing_key.id].open and
                             a.signing_key.id in b.links and b.calls.route_to(a.signing_key.id) and
                             a.calls.route_to(b.signing_key.id), 20))

    def two(self):
        a, b = self.node("PC"), self.node("Ultrabook")
        self.pair(a, b)
        self.start(a, b)
        return a, b

    def befriend(self, a, b):
        a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        b.contacts_action("accept", a.signing_key.id)
        self.assertTrue(wait(lambda: a.contact_book.state(b.signing_key.id) == "accepted"))

    # ----------------------------------------------------------------
    def test_request_accept_and_lists(self):
        a, b = self.two()
        st = a.contacts_status()
        self.assertNotIn("near", st)          # no list of people nearby (owner 15.12. 01:26), the link stays as transport
        with self.assertRaises(ValueError):
            b.set_visible(5)
        self.assertEqual(st["contacts"], [])
        a.contacts_request(dev=b.signing_key.id)
        self.assertEqual(a.contacts_status()["outgoing"][0]["name"], "Ultrabook")
        self.assertTrue(wait(lambda: b.contacts_status()["incoming"]))
        self.assertEqual(b.contacts_status()["incoming"][0]["name"], "PC")
        b.contacts_action("accept", a.signing_key.id)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(b.signing_key.id)))
        sa, sb = a.contacts_status(), b.contacts_status()
        self.assertEqual([c["name"] for c in sa["contacts"]], ["Ultrabook"])
        self.assertEqual([c["name"] for c in sb["contacts"]], ["PC"])
        # this device is never its own contact (task 4c8f, G19): an entry under the own id stays out of every list
        a.contact_book._set(a.signing_key.id, "accepted", name="PC")
        sa = a.contacts_status()
        self.assertEqual([c["name"] for c in sa["contacts"]], ["Ultrabook"])
        self.assertNotIn(a.signing_key.id, [c["id"] for c in sa["contacts"] + sa["incoming"] + sa["outgoing"]])
        self.assertTrue(sa["contacts"][0]["online"])
        self.assertEqual(sa["contacts"][0]["ways"], ["wifi"])
        self.assertEqual(sa["incoming"] + sa["outgoing"], [])

    def test_cut_id_and_accepted_contact_make_no_request(self):
        """The owner's PC 1.1.2027 (task c716): two requests to «3437b9d45c05» / «fe28f9756021» (cut ids of accepted
        contacts) stood under «Your requests» as «Not delivered» after 1372 tries in 7 days."""
        a, b = self.two()
        with self.assertRaises(ValueError):
            a.contacts_request(dev=b.signing_key.id[:12])
        self.assertEqual(a.contacts_status()["outgoing"], [])
        self.befriend(a, b)
        with self.assertRaises(ValueError):
            a.contacts_request(dev=b.signing_key.id)
        self.assertEqual(a.contacts_status()["outgoing"], [])
        # such an entry left in the book by an older node is gone at the next start
        a.contact_book._set(b.signing_key.id[:12], "pending_out", name="cut")
        book = contactsmod.ContactBook(a.contact_book.path, lambda: "PC")
        self.assertNotIn(b.signing_key.id[:12], book.items)
        self.assertEqual(book.state(b.signing_key.id), "accepted")

    def test_decline_withdraw_remove(self):
        a, b = self.two()
        a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        b.contacts_action("decline", a.signing_key.id)
        self.assertTrue(wait(lambda: a.contact_book.state(b.signing_key.id) == "declined"))   # kept: no second request
        self.assertEqual(b.contact_book.state(a.signing_key.id), "declined")
        with self.assertRaises(ValueError):
            a.contacts_request(dev=b.signing_key.id)
        b.contacts_action("unblock", a.signing_key.id)            # «Allow again» on both sides
        a.contacts_action("unblock", b.signing_key.id)
        # withdraw: the asked side forgets the request
        a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        a.contacts_action("decline", b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) is None))
        # remove an accepted contact: gone on both sides
        self.befriend(a, b)
        b.contacts_action("remove", a.signing_key.id)
        self.assertTrue(wait(lambda: a.contact_book.state(b.signing_key.id) is None))

    def test_blocked_requests_dropped_silently(self):
        a, b = self.two()
        a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        b.contacts_action("block", a.signing_key.id)
        self.assertEqual(b.contacts_status()["blocked"][0]["name"], "PC")
        self.assertTrue(wait(lambda: a.contact_book.state(b.signing_key.id) is None))   # told "removed", not "blocked"
        a.contacts_request(dev=b.signing_key.id)
        time.sleep(1.0)
        self.assertEqual(b.contact_book.state(a.signing_key.id), "blocked")
        self.assertEqual(b.contacts_status()["incoming"], [])
        self.assertEqual(a.contact_book.state(b.signing_key.id), "pending_out")       # no answer, no hint
        # blocked: no call either way
        with self.assertRaises(ValueError):
            b.calls.start(a.signing_key.id)
        b.contacts_action("unblock", a.signing_key.id)
        self.assertIsNone(b.contact_book.state(a.signing_key.id))

    def test_core_refuses_call_of_non_contact_and_rings_after_accept(self):
        a, b = self.two()
        with self.assertRaises(ValueError) as e:      # outgoing: refused in the core
            a.calls.start(b.signing_key.id)
        self.assertIn("contacts", str(e.exception))
        # a caller without the gate (old or modified node) invites anyway: the callee's core drops it, nothing rings
        a.cfg["contacts_only"] = False
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.refused >= 1, 5))
        self.assertIsNone(b.calls.call)
        self.assertTrue(wait(lambda: a.calls.call is None, 15))          # it never rang: "not reachable" after 10 s
        self.assertEqual(a.calls.history[0]["reason"], "not reachable")
        a.cfg["contacts_only"] = True
        self.befriend(a, b)
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        self.assertTrue(wait(lambda: a.calls.call.state == "ringing"))
        a.calls.hangup()

    def test_chat_only_between_contacts(self):
        a, b = self.two()
        with self.assertRaises(ValueError):
            a.send_chat(b.signing_key.id, "hello stranger")
        a.cfg["contacts_only"] = False                 # a sender without the gate: the receiver does not deliver it
        a.send_chat(b.signing_key.id, "hello stranger")
        time.sleep(2)
        self.assertFalse([c for c in b.chat if c["direction"] == "in"])
        a.cfg["contacts_only"] = True
        self.befriend(a, b)
        a.send_chat(b.signing_key.id, "hello friend")
        self.assertTrue(wait(lambda: [c for c in b.chat if c["direction"] == "in" and c["text"] == "hello friend"]))

    def test_chat_delivered_read_kept_and_failed(self):
        """owner 14.12.: messages between his devices did not arrive. Sent -> delivered -> read is visible on the sender,
        the same message id never arrives twice, the chat survives a restart, a message to a device that does not take it
        says «not delivered» instead of waiting forever."""
        a, b = self.two()
        self.befriend(a, b)
        r = a.send_chat(b.signing_key.id, "hello Ultrabook", mid="m1")
        self.assertEqual((r["state"], r["mid"]), ("delivered", "m1"))
        self.assertTrue(wait(lambda: [c for c in b.chat if c["direction"] == "in" and c.get("mid") == "m1"]))
        self.assertEqual(a.send_chat(b.signing_key.id, "hello Ultrabook", mid="m1")["state"], "delivered")   # asked twice: one copy
        self.assertEqual(len([c for c in a.chat if c.get("mid") == "m1"]), 1)
        self.assertEqual(b.chat_read(a.signing_key.id), {"read": 1})
        self.assertTrue(wait(lambda: [c for c in a.chat if c.get("mid") == "m1" and c.get("read")]))
        self.assertFalse(b.read_out)
        r = b.send_chat(a.signing_key.id, "hello PC, back", mid="m2")     # and back
        self.assertEqual(r["state"], "delivered")
        self.assertTrue(wait(lambda: [c for c in a.chat if c["direction"] == "in" and c["text"] == "hello PC, back"]))
        self.assertEqual([c["mid"] for c in a.chat_list(b.signing_key.id)["chat"]], ["m1", "m2"])
        kept = json.load(open(os.path.join(b.data_dir, "chat.json"), encoding="utf-8"))["chat"]
        self.assertEqual([c["mid"] for c in kept], ["m1", "m2"])                       # kept for a restart
        b.contact_book.block(a.signing_key.id, "PC")       # b blocked a silently (own devices: only a block stops them)
        r = a.send_chat(b.signing_key.id, "are you there?", mid="m3")
        self.assertEqual(r["state"], "failed")
        self.assertIn("not a contact", r["note"])
        self.assertNotIn("m3", [c.get("mid") for c in a.outbox])

    def test_chat_waits_for_an_own_device_that_is_off(self):
        a, b = self.two()
        self.befriend(a, b)
        bid = b.signing_key.id
        b.running = False
        for l in list(b.links.values()):
            l.close()
        self.assertTrue(wait(lambda: bid not in a.links or not a.links[bid].open, 20))
        with a.lock:
            a.topo.pop(bid, None)
        r = a.send_chat(bid, "when you are back", mid="w1")
        self.assertEqual(r["state"], "outbox")
        self.assertTrue(r["note"])
        self.assertIn(bid, [c["peer_id"] for c in a.outbox])

    def test_invitation_link_without_address(self):
        """owner 14.12.: an invitation to Copy / Share (WhatsApp, SMS, mail), no server: byte://add/<id>/<secret>, no IP, no
        name in it. Pasted on the other device it makes both contacts, also over a relay (no direct link), single use, kept
        over a restart; pasted while the inviting device is out of reach it waits and goes out when it shows up."""
        a, b, c = self.node("PC"), self.node("Ultrabook"), self.node("Phone B")
        self.pair(a, b)
        self.pair(c, b)
        b.settings({"pause_relay": False, "relay_free": True})   # the Ultrabook in the middle relays, free (no balance here)
        self.start(a, b)
        self.assertTrue(wait(lambda: a.signing_key.id in c.topo and c.signing_key.id in a.topo, 20))
        inv = a.contacts_invite(link=True)
        t = inv["text"]
        self.assertTrue(t.startswith("byte://add/" + a.signing_key.id + "/"))
        self.assertNotIn("127.0.0.1", t)
        self.assertNotIn("PC", t.split("/", 3)[-1])
        self.assertEqual(len(t.split("/")[-1]), 32)
        self.assertEqual(inv["expires_in"], 7 * 86400)
        kept = contactsmod.ContactBook(os.path.join(a.data_dir, "contact-book.json"), lambda: "x")
        self.assertIn(t.split("/")[-1], kept.invites)                             # survives a restart
        with self.assertRaises(ValueError):
            a.contacts_request(text=t)                                            # own invitation
        r = c.contacts_request(text="Join me on BYTE: " + t + " (tap or paste)")   # c and a: no direct link, over b
        self.assertNotIn(a.signing_key.id, c.links)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(c.signing_key.id) and c.contact_book.is_accepted(a.signing_key.id)))
        self.assertIsNone(r.get("note"))
        self.assertEqual(c.contact_book.list()[a.signing_key.id]["name"], "PC")
        self.assertNotIn(t.split("/")[-1], a.contact_book.invites)               # single use
        r = c.send_chat(a.signing_key.id, "hi over the invitation", mid="i1")
        self.assertEqual(r["state"], "delivered")
        # out of reach: the request waits and goes out by itself when the friend shows up
        far = "ab" * 32
        r = c.contacts_request(text="byte://add/" + far + "/" + "A" * 32)
        self.assertIn("Underway, not delivered yet", r["note"])     # never «sent» when it did not arrive (15.12.)
        self.assertEqual(r["request"]["state"], "underway")
        self.assertIn(far, c.contact_book.waiting())
        self.assertEqual(c.contact_book.state(far), "pending_out")
        with self.assertRaises(ValueError):
            c.contacts_request(text="byte://add/1234/ABC")

    def test_request_never_says_sent_before_it_arrived(self):
        """owner 15.12.2026 01:24 (Phone C showed an invitation QR, the Phone A scanned it, the app said «goes out as soon as your
        friend is in reach», nothing arrived): with the Relays default 3 and only one relay in reach the request found no
        route and was tried again silently forever. Now the request says the real state (underway + the reason, with the
        relays that ARE reachable), «Send with 1 relay» delivers it, and only the receiver's confirmation counts."""
        a, b, c = self.node("Phone C"), self.node("Relay"), self.node("Phone A")
        for n in (a, b, c):
            n.cfg.pop("privacy", None)           # the factory setting of the devices: 3 relays
        self.pair(a, b)
        self.pair(c, b)
        b.settings({"pause_relay": False, "relay_free": True})
        self.start(a, b)
        self.assertTrue(wait(lambda: a.signing_key.id in c.topo and c.signing_key.id in a.topo, 20))
        t = a.contacts_invite(link=True)["text"]
        r = c.contacts_request(text=t)
        self.assertEqual(r["request"]["state"], "underway")
        self.assertIn("relays", r["note"])
        self.assertEqual(r["request"]["privacy"]["possible"]["relays"], 1)
        out = c.contacts_status()["outgoing"][0]
        self.assertEqual(out["send"]["state"], "underway")
        self.assertFalse(a.contact_book.state(c.signing_key.id))      # really not there
        self.assertIn(a.signing_key.id, c.contact_book.waiting())     # and still tried again
        r = c.contacts_retry(a.signing_key.id, relays=1)               # the user: «Send with 1 relay»
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(c.signing_key.id) and c.contact_book.is_accepted(a.signing_key.id)))
        self.assertNotIn(a.signing_key.id, c.contact_book.waiting())
        self.assertEqual(c.contacts_status()["contacts"][0]["id"], a.signing_key.id)

    def test_request_confirmed_and_repeated_once(self):
        """A request over the direct link is «delivered» only with the receiver's contact_got; a lost answer is healed by
        the next try (same nonce: counted once, never a second fee), a lost yes comes again."""
        a, b = self.two()
        r = a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        self.assertTrue(wait(lambda: (a.contact_book.items[b.signing_key.id].get("send") or {}).get("state") == "delivered"))
        self.assertNotIn(b.signing_key.id, a.contact_book.waiting())
        n = sum(1 for x in b.contact_book.recent if x[1] == a.signing_key.id)
        # the yes gets lost: b accepts while a does not hear it
        real = b._contact_send

        def lost(*x, **k):
            raise OSError("lost on the way")
        b._contact_send = lost
        b.contacts_action("accept", a.signing_key.id)
        b._contact_send = real
        self.assertEqual(b.contact_book.items[a.signing_key.id]["answer"]["note"], "lost on the way")   # kept (task 6246)
        self.assertEqual(a.contact_book.state(b.signing_key.id), "pending_out")
        w = {"nonce": "feedbeef", "inv": "x"}
        a.contact_book.out_start(b.signing_key.id, w)                 # a tries its request again
        a._out_try(b.signing_key.id, force=True)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(b.signing_key.id)))
        a.contacts_action("remove", b.signing_key.id)
        self.assertTrue(wait(lambda: not b.contact_book.state(a.signing_key.id)))
        r = a.contacts_request(dev=b.signing_key.id)
        self.assertTrue(wait(lambda: b.contact_book.state(a.signing_key.id) == "pending_in"))
        for _ in range(3):      # the same request three more times: counted once there
            b._contact_message(type("L", (), {"id": a.signing_key.id, "peer": {"name": "Phone C"}})(), "contact_req",
                               contactsmod.sign_msg(a.signing_key, {"type": "contact_req", "to": b.signing_key.id,
                                                                    "from": a.signing_key.id, "name": "PC", "pic": "",
                                                                    "nonce": "same1"}))
        self.assertLessEqual(sum(1 for x in b.contact_book.recent if x[1] == a.signing_key.id), n + 3)

    def test_qr_code_makes_both_contacts(self):
        a, b, c = self.node("PC"), self.node("Ultrabook"), self.node("Phone B")
        self.pair(a, b)
        self.pair(c, b)
        self.start(a, b)
        self.assertTrue(wait(lambda: b.signing_key.id in c.links and c.links[b.signing_key.id].open, 20))
        inv = b.contacts_invite(qr=True)
        self.assertTrue(inv["text"].startswith("byte-contact:1:" + b.signing_key.id))
        a.contacts_request(text=inv["text"])
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(b.signing_key.id) and b.contact_book.is_accepted(a.signing_key.id)))
        # a short code: the inviter still confirms
        code = b.contacts_invite(qr=False)["code"]
        c.contacts_request(text=code)
        self.assertTrue(wait(lambda: b.contact_book.state(c.signing_key.id) == "pending_in"))
        self.assertTrue(b.contacts_status()["incoming"][0]["code"])

    def test_own_devices_are_contacts(self):
        a, b = self.two()
        a.own_ask(b.signing_key.id)
        self.assertTrue(wait(lambda: b.own_status()["requests"]))
        b.own_accept(a.signing_key.id)
        self.assertTrue(wait(lambda: a.signing_key.id in b.own.members() and b.signing_key.id in a.own.members()))
        self.assertTrue(a.may_talk(b.signing_key.id))
        st = a.contacts_status()
        self.assertEqual([(c["name"], c["own"]) for c in st["contacts"]], [("Ultrabook", True)])
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        a.calls.hangup()

    def test_rate_limit_profile_phone_way(self):
        a, b = self.two()
        for _ in range(7):
            a.contacts_request(dev=b.signing_key.id)
            a.contacts_action("decline", b.signing_key.id)    # withdraw and ask again
            time.sleep(0.15)
        time.sleep(0.5)
        self.assertEqual(sum(1 for r in b.contact_book.recent if r[1] == a.signing_key.id), contactsmod.PER_SENDER_HOUR)
        p = b.set_profile({"name": "the owner's Mac", "pic": "data:image/png;base64," + "A" * 100})
        self.assertEqual(p["name"], "the owner's Mac")
        with self.assertRaises(ValueError):
            b.set_profile({"pic": "data:image/png;base64," + "A" * contactsmod.PIC_MAX})
        with self.assertRaises(ValueError):
            b.set_profile({"pic": "javascript:alert(1)"})
        pw = a.contacts_status()["phone_way"]
        self.assertFalse(pw["allowed"])
        self.assertEqual(pw["line"], "Needs a phone with a SIM (the app places the call)")   # a computer without a phone line
        self.assertIn("phone_way", a.status())
        a.nearby.set_allowed(WAYS + ["call"])                    # the app's route list cannot switch the phone way on
        self.assertFalse(a.contacts_status()["phone_way"]["allowed"])
        a.phone.set_on(True)                                     # its own switch can (mesh/phone/way.py)
        self.assertTrue(a.contacts_status()["phone_way"]["allowed"])

    def test_forged_and_foreign_messages_ignored(self):
        a, b = self.two()
        l = a.links[b.signing_key.id]
        body = contactsmod.sign_msg(a.signing_key, {"type": "contact_accept", "from": a.signing_key.id, "to": "ff" * 32,
                                                    "name": "PC", "pic": ""})
        l.send(body)                                      # meant for somebody else
        forged = dict(contactsmod.sign_msg(a.signing_key, {"type": "contact_req", "from": a.signing_key.id,
                                                           "to": b.signing_key.id, "name": "PC", "pic": "", "nonce": "1"}),
                      name="Evil")                         # changed after signing
        l.send(forged)
        time.sleep(1)
        self.assertIsNone(b.contact_book.state(a.signing_key.id))


if __name__ == "__main__":
    unittest.main()
