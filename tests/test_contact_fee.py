"""Friend request fee, declined senders, «Visible to people nearby» and anonymous names (owner 14.12.2026 18:50,
docs/CONTACTS.md): three real nodes on 127.0.0.1 with a balance (own genesis), no speaker, no microphone.

- outward only the anonymous BYTE-<word><2 hex>: the owner's name («the owner») never reaches a neighbour or the topology;
- no list of people nearby (gone 15.12.), the profile name and picture never reach a neighbour that is not a contact;
- a stranger's request costs the receiver's price: without the confirmed amount it is refused, with it the receipt travels in
  the request and the fee stays with the receiver, also when it declines; a declined sender gets no second request through;
- invitations (short code) stay free; the price goes out with the offer, a request over a relay pays too;
- BYTE go to anyone (owner 1.1.2027 15:43, lifting «only between contacts» of 14.12. for payments): a stranger's payment
  is taken; only a blocked device is turned away (reason `blocked`) and a blocked person is no recipient;
- a fee that arrives offline is marked «offline» and turns «secure» after the online check.

python -X utf8 -m unittest tests.test_contact_fee -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import anonname, contacts as contactsmod, units  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_payment_fee import free_port, wait  # noqa: E402

FEE = contactsmod.DEFAULT_FEE


class ContactFee(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-contact-fee-")
        self.nodes = {}

    def tearDown(self):
        for n in self.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def net(self, pairs):
        """Nodes Anna, the owner (the receiver, named like the owner on the PC), Relay; `pairs` = direct links."""
        for name in ("Anna", "Alice", "Relay"):
            d = os.path.join(self.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False}, f)   # never the PC's hotspot (byte-testknoten-hotspot)
            c = {"name": name, "data_dir": d, "join_key": "46" * 32, "token": "t", "pause_relay": False, "wage": 0,
                 "app_port": free_port(), "relay_free": True, "listen": [], "connect": [], "lab_loopback": True,
                 "lab_names": False,   # the real thing: anonymous names outward
                 "privacy": {"relays": 0},   # routes as such (the Relays default 3 is tested in tests/test_privacy.py)
                 "nearby": {"interval": 1, "allowed": ["wifi", "lan"], "on": False}}
            p = os.path.join(self.folder, name + ".json")
            json.dump(c, open(p, "w"))
            self.nodes[name] = Node(p)
        for a, b in pairs:
            port = free_port()
            self.nodes[b].cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            self.nodes[a].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        ns = list(self.nodes.values())
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)   # the amounts below are of the new rule; the block says so too (task 44bc)
        g = create_genesis("BYTE-contact-fee-test | units:8", [[x.account.id, 10 * contactsmod.PRESETS[-1]] for x in ns])   # 10 GB each
        for n in ns:
            n.set_genesis(g)
            n.online = True
            n.start()
        everyone = {n.signing_key.id for n in ns}
        self.assertTrue(wait(lambda: all(everyone - {n.signing_key.id} <= set(n.topo) for n in ns), 40), "mesh did not come up")
        return self.nodes["Anna"], self.nodes["Alice"], self.nodes["Relay"]

    def test_names_visibility_fee_decline(self):
        a, m, r = self.net([("Anna", "Alice"), ("Alice", "Relay"), ("Anna", "Relay")])
        mid, aid = m.signing_key.id, a.signing_key.id
        # anonymous outward: the owner's name stays on the device
        self.assertEqual(m.status()["name"], "Alice")
        self.assertEqual(a.links[mid].peer["name"], anonname.anon(mid))
        self.assertEqual(a.topo[mid]["name"], anonname.anon(mid))
        self.assertNotIn("Alice", json.dumps(a.topo) + json.dumps(r.topo) + json.dumps(a.contacts_status()))
        # no list of people nearby (owner 15.12.2026 01:26: it shows who is around and destroys the anonymity): no «near»,
        # no «Visible» switch; the profile name and picture never reach a neighbour that is not a contact
        self.assertNotIn("near", a.contacts_status())
        self.assertNotIn("visible", m.contacts_status())
        with self.assertRaises(ValueError):
            m.set_visible(5)
        m.set_profile({"name": "Daniel M.", "pic": "data:image/png;base64," + "Q" * 40})
        time.sleep(2)
        seen = json.dumps(a.topo) + json.dumps(r.topo) + json.dumps(a.contacts_status()) + json.dumps(a.own_status())
        seen += json.dumps({i: l.peer for i, l in a.links.items()}, default=str)
        self.assertNotIn("Daniel M.", seen)
        self.assertNotIn("Q" * 40, seen)
        self.assertEqual(a.own_status()["near"], [])
        # the price is in the offer: also known for a device that is not visible
        self.assertEqual(a.contacts_price(dev=mid)["fee"], FEE)
        # without the confirmed amount: refused, nothing paid
        b0a, b0m = a.ledger.balance(), m.ledger.balance()
        with self.assertRaises(ValueError) as e:
            a.contacts_request(dev=mid)
        self.assertIn(f"costs {units.fmt(FEE)} BYTE", str(e.exception))
        self.assertIsNone(a.contact_book.state(mid))
        self.assertEqual(a.ledger.balance(), b0a)
        # with it: the fee travels in the request and lands with the receiver as a secure payment
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in"))
        inc = m.contacts_status()["incoming"][0]
        self.assertEqual((inc["fee"]["amount"], inc["fee"]["state"]), (FEE, "secure"))
        self.assertEqual(a.ledger.balance(), b0a - FEE)
        self.assertEqual(m.ledger.balance(), b0m + FEE)
        # declined: the fee stays, the sender is told, a second request is refused on both sides
        m.contacts_action("decline", aid)
        self.assertTrue(wait(lambda: a.contact_book.state(mid) == "declined"))
        self.assertEqual(m.contacts_status()["declined"][0]["by"], "me")
        self.assertEqual(a.contacts_status()["declined"][0]["by"], "them")
        self.assertEqual(m.ledger.balance(), b0m + FEE)
        with self.assertRaises(ValueError):
            a.contacts_request(dev=mid, pay=FEE)
        a.contacts_action("unblock", mid)          # Anna forgets the «declined» and tries anyway: The owner drops it silently
        a.contacts_request(dev=mid, pay=FEE)
        time.sleep(1.5)
        self.assertEqual(m.contact_book.state(aid), "declined")
        self.assertEqual(m.contacts_status()["incoming"], [])
        # The owner allows again: a new request (paid again) gets through and is accepted
        m.contacts_action("unblock", aid)
        a.contacts_action("decline", mid)          # withdraw the dropped one
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in"))
        m.contacts_action("accept", aid)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(mid)))
        self.assertEqual(a.contact_book.list()[mid]["name"], "Daniel M.")       # contacts see the profile name

    def test_payments_to_anyone_blocked_refused_and_free_invitation(self):
        a, m, r = self.net([("Anna", "owner"), ("owner", "Relay")])
        mid, aid, rid = m.signing_key.id, a.signing_key.id, r.signing_key.id
        # BYTE to a stranger (owner 1.1.2027 15:43): Anna is no contact of owner, the payment goes and is taken
        self.assertFalse(m.contact_book.state(aid))
        m0 = m.ledger.balance()
        out = a.pay(mid, 10 * units.UNITS_PER_BYTE)
        self.assertTrue(out["head"].get("accepted"), out["head"])
        self.assertEqual(m.ledger.balance(), m0 + 10 * units.UNITS_PER_BYTE)
        # chat keeps the contact gate: the same stranger's message is not delivered
        self.assertTrue(m.cfg.get("contacts_only", True))
        self.assertFalse(m.may_talk(aid))
        # a blocked device is turned away at the door (reason blocked), and a blocked person is no recipient
        m.contacts_action("block", aid)
        self.assertTrue(wait(lambda: a.account.id in m._blocked_accounts()))
        out = a.pay(mid, 10 * units.UNITS_PER_BYTE)
        self.assertFalse(out["head"].get("accepted"))
        self.assertEqual(out["head"].get("reason"), "blocked")
        self.assertEqual(m.ledger.balance(), m0 + 10 * units.UNITS_PER_BYTE, "nothing more arrived")
        with self.assertRaises(ValueError) as e:
            m.pay(aid, 10 * units.UNITS_PER_BYTE)
        self.assertIn("blocked", str(e.exception))
        m.contacts_action("unblock", aid)
        # an invitation owner handed out (short code) is free
        b0 = a.ledger.balance()
        code = m.contacts_invite(qr=False)["code"]
        a.contacts_request(text=code)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in"))
        self.assertNotIn("fee", m.contacts_status()["incoming"][0])
        self.assertEqual(a.ledger.balance(), b0)
        m.contacts_action("accept", aid)
        self.assertTrue(wait(lambda: a.contact_book.is_accepted(mid) and m.contact_book.is_accepted(aid)))
        self.assertTrue(wait(lambda: a.signing_key.id and a.account.id in m._contact_accounts(), 10))
        b1 = m.ledger.balance()
        out = a.pay(mid, 10 * units.UNITS_PER_BYTE)
        self.assertTrue(out["head"].get("accepted"))
        self.assertEqual(m.ledger.balance(), b1 + 10 * units.UNITS_PER_BYTE)
        # over a relay: Anna -> the owner -> Relay, the request to Relay pays Relay's price
        r.contact_book.set_profile(fee=250 * units.UNITS_PER_BYTE)
        r.seq += 1
        self.assertTrue(wait(lambda: a.contact_price(rid) == 250 * units.UNITS_PER_BYTE, 15))
        self.assertNotIn(rid, a.links)
        b2a, b2r = a.ledger.balance(), r.ledger.balance()
        a.contacts_request(dev=rid, pay=250 * units.UNITS_PER_BYTE)
        self.assertTrue(wait(lambda: r.contact_book.state(aid) == "pending_in"))
        self.assertEqual(r.contacts_status()["incoming"][0]["fee"]["amount"], 250 * units.UNITS_PER_BYTE)
        self.assertTrue(wait(lambda: r.ledger.balance() == b2r + 250 * units.UNITS_PER_BYTE, 10))
        self.assertLessEqual(a.ledger.balance(), b2a - 250 * units.UNITS_PER_BYTE)

    def test_any_price_the_receiver_picks(self):
        """owner 15.12. 19:24: every receiver picks its own price, presets 1 MB-1 GB plus a free field, no upper limit;
        the sender sees it before sending, the receiver checks it on arrival."""
        a, m, r = self.net([("Anna", "Alice"), ("Alice", "Relay")])
        mid, aid = m.signing_key.id, a.signing_key.id
        self.assertEqual(m.contacts_status()["fee"], 10 * contactsmod.MB)          # default 10 MB
        self.assertEqual(m.contacts_status()["fee_presets"], list(contactsmod.PRESETS))
        big = 1000 * contactsmod.MB + 12345                                        # free field: 1 GB and some
        m.set_profile({"fee": str(big)})
        self.assertTrue(wait(lambda: a.contact_price(mid) == big, 15))
        p = a.contacts_price(dev=mid)
        self.assertEqual((p["fee"], p["fee_text"]), (big, str(big)))
        with self.assertRaises(ValueError):
            a.contacts_request(dev=mid, pay=str(big - 1))                          # less than the price: refused, unpaid
        self.assertIsNone(a.contact_book.state(mid))
        b0a, b0m = a.ledger.balance(), m.ledger.balance()
        a.contacts_request(dev=mid, pay=p["fee_text"])
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in"))
        self.assertEqual(m.contacts_status()["incoming"][0]["fee"]["amount"], big)
        self.assertEqual((a.ledger.balance(), m.ledger.balance()), (b0a - big, b0m + big))

    def test_offline_fee_marked_then_secure(self):
        a, m, r = self.net([("Anna", "Alice"), ("Alice", "Relay")])
        mid, aid = m.signing_key.id, a.signing_key.id
        m.online = False
        m.witnesses.online = lambda: False
        a.contacts_request(dev=mid, pay=FEE)
        self.assertTrue(wait(lambda: m.contact_book.state(aid) == "pending_in"))
        self.assertEqual(m.contacts_status()["incoming"][0]["fee"]["state"], "offline")
        m.online = True
        m._waiting_accepted(m.ledger.check_waiting(True))
        self.assertTrue(wait(lambda: m.contacts_status()["incoming"][0]["fee"]["state"] == "secure", 15))


if __name__ == "__main__":
    unittest.main()
