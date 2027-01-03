"""Tests: what a payment over relays costs and what the recipient learns (Task 0c2c, owner 12.12.2026 09:48 option A and
09:55 flat payment price, mesh/pricing.py PAY_UNITS).

- A payment is a small packet and counts as PAY_UNITS (1) bytes for every relay, reply included: at 1:1 one BYTE per relay,
  nothing counted twice. Before 12.12. a gift of 1000 cost 1302 BYTE over one relay and 3082 over two (1:1 on every byte of
  the onion plus 64 bytes of slack that did not exist).
- A payment to a direct neighbour costs nothing and the neighbour sees the sender's own address.
- Over a relay the destination layer carries no device id: the recipient sees the relay, the event text says so.
- The route preview (`routes_for`, what the app shows before sending) names the same flat fee.
- Only a really small packet gets the flat price: a relay refuses a big onion that claims it; a big onion sent by
  `request` pays by size, but `pay` never sends one: a big certificate is left out (task 1fe5), a missing TPM history goes
  in flat packets (task 6246).
- Four real nodes on 127.0.0.1 (Sender, Dest, Relay1, Relay2), relay rate 1:1 (100).

python -X utf8 -m unittest tests.test_payment_fee -v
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

from mesh import pricing, route_selection  # noqa: E402
from mesh.balance import Rejected, create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402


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


class PaymentFee(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-pay-fee-")
        cls.nodes = {}
        for name in ("Sender", "Dest", "Relay1", "Relay2"):
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "45" * 32, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "relay_free": False, "listen": [], "connect": [],
                 "nearby": {"interval": 1, "allowed": []}, "contacts_only": False, "lab_loopback": True}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        ns = list(cls.nodes.values())
        places = {x.account.id: "L:" + x.name for x in ns}   # relays are drawn only among verified chips (22.12.2026): lab places
        for x in ns:
            x.cfg["lab_places"] = places
        for i, a in enumerate(ns):
            for b in ns[i + 1:]:
                port = free_port()
                b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
                a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        g = create_genesis("BYTE-pay-fee-test", [[x.account.id, 10_000_000] for x in ns])
        for n in ns:
            n.set_genesis(g)
            pricing.sync(n.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            n.online = True
            n.start()
        everyone = {n.signing_key.id for n in ns}
        assert wait(lambda: all(everyone - {n.signing_key.id} <= set(n.topo) and
                                len(n.links) == len(ns) - 1 for n in ns), 40), "mesh did not come up"
        # the whole map, not a fixed pause (task 6246: under load the suite was red with «Only 1 of 2 relays reachable
        # right now»): every node sees every link from both ends, and the sender finds a chain with two relays
        full = len(ns) * (len(ns) - 1)
        s, d = cls.nodes["Sender"], cls.nodes["Dest"]
        assert wait(lambda: all(len(route_selection.edges(n._route_map())) == full for n in ns)
                    and s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000, 2)["chosen"], 60),             "the map of the mesh is not complete"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def balances(self):
        return {k: n.ledger.balance() for k, n in self.nodes.items()}

    def gift(self, relays, amount=100_000):   # 1000 BYTE in units
        """Gift with the slider at `relays`: (statistics, what Dest saw, what each node's ledger gained after the invoices)."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": relays}})
        before = self.balances()
        r = s.pay(d.signing_key.id, amount, gift=True)
        self.assertTrue(r["head"].get("accepted"), r["head"])
        st = r["stat"]
        # every relay invoices whole BYTE right after the reply; wait until the sender has paid them all
        self.assertTrue(wait(lambda: before["Sender"] - self.balances()["Sender"] >= amount + int(st["cost"]) * 100, 10),   # cost is BYTE, the ledger units
                        (before, self.balances(), st))
        time.sleep(0.3)
        after = self.balances()
        return st, d.seen_log[-1], {k: after[k] - before[k] for k in after}

    def last_event(self):
        ev = [e for e in self.nodes["Dest"].events if e["type"] in ("gift_in", "received")]
        self.assertTrue(ev, "Dest logged no gift")
        return ev[-1]["text"]

    def test_8_relays_setting_too_high_says_so_and_a_picked_route_still_sends(self):
        """owner 14.12. 10:49: with more relays set than there are, the node says so (not «not enough balance») and the
        app can send over a route of the list with fewer relays (hops); 0, 1 and 2 relays are tests 1-3."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        try:
            r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000)
            self.assertIsNone(r["chosen"])
            self.assertNotIn("balance", (r["note"] or "").lower())
            with self.assertRaises(ValueError):
                s.pay(d.signing_key.id, 1000, gift=True)
            two = max((c for c in r["list"] if len(c["hops"]) == 3), key=lambda c: 0)
            before = d.ledger.balance()
            out = s.pay(d.signing_key.id, 1000, gift=True, hops=two["hops"])
            self.assertTrue(out["head"].get("accepted"), out["head"])
            self.assertEqual(len(out["stat"]["route"]), 4)
            self.assertTrue(wait(lambda: d.ledger.balance() == before + 1000, 10))
        finally:
            s.settings({"privacy": {"relays": 0}})

    def test_1_direct_payment_costs_nothing_and_shows_the_sender(self):
        s = self.nodes["Sender"]
        st, seen, gained = self.gift(0)
        self.assertEqual(st["route"], ["Sender", "Dest"])
        self.assertEqual(st["cost"], 0)
        self.assertEqual(gained, {"Sender": -100_000, "Dest": 100_000, "Relay1": 0, "Relay2": 0})
        self.assertEqual(seen["hop"], s.signing_key.id)
        self.assertEqual(seen["sender"], s.signing_key.id)     # direct: the neighbour knows the device anyway
        self.assertTrue(seen["direct"])
        self.assertIn("direct from Sender", self.last_event())

    def test_2_one_relay_takes_one_byte_for_a_payment(self):
        st, seen, gained = self.gift(1)
        self.assertEqual(len(st["route"]), 3)
        self.assertTrue(st["flat"])
        self.assertEqual(st["rate"], pricing.RATE_BASE)                          # 1:1 in the units of this network
        self.assertGreater(st["request_bytes"], 800)                             # the onion really is about a kilobyte
        self.assertEqual(st["charged_bytes"], pricing.PAY_UNITS)                 # but counts as one byte
        self.assertEqual(st["cost"], 1.0)                                        # one BYTE for the relay, reply included
        relay = st["route"][1]
        self.assertEqual(gained["Sender"], -100_100)   # 1000 BYTE + 1.00 BYTE for the relay
        self.assertEqual(gained["Dest"], 100_000)
        self.assertEqual(gained[relay], 100)   # 1.00 BYTE in units
        self.assertEqual(sum(v for k, v in gained.items() if k.startswith("Relay")), 100)   # the other relay nothing
        # the recipient sees the relay, not the sender's device
        self.assertNotEqual(seen["hop"], self.nodes["Sender"].signing_key.id)
        self.assertIsNone(seen["sender"])
        self.assertFalse(seen["direct"])
        text = self.last_event()
        self.assertIn("sender device hidden", text)
        self.assertNotIn("anonymous", text)

    def test_3_two_relays_take_two_bytes_a_fifth_of_a_percent(self):
        st, seen, gained = self.gift(2)
        self.assertEqual(len(st["route"]), 4)
        self.assertEqual(st["rate"], 2 * pricing.RATE_BASE)
        self.assertEqual(st["cost"], 2.0)
        self.assertLess(st["cost"] / 1000, 0.01)                                 # far below 1 % of the amount
        for relay in st["route"][1:3]:
            self.assertEqual(gained[relay], 100)   # 1.00 BYTE in units                                   # each relay one BYTE, once
        self.assertEqual(gained["Sender"], -100_200)
        self.assertEqual(gained["Dest"], 100_000)
        self.assertIsNone(seen["sender"])

    def test_4_route_preview_names_the_same_fee(self):
        """What the app shows before sending (`/api/routes`, area send, type payment) is the flat fee, not 3000 x rate."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 2}})
        r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000)
        self.assertEqual(len(r["chosen"]["hops"]), 3)
        self.assertEqual(r["chosen"]["cost"], 2.0)
        s.settings({"privacy": {"relays": 0}})
        r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000)
        self.assertEqual(r["chosen"]["hops"], [d.signing_key.id])
        self.assertEqual(r["chosen"]["cost"], 0)

    def test_5_announced_size_is_the_real_size_without_flat(self):
        """Everything else pays by size: the announced `bytes` are the onion's real size (before 12.12.: +64 of slack)."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        first_hop = self.nodes["Relay1"].signing_key.id
        link, sent = s.links[first_hop], []
        real_send = link.send

        def spy(header, raw=b""):
            if header.get("type") == "data":
                sent.append((header["bytes"], len(raw), header.get("flat")))
            return real_send(header, raw)
        link.send = spy
        try:
            header, _, st = s.request([first_hop, d.signing_key.id], 0,
                                      {"kind": "payment", "receipt": s.ledger.pay(d.account.id, 100), "gift": True,
                                       "context": []}, 4000, hide_sender=True)
        finally:
            link.send = real_send
        self.assertTrue(header.get("accepted"), header)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], sent[0][1], "announced bytes differ from the onion's real size")
        self.assertIsNone(sent[0][2])
        self.assertFalse(st["flat"])
        self.assertEqual(st["cost"], st["bytes"])                                # 1:1 on request + reply

    def test_6_big_payment_pays_by_size(self):
        """A payment onion above PAY_MAX (a TPM purse carrying its history) is not flat: the sender charges itself by size."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        first_hop = self.nodes["Relay1"].signing_key.id
        history = [{"pad": "x" * 500} for _ in range(12)]                       # about 6 kB, more than PAY_MAX
        header, _, st = s.request([first_hop, d.signing_key.id], 0,
                                  {"kind": "payment", "receipt": s.ledger.pay(d.account.id, 100), "gift": True,
                                   "context": history}, pricing.PAY_REPLY_MAX, hide_sender=True, flat=True)
        self.assertTrue(header.get("accepted"), header)
        self.assertFalse(st["flat"])
        self.assertGreater(st["request_bytes"], pricing.PAY_MAX)
        self.assertEqual(st["cost"], st["bytes"])

    def test_7_relay_refuses_a_big_packet_that_claims_the_flat_price(self):
        """A changed sender labels a 6 kB onion as a payment: the relay measures the packet and refuses."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        first_hop = self.nodes["Relay1"].signing_key.id
        s.pay_max = 10 ** 6                                                      # only the sender believes this is small
        try:
            with self.assertRaises(ValueError) as cm:
                s.request([first_hop, d.signing_key.id], 0,
                          {"kind": "payment", "receipt": s.ledger.pay(d.account.id, 100), "gift": True,
                           "context": [{"pad": "x" * 500} for _ in range(12)]}, pricing.PAY_REPLY_MAX,
                          hide_sender=True, flat=True)
        finally:
            s.pay_max = pricing.PAY_MAX
        self.assertIn("not a small packet", str(cm.exception))

    def test_9_a_big_certificate_never_makes_the_payment_expensive(self):
        """Task 1fe5: the confirmers' certificate grows with the committee (about 420 B per vote plus the receipt again).
        From about six votes the onion no longer fit the flat price and the payment was priced by size (thousands of BYTE
        over three relays) while the Send sheet named a few BYTE. Now the payment goes without the certificate when it
        would not stay flat (the certificate spreads by free gossip): one BYTE per relay, as the preview says."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 2}})
        sent = []
        fake = lambda q, *a, **k: {"receipt": q, "epoch": 1,
                                   "votes": [{"network": "x" * 40, "epoch": 1, "notary": "%064x" % i, "rid": "r" * 64,
                                              "commitment": "c" * 64, "sig": "f" * 128} for i in range(12)]}
        first_hop = None
        old_collect, old_active = s.collect_cert, s.ledger.committee_active
        s.collect_cert, s.ledger.committee_active = fake, (lambda: True)
        spies = {}
        for k, link in s.links.items():
            real = link.send
            def spy(header, raw=b"", _real=real):
                if header.get("type") == "data":
                    sent.append((len(raw), header.get("flat")))
                return _real(header, raw)
            spies[k] = real
            link.send = spy
        try:
            preview = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 3000)["chosen"]["cost"]
            r = s.pay(d.signing_key.id, 1000, gift=True)
        finally:
            s.collect_cert, s.ledger.committee_active = old_collect, old_active
            for k, real in spies.items():
                s.links[k].send = real
            s.settings({"privacy": {"relays": 0}})
        st = r["stat"]
        self.assertEqual(len(st["route"]), 4)
        self.assertTrue(st["flat"], st)
        self.assertEqual(st["cost"], preview)                                    # what the sheet showed is what it cost
        self.assertEqual(st["cost"], 2.0)
        self.assertEqual(len(sent), 1, sent)                                     # the oversized onion never left
        self.assertLessEqual(sent[0][0], pricing.PAY_MAX)
        self.assertTrue(sent[0][1])


    def test_10_history_over_a_relay_stays_at_the_flat_price(self):
        """Task 6246, real devices 19.12.2026: 1 BYTE PC -> Phone B with «1 relay» (one-time override) cost 14,992 BYTE. The
        recipient missed part of the payer's history, so the receipt went again with 18 old receipts (14.8 kB): too big for
        the flat price, priced by size, the relay got 14,991 BYTE. Now the history goes in packets that each stay small:
        every packet at the flat price, no packet above PAY_MAX, a few BYTE in all instead of thousands."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 0}})
        history = [{"from": s.account.id if i % 3 else "%064x" % i, "counter": i, "pad": "h" * 700} for i in range(18)]
        heard = set()
        real_accept, real_context = d.ledger.accept, s.ledger.context

        def accept(q, online, context=None, cert=None):   # the recipient misses the history until it has all of it
            for x in context or []:
                heard.add(json.dumps(x, sort_keys=True))
            if len(heard) < len(history):
                raise Rejected("offline", "TPM purse: part of its history is missing, waiting until it arrives")
            return real_accept(q, online, None, cert=cert)
        sent, spies = [], {}
        for k, link in s.links.items():
            real = link.send
            def spy(header, raw=b"", _real=real):
                if header.get("type") == "data":
                    sent.append((len(raw), header.get("flat")))
                return _real(header, raw)
            spies[k] = real
            link.send = spy
        d.ledger.accept, s.ledger.context = accept, (lambda q: list(history))
        before = self.balances()
        try:
            r = s.pay(d.signing_key.id, 100, relays=1)   # 1 BYTE, «Continue with 1 relay»
        finally:
            d.ledger.accept, s.ledger.context = real_accept, real_context
            for k, real in spies.items():
                s.links[k].send = real
        st = r["stat"]
        self.assertTrue(r["head"].get("accepted"), r["head"])
        self.assertEqual(len(st["route"]), 3)
        self.assertEqual(st["with_history"], 18)
        self.assertEqual(len(heard), 18)                                         # the whole history arrived
        self.assertGreater(sum(n for n, _ in sent), pricing.PAY_MAX)              # more than one flat packet holds
        self.assertTrue(all(f and n <= pricing.PAY_MAX for n, f in sent), sent)  # yet every packet is a flat one
        self.assertEqual(st["history_packets"], len(sent) - 1)
        self.assertEqual(st["cost"], 1.0 * len(sent))                            # one BYTE per packet for the relay
        self.assertLess(st["cost"], 10, st)                                      # was 14,992 BYTE
        relay = st["route"][1]
        self.assertTrue(wait(lambda: self.balances()[relay] - before[relay] == int(st["cost"]) * 100, 10),
                        (before, self.balances(), st))


if __name__ == "__main__":
    unittest.main()
