"""Hub relay (mesh/hub.py, docs/HUB.md): two devices on the hotspot of a third one; the hotspot device relays and earns.

Real nodes on 127.0.0.1 with a genesis (A, B = clients, C = the hotspot device, 1:1 relay price). The hotspot ranges do
not exist on 127.0.0.1, so C is told that its links from A and B are hotspot clients (is_member_link, _link_ways), the rest
is the real node:

- C's relay switch for «hotspot» off: A and B keep their direct link, A pays B directly, C relays nothing (plain Wi-Fi);
- on: A and B close their direct link (also every new dial), A pays B over A-C-B, C earns exactly 1:1 for the bytes,
  counted once (one request in its relay book), the sum of all balances does not move;
- off again: the direct link comes back;
- own devices of C are no members (no paying oneself), a member list never blocks the hub itself.

python -I -X utf8 -m unittest tests.test_hub -v"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import hub, pricing  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_chain import free_port  # noqa: E402


def wait(f, s=30):
    t0 = time.time()
    while time.time() - t0 < s:
        if f():
            return True
        time.sleep(0.2)
    return False


class Pure(unittest.TestCase):
    def test_ap_link(self):
        class S:
            def __init__(self, me, other):
                self.me, self.other = me, other

            def getsockname(self):
                return (self.me, 1)

            def getpeername(self):
                return (self.other, 2)

        class L:
            def __init__(self, me, other, kind="wifi"):
                self.kind, self.sock = kind, S(me, other)
        self.assertTrue(hub.ap_link(L("192.168.137.1", "192.168.137.78")))     # Windows hotspot, client Laptop
        self.assertTrue(hub.ap_link(L("192.168.43.1", "192.168.43.20")))       # Android hotspot
        self.assertFalse(hub.ap_link(L("192.168.43.20", "192.168.43.1")))      # I am the client, not the access point
        self.assertFalse(hub.ap_link(L("192.168.1.1", "192.168.1.5")))         # a home router range: no BYTE hotspot
        self.assertFalse(hub.ap_link(L("192.168.137.1", "192.168.138.4")))     # other subnet
        self.assertFalse(hub.ap_link(L("192.168.137.1", "192.168.137.78", kind="bluetooth")))
        self.assertTrue(hub.ap_link(L("10.0.0.2", "10.0.0.3"), hosting=True, link_ways={"wifi", "hotspot"}))

    def test_own_devices_are_no_members_and_hub_never_blocks_itself(self):
        class Lk:
            def __init__(self, i):
                self.id, self.open, self.peer = i, True, {"name": i}

        class K:
            def __init__(self):
                self.id = "ME"

        class N:
            cfg = {"relay_ways": ["hotspot"]}
            running = True
            signing_key = K()
            links = {"A": Lk("A"), "B": Lk("B"), "OWN": Lk("OWN")}

            class own:  # noqa: N801
                @staticmethod
                def members():
                    return {"OWN": {}}

            def _link_ways(self, l):
                return {"wifi", "hotspot"}

        n = N()
        h = hub.Hub(n)
        h.is_member_link = lambda l: True
        self.assertEqual(h.members(), ["A", "B"])                  # the own device reaches everybody directly
        n.cfg = {"relay_ways": ["bluetooth"]}
        self.assertEqual(h.members(), [])                          # relay switch for the hotspot off: plain Wi-Fi
        n.cfg = {"pause_relay": True}
        self.assertEqual(h.members(), [])
        # client side: the hub itself is never blocked, a peer only when both of us are members
        h.hubs = {"A": {"members": {"ME", "B"}, "t": 0, "name": "A"}}
        self.assertEqual(h.blocks("B"), "A")
        self.assertIsNone(h.blocks("A"))
        self.assertIsNone(h.blocks("OWN"))
        h.hubs = {"A": {"members": {"B", "X"}, "t": 0, "name": "A"}}   # I am not a member (an own device of the hub)
        self.assertIsNone(h.blocks("B"))

    def test_reconnect_of_the_same_peer_hears_the_hub_again(self):
        """Phone A Phone F 12.12.: the client reconnected while the hub still held the old link; the new link got nothing."""
        class Lk:
            def __init__(self, i):
                self.id, self.open, self.peer, self.got = i, True, {"name": i}, []

            def send(self, header):
                self.got.append(header)

        class N:
            cfg = {}
            running = True
            links = {"A": Lk("A")}

            class own:  # noqa: N801
                @staticmethod
                def members():
                    return {}

        n = N()
        h = hub.Hub(n)
        h.is_member_link = lambda l: True
        first = n.links["A"]
        h.tick()
        h.tick()
        self.assertEqual(first.got, [{"type": "hub", "on": True, "members": ["A"]}])   # once, not every tick
        n.links["A"] = Lk("A")                                                          # same peer, new link
        h.tick()
        self.assertEqual(n.links["A"].got, [{"type": "hub", "on": True, "members": ["A"]}])


def config(folder, name, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "5a" * 32, "token": "t", "pause_relay": False, "markup": 0,
         "app_port": free_port(), "settings": {"profile": "cheapest"}, "contacts_only": False,
         "nearby": {"interval": 1, "allowed": ["wifi", "lan"], "on": False},
         "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
         "exit": {"active": False, "free": False, "markup": 1}}   # tests: no exit unless asked (factory default ON since 21.12., tests/test_gateway_default_on.py)
    c.update(kw)
    p = os.path.join(folder, name + ".json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(c, f)
    return p


class RealNodes(unittest.TestCase):
    def test_hotspot_device_relays_and_earns_only_with_its_switch_on(self):
        o = tempfile.mkdtemp(prefix="byte-hub-")
        pa, pb, pab = free_port(), free_port(), free_port()
        a = Node(config(o, "A", connect=[{"host": "127.0.0.1", "port": pa, "kind": "wifi"},
                                         {"host": "127.0.0.1", "port": pab, "kind": "wifi"}]))
        b = Node(config(o, "B", listen=[{"host": "127.0.0.1", "port": pab, "kind": "wifi"}],
                        connect=[{"host": "127.0.0.1", "port": pb, "kind": "wifi"}]))
        c = Node(config(o, "C", relay_ways=["bluetooth"], listen=[{"host": "127.0.0.1", "port": pa, "kind": "wifi"},
                                                                  {"host": "127.0.0.1", "port": pb, "kind": "wifi"}]))
        nodes = {"A": a, "B": b, "C": c}
        c.hub.is_member_link = lambda l: True             # A and B are on C's hotspot
        c._link_ways = lambda l: {"wifi", "hotspot"}
        g = create_genesis("BYTE-hub", [[x.account.id, 1_000_000] for x in nodes.values()])
        try:
            for x in nodes.values():
                x.set_genesis(g)
                x.online = True
                x.start()
            aid, bid, cid = a.signing_key.id, b.signing_key.id, c.signing_key.id
            self.assertTrue(wait(lambda: bid in a.links and cid in a.links and cid in b.links and bid in a.topo, 30))

            def balances():
                return {n: x.ledger.balance() for n, x in nodes.items()}

            def pay(chat=False):
                """A payment of 50 (direct = free; over C a small packet, PAY_UNITS per relay) or a chat priced by size."""
                before, earned = balances(), c.counters["earned"]
                if chat:
                    res = a.send_chat(bid, "the hub rate is measured with this message")
                    self.assertEqual(res["state"], "delivered", res)
                else:
                    res = a.pay(bid, 5000)
                    self.assertTrue(res["head"]["accepted"], res)
                if res["stat"]["cost"]:
                    self.assertTrue(wait(lambda: c.counters["earned"] > earned
                                         and c.receivable.get(aid, 0) < pricing.RATE_BASE, 15), "invoice not settled")
                time.sleep(1)
                after = balances()
                return res["stat"], {n: after[n] - before[n] for n in after}

            # 1. switch off: plain Wi-Fi, direct and free, C relays nothing
            self.assertFalse(c.relay_state()["hub"]["on"])
            st, d = pay()
            self.assertEqual(st["route"], ["A", "B"])
            self.assertEqual((d["A"], d["B"], d["C"]), (-5000, 5000, 0))
            self.assertEqual(c.relay_state()["for"], [])

            # 2. switch on: the direct link gives way, the data runs through C, C earns 1:1
            c.settings({"relay_ways": ["hotspot", "bluetooth"]})
            self.assertTrue(wait(lambda: bid not in a.links and aid not in b.links, 20), "direct link still open")
            self.assertEqual(a.relay_state()["hub"]["via"][0]["id"], cid)
            self.assertEqual(c.relay_state()["hub"], {"on": True, "clients": 2, "via": []})
            self.assertTrue(wait(lambda: a.routes_for("send", {"type": "payment", "node": bid}, 2500)["chosen"] is not None, 20))
            time.sleep(6)                                     # A keeps dialing B (fixed address): every new link gives way
            self.assertNotIn(bid, a.links)
            st, d = pay(chat=True)
            self.assertEqual(st["route"], ["A", "C", "B"])
            self.assertEqual(st["price_per_byte"], 1.0)
            self.assertEqual(d["C"], st["bytes"] * 100)      # 1:1: as many BYTE as it relayed bytes (units)
            self.assertEqual(d["A"], -st["bytes"] * 100)
            self.assertEqual(d["B"], 0)
            self.assertEqual(sum(d.values()), 0)
            rows = c.relay_state()["for"]
            self.assertEqual([(e["name"], e["requests"]) for e in rows], [("A", 1)])   # counted once
            self.assertIn("hotspot", rows[0]["ways"])
            sys.stderr.write(f"\n  hub: off -> A-B direct, C 0; on -> A-C-B, C earned {d['C']} BYTE for {st['bytes']} B\n")

            # 3. switch off again: the clients may link directly again
            c.settings({"relay_ways": ["bluetooth"]})
            self.assertTrue(wait(lambda: bid in a.links and a.links[bid].open, 25), "direct link did not come back")
            self.assertEqual(a.relay_state()["hub"]["via"], [])
        finally:
            for x in nodes.values():
                x.running = False
                for l in list(x.links.values()):
                    l.close()
            time.sleep(0.5)
            shutil.rmtree(o, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
