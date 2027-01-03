"""Eco beat of internet links (27.12.2026, task 5ad1).

After 21c9 (heartbeat 5 s, probe every 10 min) the Phone A phone still lost ~13 %/h: the VPS counted 6.4 kB/s on its tunnel. The
bulk was the offers: every node sends its signed offer (1.1-1.4 kB) every 5 s and every neighbour passes each one on, so each
link carried the whole map every 5 s, plus a heartbeat, a list head every 20 s and a connection to 1.1.1.1 every 20 s. Now an eco
link (internet way, or the neighbour said so with `pace`) gets offers, head and sign of life as ONE burst every ECO_S.
"""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import node as nodemod  # noqa: E402

Node = nodemod.Node


class L:
    def __init__(self, kind="internet", way=None, peer_hb=None, id_="a"):
        self.kind, self.way, self.open, self.id = kind, way, True, id_
        self.sent, self.peer = [], {"name": "P"}
        self.bytes_in, self.last_rx = 1, time.time()
        self.hb_tx = 0
        if peer_hb is not None:
            self.peer_hb = peer_hb

    def last_life(self):
        return self.last_rx

    def send(self, msg, payload=b"", wait=True):
        self.sent.append(msg)
        return True

    def types(self):
        return [m["type"] for m in self.sent]


class N(Node):
    internet_transport = True


def node(*links):
    n = N.__new__(N)
    n.links = {l.id: l for l in links}
    n.ledger = None
    n.nearby = None
    n.event = lambda *a, **k: None
    return n


class EcoBeat(unittest.TestCase):
    def test_eco_link_and_beat(self):
        self.assertTrue(Node.eco_link(L("internet")))
        self.assertTrue(Node.eco_link(L("wifi", "internet")))
        self.assertFalse(Node.eco_link(L("wifi", "wifi")))
        far = L("wifi", "wifi")
        far.peer_eco = True   # the neighbour's side is the internet: it asked for the same
        self.assertTrue(Node.eco_link(far))
        self.assertEqual(Node.beat_of(L("internet", peer_hb=2)), nodemod.ECO_S)
        self.assertEqual(Node.beat_of(L("internet")), nodemod.HEARTBEAT_INTERNET_S)   # an old neighbour: the 0.134 beat
        self.assertEqual(Node.beat_of(L("wifi", "wifi")), nodemod.HEARTBEAT_S)

    def test_silence_limit_follows_neighbours_pace(self):
        slow, plain = L("internet", peer_hb=25), L("internet", peer_hb=2)
        self.assertGreaterEqual(Node.silence_limit(slow), 3 * 25)
        self.assertEqual(Node.silence_limit(plain), Node.silence_limit(L("internet")))
        self.assertLess(Node.silence_limit(plain), 30)

    def test_pace_message(self):
        n, l = node(L()), None
        l = n.links["a"]
        n._message(l, {"type": "pace", "hb": 25, "eco": True}, b"")
        self.assertEqual((l.peer_hb, l.peer_eco), (25.0, True))
        n._message(l, {"type": "pace", "hb": "x"}, b"")   # nonsense is ignored, the old pace stays
        n._message(l, {"type": "pace", "hb": 5000}, b"")
        self.assertEqual(l.peer_hb, 25.0)
        self.assertFalse(l.peer_eco)

    def test_pace_announced_before_stretching(self):
        l = L("internet")
        n = node(l)
        n.heartbeat_once()
        self.assertEqual(l.sent[0], {"type": "pace", "hb": nodemod.HEARTBEAT_INTERNET_S, "eco": True})
        l.peer_hb = 2.0   # the neighbour knows pace: now the slow beat, announced first
        l.hb_tx = 0
        n.heartbeat_once()
        self.assertEqual([m for m in l.sent if m["type"] == "pace"][-1]["hb"], nodemod.ECO_S)

    def test_offers_held_until_the_beat(self):
        eco, lan, old = L("internet", peer_hb=2, id_="eco"), L("wifi", "wifi", id_="lan"), L("internet", id_="old")
        n = node(eco, lan, old)
        for i in range(6):   # six offers of two nodes in half a minute
            n._gossip({"type": "offers", "list": [{"id": "x", "seq": i}, {"id": "y", "seq": i}]})
        self.assertEqual(eco.sent, [])                      # the eco link got nothing yet
        self.assertEqual(len(lan.sent), 6)                  # a LAN link keeps every offer at once
        self.assertEqual(len(old.sent), 6)                  # a neighbour without `pace` too
        n._eco_beat()
        self.assertEqual(len(eco.sent), 1)                  # one burst, the newest offer of each node
        self.assertEqual(sorted(a["seq"] for a in eco.sent[0]["list"]), [5, 5])
        n._eco_beat()
        self.assertEqual(len(eco.sent), 1)                  # nothing again before ECO_S
        eco.eco_tx -= nodemod.ECO_S
        n._eco_beat()
        self.assertEqual(eco.types(), ["offers", "ping"])   # an empty burst is the sign of life

    def test_head_with_the_beat_only(self):
        class Led:
            network = "n"
        eco = L("internet", peer_hb=2)
        n = node(eco)
        n.ledger = Led()
        sent = []
        real_head = nodemod.witness.make_head
        nodemod.witness.make_head = lambda *a: "H"
        self.addCleanup(setattr, nodemod.witness, "make_head", real_head)
        real = n._send_head
        n._send_head = lambda only=None: sent.append(only) if only is not None else real()
        n.signing_key = None
        real()   # the 20 s tick: no head to an eco link
        self.assertEqual(eco.sent, [])
        n._eco_beat()
        self.assertEqual(sent, [eco])   # but with the beat
        n._eco_beat()
        eco.eco_tx -= nodemod.ECO_S
        n._eco_beat()
        self.assertEqual(sent, [eco])   # and only every ECO_HEAD_S
        self.assertLess(nodemod.ECO_HEAD_S, 90)

    def test_offers_live_long_enough(self):
        self.assertGreaterEqual(nodemod.OFFER_LIFE_S, 2 * nodemod.ECO_S + 30)   # two eco hops and a missed beat

    def test_traffic_fraction(self):
        """What one link carries per minute: six nodes' offers of ~1.2 kB. Before every 5 s, now every ECO_S."""
        before = 60 / 5 * 6 * 1.2
        now = 60 / nodemod.ECO_S * 6 * 1.2
        self.assertLess(now, before / 4)

    def test_idle_loop_sleeps_longer(self):
        n = node(L("internet"))
        n.running = True
        slept = []
        n.heartbeat_once = lambda: None
        n.clock_check = lambda: setattr(n, "running", False)
        real = nodemod.time.sleep
        nodemod.time.sleep = slept.append
        try:
            n._heartbeat()
        finally:
            nodemod.time.sleep = real
        self.assertEqual(slept, [2])


if __name__ == "__main__":
    unittest.main()
