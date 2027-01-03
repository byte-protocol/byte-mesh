"""Meeting points everywhere (mesh/p2p.py, mesh/meet.py, docs/INTERNET-P2P.md, task d4bd, owner 15.12.2026):
- any BYTE node with a reachable connection is a meeting point (no server of ours): two own devices behind NATs learn it
  from a neighbour's offer, meet there and link DIRECTLY, the data goes NAT to NAT, the node saw only registrations;
- a dead meeting point does not matter when there is another one (several at once, no single device needed);
- both devices behind a "hard" NAT (a new outside port per destination, like a mobile carrier's CGNAT): each node finds
  out that its NAT is hard, punching cannot work, and the chat still arrives through the meeting-point node as relay;
- a node with "meet_serve": false answers nobody; the offer goes only out when the connection is reachable.

python -m unittest tests.test_p2p_rendezvous -v
"""
import os
import queue
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import p2p  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_address import create_genesis, make_config  # noqa: E402
from tests.test_internet_p2p import Nat, wait  # noqa: E402


class HardNat:
    """A symmetric ("hard") NAT: every destination gets its own outside port, and only that destination may answer on
    it (mobile CGNAT). Hole punching between two of them cannot work: the port the meeting point saw is not the port
    the other device's packets would have to hit."""

    def __init__(self):
        self.socks = {}          # destination -> outside socket
        self.inbox = queue.Queue()
        self.sent = self.blocked = 0
        self.closed = False

    def _sock(self, dest):
        s = self.socks.get(dest)
        if s is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.settimeout(0.05)
            self.socks[dest] = s
            threading.Thread(target=self._rx, args=(s, dest), daemon=True).start()
        return s

    def _rx(self, s, dest):
        while not self.closed:
            try:
                d, a = s.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:   # Windows: an ICMP «port unreachable» (the dead meeting point :9) ends up here
                continue
            except OSError:
                return
            if a != dest:
                self.blocked += 1
                continue
            self.inbox.put((d, a))

    def sendto(self, d, a):
        a = (a[0].replace("::ffff:", ""), a[1])
        self.sent += 1
        return self._sock(a).sendto(d, a)

    def recvfrom(self, n):
        try:
            return self.inbox.get(timeout=0.05)
        except queue.Empty:
            raise socket.timeout() from None

    def settimeout(self, t):
        pass

    def close(self):
        pass


class Base(unittest.TestCase):
    NAT = Nat
    MEETS = 1

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.secret = os.urandom(32).hex()
        cls.nats = {}
        orig = p2p.P2P.__dict__["make_socket"]

        def make(self, port):
            if self.node.name.startswith("Meet"):   # the meeting-point nodes: a plain socket, reachable (port forward)
                return orig.__func__(port) if hasattr(orig, "__func__") else orig(port)
            return cls.nats.setdefault(self.node.name, cls.NAT()), socket.AF_INET
        p2p.P2P.make_socket = make
        cls.orig = [orig]
        cls.k = {}
        base = 19140 + 10 * cls.MEETS + (5 if cls.NAT is HardNat else 0)
        ports = [p2p.random.randint(30000, 50000) for _ in range(cls.MEETS)]
        for i in range(cls.MEETS):
            n = f"Meet{i}"
            c = make_config(cls.folder, n, base + i, nearby={"on": False, "allowed": ["wifi", "lan"]},
                            internet_p2p={"port": ports[i], "reach": [f"127.0.0.1:{ports[i]}"], "allow_private": True})
            cls.k[n] = Node(c)
        for i, n in enumerate(("PC", "Phone")):
            c = make_config(cls.folder, n, base + 3 + i, nearby={"on": False, "allowed": ["wifi", "lan"]},
                            internet_p2p={"secret": cls.secret, "allow_private": True})
            cls.k[n] = Node(c)
        g = create_genesis("BYTE-rendezvous-test", [[x.account.id, 1_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        # what a neighbour's offer ("p2p_meet") tells them; a dead meeting point first: it must not matter
        meets = ["127.0.0.1:9"] + [f"127.0.0.1:{p}" for p in ports]
        for n in ("PC", "Phone"):
            for i, e in enumerate(meets):
                cls.k[n].p2p.learn_meet([e], cls.k[f"Meet{i - 1}"].signing_key.id if i else "")

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.p2p.stop()
            for l in list(x.links.values()):
                l.close()
        p2p.P2P.make_socket = cls.orig[0]
        shutil.rmtree(cls.folder, ignore_errors=True)

    def link(self, a, b):
        l = self.k[a].links.get(self.k[b].signing_key.id)
        return l if l and l.open else None


class MeetInsideANode(Base):
    """PC and phone behind ordinary NATs meet at a third BYTE node (a stranger's) and link directly."""

    def test_1_direct_link_met_at_a_node(self):
        pc, ph, m = self.k["PC"], self.k["Phone"], self.k["Meet0"]
        self.assertTrue(wait(lambda: self.link("PC", "Phone") and self.link("Phone", "PC"), 40), pc.p2p.state())
        l = self.link("PC", "Phone")
        self.assertEqual(l.kind, "internet")
        self.assertEqual(l.sock.getpeername(), self.nats["Phone"].outside, "straight NAT to NAT, not through the node")
        self.assertGreater(m.p2p.stats["meet_served"], 0, "the node was the meeting point")
        self.assertIn("127.0.0.1:9", pc.p2p.state()["meet"], "the dead meeting point was tried too ...")
        self.assertTrue(pc.p2p.state()["meet_ok"], "... and the live one answered")
        self.assertEqual(pc.p2p.nat(), "unknown", "one meeting point that answers: the NAT kind is not known yet")

    def test_2_relay_link_to_the_meeting_node(self):
        """The node is kept as a neighbour (open hello, proven by the BYTE handshake), ready as relay."""
        self.assertTrue(wait(lambda: self.link("PC", "Meet0") and self.link("Phone", "Meet0"), 40), self.k["PC"].p2p.state())
        self.assertEqual(self.link("PC", "Meet0").kind, "internet")


class BothHard(Base):
    """Both devices behind a hard NAT: no direct way exists, the chat goes through a meeting-point node."""
    NAT = HardNat
    MEETS = 2

    def test_1_nat_is_known_as_hard(self):
        self.assertTrue(wait(lambda: self.k["PC"].p2p.nat() == "hard" and self.k["Phone"].p2p.nat() == "hard", 40),
                        self.k["PC"].p2p.state())

    def test_2_chat_through_the_meeting_node(self):
        pc, ph = self.k["PC"], self.k["Phone"]
        self.assertTrue(wait(lambda: self.link("PC", "Meet0") or self.link("PC", "Meet1"), 40), pc.p2p.state())
        self.assertTrue(wait(lambda: self.link("Phone", "Meet0") or self.link("Phone", "Meet1"), 40), ph.p2p.state())
        self.assertTrue(wait(lambda: ph.signing_key.id in pc.topo, 90), "the phone is known through the node")   # an eco link holds an offer back up to ECO_S (25 s) per hop: two hops
        r = {}
        self.assertTrue(wait(lambda: r.update(pc.send_chat(ph.signing_key.id, "hello over the relay")) or r.get("state") == "delivered", 30), r)
        self.assertIsNone(self.link("PC", "Phone"), "no direct link: both NATs are hard")
        route = r["stat"]["route"]
        self.assertEqual(len(route), 3, route)   # PC -> meeting node -> phone
        self.assertTrue(route[1].startswith("Meet"), route)
        self.assertTrue(any(c["text"] == "hello over the relay" for c in ph.chat if c["direction"] == "in"))


class Switches(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_offer_only_when_reachable_and_serving(self):
        c = make_config(self.folder, "Quiet", 19190, nearby={"on": False}, internet_p2p={"meet_serve": False, "reach": ["203.0.113.5:4000"]})
        q = Node(c)
        self.assertEqual(q.p2p.reach(), [])
        self.assertIsNone(q.p2p.meet_offer())
        before = q.p2p.stats["meet_served"]
        q.p2p._packet(p2p.MAGIC_MEET + b'R{"tag": "%s", "id": "%s", "t": 1, "mac": "x"}' % (b"0" * 32, b"a" * 64), ("203.0.113.9", 5))
        self.assertEqual(q.p2p.stats["meet_served"], before, "a node with meet_serve off answers nobody")
        c2 = make_config(self.folder, "Open", 19191, nearby={"on": False}, internet_p2p={"reach": ["203.0.113.5:4000"]})
        o = Node(c2)
        self.assertEqual(o.p2p.meet_offer(), {"type": "p2p_meet", "eps": ["203.0.113.5:4000"]})

    def test_neighbour_offer_is_learned_and_dead_points_go_back(self):
        c = make_config(self.folder, "Dev", 19192, nearby={"on": False}, internet_p2p={"secret": "ab" * 32})
        d = Node(c)

        class L:
            id = "c" * 64
        d._message(L(), {"type": "p2p_meet", "eps": ["93.184.216.34:4000", "10.0.0.5:4000"]}, b"")
        self.assertIn("93.184.216.34:4000", d.p2p.learned_meets)
        self.assertNotIn("10.0.0.5:4000", d.p2p.learned_meets, "a private address is no meeting point for others")
        for i in range(p2p.MEET_USE + 2):
            d.p2p.learn_meet([f"5.39.100.{20 + i}:4000"])
        d.p2p.meet_tried["93.184.216.34:4000"] = time.time() - p2p.MEET_DEAD_S - 1   # asked long ago, never answered
        pts = [p2p.ep_text(a) for a in d.p2p.meet_points()]
        self.assertEqual(len(pts), p2p.MEET_USE)
        self.assertNotIn("93.184.216.34:4000", pts, "a meeting point that stopped answering makes room for the next")


if __name__ == "__main__":
    unittest.main()
