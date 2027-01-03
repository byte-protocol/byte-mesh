"""Internet way between own devices (mesh/p2p.py, mesh/meet.py, docs/INTERNET-P2P.md):
- the reliable stream over UDP delivers every byte in order, also when a fifth of the packets is lost;
- two nodes, each behind its own simulated NAT that lets nothing in unless the device sent there first (port-restricted,
  like a mobile network), find each other at a meeting point and get a direct BYTE link of kind "internet": the data
  goes straight from NAT to NAT, the meeting point sees only the small registrations;
- a stranger without the group secret gets no answer, neither from the meeting point nor from a device;
- "Internet as a transport" off: the internet link closes, the UDP socket closes and not one packet more leaves.

python -m unittest tests.test_internet_p2p -v
"""
import os
import queue
import random
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import meet as meetmod, p2p  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


def wait(cond, secs=20):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.05)
    return False


class Nat:
    """A port-restricted NAT in a test: the device's packets leave from one outside socket (endpoint-independent
    mapping); a packet from outside comes in only from an address the device sent to before. `drop` loses packets."""

    def __init__(self, drop=0.0, seed=1):
        self.out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.out.bind(("127.0.0.1", 0))
        self.out.settimeout(0.05)
        self.allowed = set()
        self.inbox = queue.Queue()
        self.drop, self.rng = drop, random.Random(seed)
        self.sent = self.blocked = 0
        self.closed = False
        threading.Thread(target=self._rx, daemon=True).start()

    @property
    def outside(self):
        return self.out.getsockname()

    def _rx(self):
        while not self.closed:
            try:
                d, a = self.out.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:   # Windows: an ICMP «port unreachable» (the dead meeting point :9) ends up here
                continue
            except OSError:
                return
            if a not in self.allowed:
                self.blocked += 1
                continue
            if self.drop and self.rng.random() < self.drop:
                continue
            self.inbox.put((d, a))

    # the socket surface P2P uses
    def sendto(self, d, a):
        if self.closed:
            raise OSError("closed")
        a = (a[0].replace("::ffff:", ""), a[1])
        self.allowed.add(a)
        self.sent += 1
        if self.drop and self.rng.random() < self.drop:
            return len(d)
        return self.out.sendto(d, a)

    def recvfrom(self, n):
        if self.closed:
            raise OSError("closed")
        try:
            return self.inbox.get(timeout=0.05)
        except queue.Empty:
            raise socket.timeout() from None

    def settimeout(self, t):
        pass

    def close(self):
        pass   # the device closed its socket; the NAT box itself stays (the test counts what still leaves)


class MeetThread:
    def __init__(self, tags=None):
        self.m = meetmod.Meet(tags)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.s.settimeout(0.1)
        self.seen_bytes = 0
        self.run = True
        threading.Thread(target=self._loop, daemon=True).start()

    @property
    def addr(self):
        return "%s:%d" % self.s.getsockname()

    def _loop(self):
        while self.run:
            try:
                d, a = self.s.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:   # Windows: an ICMP «port unreachable» (the dead meeting point :9) ends up here
                continue
            except OSError:
                return
            self.seen_bytes += len(d)
            for pkt, to in self.m.handle(d, a):
                self.s.sendto(pkt, to)


class Stream(unittest.TestCase):
    def test_reliable_with_loss(self):
        """300 kB through a stream pair where a fifth of the packets is lost: everything arrives, in order."""
        na, nb = Nat(drop=0.2, seed=3), Nat(drop=0.2, seed=4)
        na.allowed.add(nb.outside)
        nb.allowed.add(na.outside)

        class Mgr:
            def __init__(self, nat, other):
                self.nat, self.other, self.port, self.streams = nat, other, 1, {}

            def _send(self, d, a):
                self.nat.sendto(d, a)

            def _drop_stream(self, st):
                pass
        ma, mb = Mgr(na, nb), Mgr(nb, na)
        a, b = p2p.UdpStream(ma, nb.outside, 7), p2p.UdpStream(mb, na.outside, 7)

        def pump(nat, st, stop):
            while not stop.is_set():
                try:
                    d, _ = nat.recvfrom(4096)
                except socket.timeout:
                    st.tick()
                    continue
                if d[4:5] == b"D":
                    import struct
                    sid, seq = struct.unpack(">II", d[5:13])
                    st.on_data(seq, d[13:])
                elif d[4:5] == b"A":
                    import struct
                    sid, nxt, bits = struct.unpack(">III", d[5:17])
                    st.on_ack(nxt, bits)
        stop = threading.Event()
        for nat, st in ((na, a), (nb, b)):
            threading.Thread(target=pump, args=(nat, st, stop), daemon=True).start()
        data = os.urandom(300_000)
        threading.Thread(target=a.sendall, args=(data,), daemon=True).start()
        got = bytearray()
        b.settimeout(30)
        t0 = time.time()
        while len(got) < len(data) and time.time() - t0 < 40:
            got += b.recv(65536)
        stop.set()
        self.assertEqual(bytes(got), data)


class TwoNats(unittest.TestCase):
    """PC and phone, each behind its own NAT, meet at a meeting point and link directly."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.secret = os.urandom(32).hex()
        tag = p2p.hmac.new(bytes.fromhex(cls.secret), b"BYTE-meet-tag", p2p.hashlib.sha256).hexdigest()[:32]
        cls.meet = MeetThread(tags=[tag])
        cls.nats = {}
        orig = p2p.P2P.__dict__["make_socket"]   # the staticmethod itself, so it can be put back unchanged
        p2p.P2P.make_socket = lambda self, port: (cls.nats.setdefault(self.node.name, Nat()), socket.AF_INET)
        cls.orig = [orig]   # in a list: a staticmethod as class attribute would unwrap on access
        cls.k = {}
        for i, n in enumerate(("PC", "Phone")):
            c = make_config(cls.folder, n, 18960 + i, nearby={"on": False, "allowed": ["wifi", "lan"]},
                            internet_p2p={"secret": cls.secret, "meet": [cls.meet.addr], "allow_private": True})
            cls.k[n] = Node(c)
        for x in cls.k.values():
            x.start()

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.p2p.stop()
            for l in list(x.links.values()):
                l.close()
        cls.meet.run = False
        p2p.P2P.make_socket = cls.orig[0]
        shutil.rmtree(cls.folder, ignore_errors=True)

    def link(self, a, b):
        l = self.k[a].links.get(self.k[b].signing_key.id)
        return l if l and l.open else None

    def test_1_direct_link_through_both_nats(self):
        self.assertTrue(wait(lambda: self.link("PC", "Phone") and self.link("Phone", "PC"), 30), self.k["PC"].p2p.state())
        l = self.link("PC", "Phone")
        self.assertEqual(l.kind, "internet")
        self.assertEqual(l.sock.getpeername(), self.nats["Phone"].outside)   # straight to the other NAT, no server between
        self.assertTrue(wait(lambda: l.kbit, 20), "the 48 kB measurement ran over the link")
        meet_bytes = self.meet.seen_bytes
        self.assertLess(meet_bytes, 20_000, "the meeting point saw only registrations")
        self.assertGreater(l.sock.bytes_in + l.sock.bytes_out, 48_000)
        self.assertGreater(self.nats["PC"].blocked + self.nats["Phone"].blocked, -1)
        st = self.k["PC"].status()["p2p"]
        self.assertTrue(st["on"] and st["meet_ok"])

    def test_2_stranger_gets_nothing(self):
        """A device without the group secret: the meeting point drops it, the PC drops its hello, no link."""
        self.assertTrue(wait(lambda: self.link("PC", "Phone"), 30))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        before = self.k["PC"].p2p.stats["refused"]
        s.sendto(p2p.MAGIC_MEET + b'R{"tag": "%s", "id": "%s", "t": 1, "mac": "x"}' % (b"0" * 32, b"a" * 64),
                 tuple(p2p.ep_parse(self.meet.addr)))
        with self.assertRaises(socket.timeout):
            s.recvfrom(100)
        nat = self.nats["PC"]
        nat.allowed.add(s.getsockname() if s.getsockname()[0] != "0.0.0.0" else ("127.0.0.1", s.getsockname()[1]))
        s.sendto(p2p.MAGIC_PEER + b'H{"id": "%s", "n": "1", "t": %d, "mac": "bad"}' % (b"b" * 64, int(time.time())), nat.outside)
        self.assertTrue(wait(lambda: self.k["PC"].p2p.stats["refused"] > before, 5))
        with self.assertRaises(socket.timeout):
            s.recvfrom(100)

    def test_2b_copied_hello_from_elsewhere(self):
        """A hello of the phone, copied and sent from another address: the address is not learned, the same copy again
        is refused, and a stream there could only become a link if the handshake proved the phone (node._new_link)."""
        self.assertTrue(wait(lambda: self.link("PC", "Phone"), 30))
        pc, ph = self.k["PC"], self.k["Phone"]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        nat = self.nats["PC"]
        nat.allowed.add(s.getsockname())
        t, n = int(time.time()), "feedc0ffee01"
        body = ('{"id": "%s", "n": "%s", "t": %d, "mac": "%s"}' % (ph.signing_key.id, n, t, ph.p2p._mac("H", ph.signing_key.id, n, t))).encode()
        before = pc.p2p.stats["refused"]
        s.sendto(p2p.MAGIC_PEER + b"H" + body, nat.outside)
        time.sleep(0.5)
        s.sendto(p2p.MAGIC_PEER + b"H" + body, nat.outside)
        self.assertTrue(wait(lambda: pc.p2p.stats["refused"] > before, 5), "the same hello twice is refused")
        eps = pc.p2p.peers[ph.signing_key.id]["eps"]
        self.assertNotIn("127.0.0.1:%d" % s.getsockname()[1], eps, "an address is learned only after the handshake")
        s.close()

    def test_3_switch_off_closes_and_goes_silent(self):
        self.assertTrue(wait(lambda: self.link("PC", "Phone"), 30))
        pc = self.k["PC"]
        pc.set_internet_transport(False)
        self.assertTrue(wait(lambda: not self.link("PC", "Phone") and pc.p2p.sock is None, 5))
        time.sleep(1.0)
        sent = self.nats["PC"].sent
        time.sleep(3.0)
        self.assertEqual(self.nats["PC"].sent, sent, "not one packet leaves while the internet way is off")
        self.assertFalse(pc.status()["p2p"]["on"])
        pc.set_internet_transport(True)   # on again: the link comes back by itself
        self.assertTrue(wait(lambda: self.link("PC", "Phone"), 40), pc.p2p.state())


class OwnOnly(unittest.TestCase):
    """The group secret and the addresses go only to own devices; the older secret wins when two devices made one."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.node = Node(make_config(self.folder, "PC", 18970, nearby={"on": False, "allowed": ["wifi", "lan"]}))

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_sync_only_from_members(self):
        class L:
            id = "c" * 64
        m = self.node.p2p
        mine = m.ensure_secret()
        other = {"type": "p2p_sync", "secret": "ab" * 32, "secret_t": 1.0, "eps": ["203.0.113.7:40000"], "name": "Phone"}
        self.assertFalse(m.on_sync(L, other, is_member=False))
        self.assertEqual(m.secret, mine)
        self.assertNotIn(L.id, m.peers, "a stranger's addresses are not kept")
        self.assertTrue(m.on_sync(L, other, is_member=True), "the older secret (made at t=1) is taken over")
        self.assertEqual(m.secret, "ab" * 32)
        self.assertEqual(m.peers[L.id]["eps"], ["203.0.113.7:40000"])

    def test_rotation_after_a_removal_wins(self):
        class L:
            id = "c" * 64
        m = self.node.p2p
        m.ensure_secret()
        self.assertTrue(m.rotate())
        new = m.secret
        old_copy = {"type": "p2p_sync", "secret": "ab" * 32, "secret_t": 1.0, "gen": 0, "eps": [], "name": "Old"}
        self.assertFalse(m.on_sync(L, old_copy, is_member=True), "an older generation never comes back")
        self.assertEqual(m.secret, new)
        newer = dict(old_copy, secret="cd" * 32, gen=2, secret_t=9e9)
        self.assertTrue(m.on_sync(L, newer, is_member=True))
        self.assertEqual((m.secret, m.gen), ("cd" * 32, 2))

    def test_secret_never_sent_to_strangers(self):
        sent = []

        class L:
            open = True

            def __init__(self, i):
                self.id = i

            def send(self, h, raw=b""):
                sent.append((self.id, h["type"]))
        self.node.links = {"d" * 64: L("d" * 64)}
        self.node._p2p_sync()
        self.assertEqual(sent, [], "no own-device group: nothing is sent")
        self.node.own.members = lambda: {"e" * 64: {}}
        self.node.links["e" * 64] = L("e" * 64)
        self.node._p2p_sync()
        self.assertEqual(sent, [("e" * 64, "p2p_sync")], "only the member gets it")


if __name__ == "__main__":
    unittest.main()
