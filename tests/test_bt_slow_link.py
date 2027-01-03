"""Slow ways (Bluetooth) keep their link while big messages travel (15.12.2026, task 1a02).

Real failure: PC <-> Phone C / Phone A over Bluetooth closed every 25-50 s. At link start each side sent the whole ledger
(950 kB) and every certificate (2 MB) in one message each; at ~50 kB/s the receiver saw no whole message for 15 s and
closed ("no sign of life"), and the busy link held the heartbeat of all other links (the Wi-Fi link to the Phone B fell too).
"""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import balance, bt_rfcomm, node as nodemod  # noqa: E402
from mesh.link import Link  # noqa: E402
from tests import test_bt_rfcomm  # noqa: E402

wait = test_bt_rfcomm.wait


class Slow:
    """A socket that lets `rate` bytes per second out, like an RFCOMM link with ~20 kB/s."""

    def __init__(self, s, rate):
        self.s, self.rate = s, rate

    def sendall(self, data):
        for i in range(0, len(data), 1024):
            self.s.sendall(data[i:i + 1024])
            time.sleep(1024 / self.rate)

    def __getattr__(self, k):
        return getattr(self.s, k)


def pair(rate=20000):
    x, y = socket.socketpair()
    k1, k2 = b"\x01" * 32, b"\x02" * 32
    a = Link(Slow(x, rate), "bluetooth", {"id": "b", "name": "B"}, k1, k2, "bt a")
    b = Link(y, "bluetooth", {"id": "a", "name": "A"}, k2, k1, "bt b")
    return a, b


class LinkPieces(unittest.TestCase):
    def test_part_of_a_big_frame_is_a_sign_of_life(self):
        a, b = pair()
        got = []
        threading.Thread(target=lambda: got.append(b.receive()), daemon=True).start()
        threading.Thread(target=lambda: a.send({"type": "ledger"}, b"x" * 60000), daemon=True).start()   # ~3 s on the way
        time.sleep(1.5)
        self.assertFalse(got)                                  # the frame is not whole yet ...
        self.assertLess(time.time() - b.last_rx, 0.5)          # ... but its pieces keep the link alive
        self.assertTrue(wait(lambda: got, 10))
        self.assertEqual(got[0][0]["type"], "ledger")
        a.close()
        b.close()

    def test_send_without_waiting_gives_up_on_a_busy_link(self):
        a, b = pair()
        with a._lock:   # another frame is leaving right now
            t0 = time.time()
            self.assertFalse(a.send({"type": "ping"}, wait=False))
            self.assertLess(time.time() - t0, 0.2)
        self.assertTrue(a.send({"type": "ping"}, wait=False))
        self.assertEqual(b.receive()[0]["type"], "ping")
        a.close()
        b.close()

    def test_rfcomm_keeps_the_send_timeout(self):
        seen = []

        class S:
            def setsockopt(self, *a):
                seen.append(a)
        c = bt_rfcomm.ChunkSock(S())
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)    # TCP options: not for RFCOMM
        c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, 15000)
        self.assertEqual(seen, [(socket.SOL_SOCKET, socket.SO_SNDTIMEO, 15000)])


class CertPages(unittest.TestCase):
    def test_only_newer_certificates_after_a_known_one(self):
        class L:
            lock = threading.Lock()
            certs = {f"r{i}": {"n": i} for i in range(10)}
        lst = L()
        self.assertEqual(balance.Ledger.last_cert_id(lst), "r9")
        self.assertEqual([len(p) for p in balance.Ledger.cert_pages(lst, 4)], [4, 4, 2])
        self.assertEqual(balance.Ledger.cert_pages(lst, 4, after="r6"), [[{"n": 7}, {"n": 8}, {"n": 9}]])
        self.assertEqual(len(balance.Ledger.cert_pages(lst, 64, after="gone")[0]), 10)   # unknown: all of them


class InNodeSlow(unittest.TestCase):
    setUp, tearDown, node = test_bt_rfcomm.InNode.setUp, test_bt_rfcomm.InNode.tearDown, test_bt_rfcomm.InNode.node

    def test_heartbeat_does_not_wait_for_a_busy_link(self):
        n = self.node("PC", "AA:BB:CC:00:00:03")
        pings = []

        class Fake:
            def __init__(self, name, busy):
                self.peer, self.kind, self.busy = {"name": name}, "wifi", busy
                self.open, self.last_rx, self.bytes_in, self.hb_tx = True, time.time(), 1, 0

            def send(self, header, raw=b"", wait=True):
                if self.busy:                  # a 2 MB frame over Bluetooth is leaving
                    if wait:
                        time.sleep(30)
                    return False
                if header.get("type") == "ping":
                    pings.append(self.peer["name"])
                return True

            def close(self):
                self.open = False
        n.links = {"bt": Fake("Phone C", True), "wifi": Fake("Phone B", False)}
        t = threading.Thread(target=n.heartbeat_once, daemon=True)
        t.start()
        t.join(2)
        self.assertFalse(t.is_alive())                 # before: stuck behind the Bluetooth link, the Phone B got no ping
        self.assertEqual(pings, ["Phone B"])
        self.assertEqual(n.links["bt"].hb_tx, 0)       # tried again on the next tick
        n.links = {}

    def test_offers_do_not_wait_for_a_busy_link(self):
        # 0.54 on the PC (15.12. 16:30-17:20): the reader thread of every Wi-Fi link passed offers on and waited behind
        # the Bluetooth link that was sending a ledger page; it read nothing, and the link fell after 8 s, again and again
        n = self.node("PC", "AA:BB:CC:00:00:03")
        links, far = {}, {}
        for i, kind in (("bt", "bluetooth"), ("w1", "wifi"), ("w2", "wifi")):
            x, y = socket.socketpair()
            links[i] = Link(x, kind, {"id": i, "name": i}, b"" * 32, b"" * 32, i)
            far[i] = Link(y, kind, {"id": "pc", "name": "PC"}, b"" * 32, b"" * 32, i)
        n.links = links

        def run(target, *args):
            t = threading.Thread(target=target, args=args, daemon=True)
            t.start()
            t.join(2)
            return not t.is_alive()
        with links["bt"]._lock:   # a ledger page is leaving over Bluetooth right now
            self.assertTrue(run(n._send_offer))
            self.assertEqual(far["w1"].receive()[0]["type"], "offers")
            self.assertEqual(far["w2"].receive()[0]["type"], "offers")
            other = self.node("Phone B", "00:11:22:33:44:55")
            self.assertTrue(run(n._take_offers, links["w1"], [other.offer()]))   # passing a new offer on: the same
            self.assertEqual(far["w2"].receive()[0]["list"][0]["id"], other.signing_key.id)
        n.links = {}
        for x in list(links.values()) + list(far.values()):
            x.close()

    def test_a_reader_busy_with_a_message_is_not_a_dead_way(self):
        # 0.55 on the PC (17:31-17:50): readers waited in shares._broadcast behind the Bluetooth link; their Wi-Fi links
        # were silent only because the reader was not reading, and the heartbeat closed them after 8 s
        n = self.node("PC", "AA:BB:CC:00:00:03")
        x, y = socket.socketpair()
        l = Link(x, "wifi", {"id": "w", "name": "Phone B"}, b"" * 32, b"" * 32, "w")
        l.bytes_in, l.last_rx, l.busy = 100, time.time() - 30, time.time() - 5
        n.links = {"w": l}
        n.heartbeat_once()
        self.assertTrue(l.open)                        # busy reader: not judged
        l.busy = False
        n.heartbeat_once()
        self.assertFalse(l.open)                       # really silent while reading: closed as before
        n.links = {}
        y.close()

    def test_a_reader_stuck_behind_a_hung_link_does_not_hide_the_silence(self):
        # Phone B 15.12. 21:03 (task cab7): every reader waited for the send lock of one dead hotspot link; all links stayed
        # «connected» for 15 min with nothing heard, the neighbours dialled again and again
        n = self.node("Phone B", "00:11:22:33:44:55")
        x, y = socket.socketpair()
        l = Link(x, "wifi", {"id": "w", "name": "PC"}, b"" * 32, b"" * 32, "w")
        l.bytes_in, l.last_rx, l.busy = 100, time.time() - 900, time.time() - nodemod.BUSY_MAX_S - 1
        n.links = {"w": l}
        n.heartbeat_once()
        self.assertFalse(l.open)
        n.links = {}
        y.close()

    def test_small_ledger_pages_over_bluetooth(self):
        a = self.node("PC", "AA:BB:CC:00:00:03")
        b = self.node("Phone C", "AA:BB:CC:00:00:07")
        sizes = {}
        for n in (a, b):
            orig = n.ledger.cert_pages
            n.ledger.cert_pages = lambda size=balance.LIST_MAX, after=None, o=orig, nm=n.name: (sizes.__setitem__(nm, size), o(size, after))[1]
        for n in self.nodes:
            n.start()
        x, y = socket.socketpair()
        b.attach_stream(bt_rfcomm.ChunkSock(y), False, "bluetooth", "bt AA:BB:CC:00:00:03")
        a.attach_stream(bt_rfcomm.ChunkSock(x), True, "bluetooth", "bt AA:BB:CC:00:00:07")
        self.assertTrue(wait(lambda: len(sizes) == 2))
        self.assertEqual(list(sizes.values()), [nodemod.SYNC_PAGE_SLOW] * 2)   # both sides, small pages


if __name__ == "__main__":
    unittest.main()
