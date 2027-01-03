"""Links over a slow, shared hotspot stay up (15.12.2026, task cab7).

Real failure (owner 18:10: «auf dem Handy sehe ich eins, dann zwei, dann wieder eins»): every Wi-Fi link to the Phone B
fell and came back every 10-30 s. Three causes, each tested here:
1. /api/status held the node lock while it worked (3 s on the PC, 30 s on the Phone B); a new link waited in _new_link
   without sending a word and the neighbour closed it after FIRST_SIGN_S.
2. getaddrinfo(own host name) hung 5 s on the Phone B (no name server) and the status asked it five times.
3. The Phone A hotspot had 1-3 s round trip and 40 % loss: a living link was silent past the fixed 8 s.
"""
import os
import socket
import sys
import threading
import time
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import nearby, node as nodemod, owndevices  # noqa: E402
from mesh.node import Node  # noqa: E402


def link(kind="wifi", bytes_in=100):
    return SimpleNamespace(kind=kind, bytes_in=bytes_in)


class SendTimeout(unittest.TestCase):
    def test_send_timeout_takes_on_this_system(self):
        # armv7 musl (Phone B) refused the "ll" timeval with EINVAL and the send stayed without limit (15.12. 21:03)
        from mesh.link import set_send_timeout
        s = socket.socket()
        try:
            self.assertTrue(set_send_timeout(s, 15))
        finally:
            s.close()

    def test_falls_back_to_the_64_bit_timeval(self):
        from mesh import link as linkmod
        seen = []

        class Sock:
            def setsockopt(self, level, opt, val):
                seen.append(len(val) if isinstance(val, bytes) else val)
                if isinstance(val, bytes) and len(val) != 16:
                    raise OSError(22, "Invalid argument")
        if sys.platform == "win32":
            self.skipTest("Windows takes milliseconds")
        self.assertTrue(linkmod.set_send_timeout(Sock(), 15))
        self.assertEqual(seen[-1], 16)


class SilenceLimit(unittest.TestCase):
    def test_good_wifi_keeps_the_fast_limit(self):
        l = link()
        for _ in range(10):
            Node.note_rtt(l, 0.01)
        self.assertEqual(Node.silence_limit(l), nodemod.LINK_DEAD_S)

    def test_slow_hotspot_gets_more_time(self):
        l = link()
        for r in (1.2, 2.9, 0.8, 2.0, 2.6, 1.5):   # measured at the Phone A hotspot, 15.12. 18:40
            Node.note_rtt(l, r)
        lim = Node.silence_limit(l)
        self.assertGreater(lim, 15)
        self.assertLessEqual(lim, nodemod.SILENCE_MAX_S)

    def test_a_pong_stuck_behind_a_busy_node_does_not_stretch_the_limit_for_ever(self):
        l = link()
        for r in (9, 30, 60, 90):   # PC node 15.12. 19:30: pongs late behind a share storm, not a slow way
            Node.note_rtt(l, r)
        self.assertEqual(Node.silence_limit(l), nodemod.SILENCE_MAX_S)

    def test_link_over_a_phone_hotspot_gets_the_hotspot_floor(self):
        # Phone A hotspot 15.12. 22:00-22:12: the Phone C link fell every ~5 min after 8 s of silence and was back 1-3 s later
        class Sock:
            def getsockname(self):
                return ("192.168.43.1", 8470)

            def getpeername(self):
                return ("192.168.43.196", 40000)
        l = link()
        l.sock = Sock()
        for _ in range(10):
            Node.note_rtt(l, 0.01)
        self.assertEqual(Node.silence_limit(l), nodemod.HOTSPOT_DEAD_S)
        l.sock = None   # no addresses: the plain Wi-Fi floor as before
        self.assertEqual(Node.silence_limit(l), nodemod.LINK_DEAD_S)

    def test_handshake_seeds_the_estimate(self):
        l = link()
        l.hs_s = 6.0   # handshake took 6 s: a 3 s round trip
        self.assertGreater(Node.silence_limit(l), nodemod.LINK_DEAD_S)

    def test_fresh_silent_link_still_falls_fast(self):
        l = link(bytes_in=0)
        l.hs_s = 0.05
        self.assertEqual(Node.silence_limit(l), nodemod.FIRST_SIGN_S)
        l.hs_s = 4.0   # a slow way: the first frame may need a few round trips too
        self.assertEqual(Node.silence_limit(l), 12.0)

    def test_bluetooth_keeps_its_own_floor(self):
        self.assertEqual(Node.silence_limit(link("bluetooth")), nodemod.LINK_DEAD_SLOW["bluetooth"])

    def test_nonsense_rtt_is_ignored(self):
        l = link()
        Node.note_rtt(l, -5)
        Node.note_rtt(l, 99999)
        self.assertIsNone(getattr(l, "srtt", None))


class HostLookup(unittest.TestCase):
    def setUp(self):
        self.saved = dict(nearby._HOST)
        nearby._HOST.update(t=0.0, ok=True, infos=[])

    def tearDown(self):
        nearby._HOST.update(self.saved)

    def test_a_hanging_lookup_is_asked_once(self):
        calls = []

        def slow(*a, **k):
            calls.append(1)
            raise socket.gaierror(-3, "Try again")
        real = socket.getaddrinfo
        socket.getaddrinfo = slow
        try:
            for _ in range(5):
                nearby.local_ips()
                nearby.host_addresses()
        finally:
            socket.getaddrinfo = real
        self.assertEqual(len(calls), 1)


class StatusLock(unittest.TestCase):
    def test_status_does_not_hold_the_node_lock_while_it_works(self):
        """While status() computes (slow parts), another thread gets the node lock at once."""
        import tempfile
        d = tempfile.mkdtemp()
        cfg = os.path.join(d, "c.json")
        import json
        with open(os.path.join(d, "hotspot.json"), "w") as f:
            json.dump({"enabled": False, "share": False}, f)
        with open(cfg, "w") as f:
            json.dump({"name": "T", "data_dir": d, "app_port": 0, "listen": [], "connect": [],
                       "join_key": "00" * 32, "nearby": {"allowed": ["wifi", "lan"], "on": False}}, f)
        n = Node(cfg)
        inside, release = threading.Event(), threading.Event()
        real = n.relay_state

        def slow_relay_state():
            inside.set()
            release.wait(5)
            return real()
        n.relay_state = slow_relay_state
        t = threading.Thread(target=n.status, daemon=True)
        t.start()
        self.assertTrue(inside.wait(5))
        got = n.lock.acquire(timeout=1)
        if got:
            n.lock.release()
        release.set()
        t.join(5)
        self.assertTrue(got, "status() kept the node lock while it worked")


class ShareCardsDoNotCircle(unittest.TestCase):
    def test_a_known_card_is_not_new_again(self):
        """PC 15.12. 19:30 (py-spy): half the node's time in Store.save from add_card; every known card counted as new and
        was passed on again, so the cards circled for ever in each ring of links."""
        import tempfile
        from tests import test_finder
        n = test_finder.Stub(tempfile.mkdtemp())
        other = test_finder.SigningKey()
        store = test_finder.shares.Store(tempfile.mkdtemp(), other)
        b = test_finder.shares.Builder(store, "public")
        b.start("a.txt", "text/plain")
        b.write(b"x" * 3000)
        card = store.items[b.finish("Title", "Text")]["card"]
        saves = []
        real = n.shares.store.save
        n.shares.store.save = lambda: saves.append(1) or real()
        self.assertTrue(n.shares.store.add_card(card))
        self.assertFalse(n.shares.store.add_card(card))
        self.assertFalse(n.shares.store.add_card(dict(card)))
        self.assertEqual(len(saves), 1)


class HubKeepsCableLinks(unittest.TestCase):
    """PC 15.12. 20:29: «BYTE-Oak34: over the hotspot of BYTE-Glen15, no direct link» closed the USB cable link PC-Phone C
    as soon as the Phone C also joined the Phone A hotspot; the pair then went cable, Bluetooth, Wi-Fi, gone, again and again."""

    def setUp(self):
        from mesh import hub
        self.hub = hub

        class Sock:
            def __init__(self, me, other):
                self.me, self.other = me, other

            def getsockname(self):
                return (self.me, 1)

            def getpeername(self):
                return (self.other, 2)
        self.Sock = Sock
        hub_link = SimpleNamespace(id="H", kind="wifi", open=True, sock=Sock("192.168.43.12", "192.168.43.1"))
        node = SimpleNamespace(signing_key=SimpleNamespace(id="ME"), links={"H": hub_link})
        self.h = hub.Hub(node)
        self.h.hubs["H"] = {"members": {"ME", "R"}, "t": time.time(), "name": "Glen15"}

    def test_wifi_through_the_same_hotspot_gives_way(self):
        l = SimpleNamespace(id="R", kind="wifi", sock=self.Sock("192.168.43.12", "192.168.43.196"))
        self.assertEqual(self.h.blocks("R", l), "H")

    def test_cable_and_bluetooth_stay(self):
        usb = SimpleNamespace(id="R", kind="wifi", sock=self.Sock("192.168.82.12", "192.168.82.123"))
        bt = SimpleNamespace(id="R", kind="bluetooth", sock=None)
        self.assertIsNone(self.h.blocks("R", usb))
        self.assertIsNone(self.h.blocks("R", bt))

    def test_without_a_link_the_hub_decides_as_before(self):
        self.assertEqual(self.h.blocks("R"), "H")


class OwnMembersCache(unittest.TestCase):
    def test_members_checked_once_for_the_same_lists(self):
        import tempfile
        o = owndevices.OwnDevices(os.path.join(tempfile.mkdtemp(), "own.json"), SimpleNamespace(id="me"), None, lambda: "x")
        o.certs.append({"device": "me", "group": "g", "root": True})
        calls = []
        real = owndevices._check_cert
        owndevices._check_cert = lambda c: calls.append(1) or False
        try:
            for _ in range(5):
                o.members()
            self.assertEqual(len(calls), 1)
            o.certs.append({"device": "x", "group": "g", "root": True})   # a new certificate: checked again
            o.members()
            self.assertEqual(len(calls), 3)
        finally:
            owndevices._check_cert = real


if __name__ == "__main__":
    unittest.main()
