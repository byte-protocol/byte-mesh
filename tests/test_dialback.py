"""Dial-back (task 4616, phone E 24.12.2026 21:42): a node remembers the internet neighbours that dialed it and dials them
itself after a restart, so a phone whose node was killed in the background has a link seconds after the app opens instead
of waiting for the dial-in node's next try. Without any link the route note says so («Not connected to any BYTE device yet»).

python -X utf8 -m unittest tests.test_dialback -v
"""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402
from tests.test_link_robust import stop, wait  # noqa: E402

P_PHONE, P_VPS = 19941, 19942


class DialBack(unittest.TestCase):
    def setUp(self):   # everything runs on loopback here, which a real node never dials back
        p = mock.patch.object(Node, "_dialback_host_ok", staticmethod(lambda host: host == "127.0.0.1"))
        p.start()
        self.addCleanup(p.stop)

    def test_own_and_loopback_addresses_are_never_dialed_back(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch.stopall()   # the real predicate
        self.assertFalse(Node._dialback_host_ok("127.0.0.1"))
        self.assertFalse(Node._dialback_host_ok("fe80::1"))
        with mock.patch.object(nodemod.nearby, "_iface_addresses", lambda: {"10.20.0.1": "wg0"}):
            self.assertFalse(Node._dialback_host_ok("10.20.0.1"))   # the dial-in node's own address (a forward ends there)
            self.assertTrue(Node._dialback_host_ok("10.20.0.4"))

    def test_phone_dials_the_dial_in_node_back_after_a_restart(self):
        folder = tempfile.mkdtemp()
        # the phone: listens, has no «connect» entry (like the Android app); the dial-in node: listens AND dials the phone
        phone_cfg = make_config(folder, "Phone", 19950, listen=[{"host": "127.0.0.1", "port": P_PHONE, "kind": "wifi"}])
        vps_cfg = make_config(folder, "Vps", 19951, listen=[{"host": "0.0.0.0", "port": P_VPS, "kind": "wifi"}],
                              connect=[{"host": "127.0.0.1", "port": P_PHONE, "kind": "internet"}])
        phone, vps = Node(phone_cfg), Node(vps_cfg)
        try:
            phone.start()
            vps.start()
            self.assertTrue(wait(lambda: vps.signing_key.id in phone.links and phone.links[vps.signing_key.id].open, 20))
            # the phone learnt where the dial-in node listens: on the socket address, with the announced port
            adr = f"127.0.0.1:{P_VPS}"
            self.assertTrue(wait(lambda: adr in phone.dialback, 5), phone.dialback)
            e = phone.dialback[adr]
            self.assertEqual((e["host"], e["port"], e["id"], e["kind"]), ("127.0.0.1", P_VPS, vps.signing_key.id, "internet"))
            def on_disk():
                try:
                    with open(os.path.join(folder, "Phone", "dialback.json"), encoding="utf-8") as f:
                        return adr in json.load(f)
                except OSError:   # Windows: the file is being replaced right now
                    return False
            self.assertTrue(wait(on_disk, 5))
            self.assertTrue(any(e["type"] == "dialback" and "dial 127.0.0.1" in e["text"] for e in phone.events))
            # the phone's own dialer runs but dials nothing while the link lives (one link, not two)
            self.assertIn(adr, phone._dialing)
            time.sleep(2)
            self.assertEqual(len([l for l in phone.links.values() if l.open]), 1)
            self.assertEqual(vps.dialback, {})   # the dialer remembers nobody: only the side that was dialed does
        finally:
            stop(phone)
        # the phone's node restarts (the app was killed in the background); the dial-in node is in its backoff: a long wait
        with mock.patch.object(nodemod, "DIAL_BACKOFF_MAX_S", 600), mock.patch.object(nodemod, "DIAL_RETRY_S", 600):
            vps.dial_state[f"127.0.0.1:{P_PHONE}"] = {"fails": 9, "next": time.time() + 600}
            time.sleep(1.0)   # the old link dies on the dial-in side
            phone2 = Node(phone_cfg)
            try:
                self.assertEqual(list(phone2.dialback), [adr])   # loaded from disk
                t0 = time.time()
                phone2.start()
                self.assertTrue(wait(lambda: vps.signing_key.id in phone2.links and phone2.links[vps.signing_key.id].open, 20))
                self.assertLess(time.time() - t0, 15)   # seconds, not the dial-in node's backoff
                self.assertTrue(any(l.open and l.address == adr for l in phone2.links.values()))   # the phone dialed
            finally:
                stop(phone2, vps)

    def test_entry_follows_the_node_that_really_answers(self):
        """Phone E: the laptop's dial came through the hub's address, so the entry said «laptop» for 10.20.0.1:8481 where the
        dial-in node answers. Linked to the dial-in node (inbound), the phone must not handshake there every few seconds."""
        folder = tempfile.mkdtemp()
        phone_cfg = make_config(folder, "Phone2", 19960, listen=[{"host": "127.0.0.1", "port": 19945, "kind": "wifi"}])
        vps_cfg = make_config(folder, "Vps2", 19961, listen=[{"host": "0.0.0.0", "port": 19946, "kind": "wifi"}],
                              connect=[{"host": "127.0.0.1", "port": 19945, "kind": "internet"}])
        phone, vps = Node(phone_cfg), Node(vps_cfg)
        adr = "127.0.0.1:19946"
        with mock.patch.object(nodemod, "DIAL_RETRY_S", 0.5):
            try:
                phone.start()
                vps.start()
                self.assertTrue(wait(lambda: adr in phone.dialback, 20))
            finally:
                stop(phone)
            time.sleep(1.0)
            fp = os.path.join(folder, "Phone2", "dialback.json")
            with open(fp, encoding="utf-8") as f:
                d = json.load(f)
            d[adr]["id"] = "11" * 32   # as if another node had dialed through this address (a masquerading hub)
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            phone2 = Node(phone_cfg)
            try:
                self.assertEqual(phone2.dialback[adr]["id"], "11" * 32)
                time.sleep(1.5)   # the stopped phone's listener took one last dial of the other side (test stop() is no full shutdown)
                before = len([e for e in vps.events if e["type"] == "connected" and "Phone2" in e["text"]])
                phone2.start()
                self.assertTrue(wait(lambda: vps.signing_key.id in phone2.links and phone2.links[vps.signing_key.id].open, 20))
                time.sleep(3)   # six retry periods: no second handshake, the entry now names the node that answered
                self.assertEqual(phone2.dialback[adr]["id"], vps.signing_key.id)
                self.assertEqual(len([e for e in vps.events if e["type"] == "connected" and "Phone2" in e["text"]]), before + 1)
                self.assertEqual(len([l for l in phone2.links.values() if l.open]), 1)
                self.assertEqual(len([l for l in vps.links.values() if l.open and l.id == phone2.signing_key.id]), 1)
            finally:
                stop(phone2, vps)

    def test_wifi_neighbours_are_not_remembered(self):
        """A neighbour on the own Wi-Fi (nearby radio finds it) is not dialed back; dial-back is for internet ways only."""
        folder = tempfile.mkdtemp()
        p = mock.patch.object(nodemod.nearby, "way_of_sock", lambda sock: "wifi")   # loopback would count as «unknown»
        p.start()
        self.addCleanup(p.stop)
        a_cfg = make_config(folder, "A", 19952, listen=[{"host": "127.0.0.1", "port": 19943, "kind": "wifi"}])
        b_cfg = make_config(folder, "B", 19953, listen=[{"host": "127.0.0.1", "port": 19944, "kind": "wifi"}],
                            connect=[{"host": "127.0.0.1", "port": 19943, "kind": "wifi"}])
        a, b = Node(a_cfg), Node(b_cfg)
        try:
            a.start()
            b.start()
            self.assertTrue(wait(lambda: b.signing_key.id in a.links and a.links[b.signing_key.id].open, 20))
            time.sleep(1)
            self.assertEqual(a.dialback, {})
            self.assertFalse(os.path.exists(os.path.join(folder, "A", "dialback.json")))
        finally:
            stop(a, b)

    def test_route_note_without_any_link(self):
        folder = tempfile.mkdtemp()
        k = Node(make_config(folder, "Alone", 19954))
        try:
            r = k.routes_for("browse", {"type": "web"}, 3000)
            self.assertIsNone(r.get("chosen"))
            self.assertIn("Not connected to any BYTE device yet", r["note"])   # relays 0: the plain route list
            r = k.routes_for("browse", {"type": "web"}, 3000, relays=3)           # relays 3 (the phone): the privacy plan
            self.assertIsNone(r.get("chosen"))
            self.assertIn("Not connected to any BYTE device yet", r["note"])
            self.assertIn("Not connected to any BYTE device yet", r["privacy"]["note"])
        finally:
            stop(k)

    def test_dialback_ports_are_the_tcp_listeners(self):
        folder = tempfile.mkdtemp()
        k = Node(make_config(folder, "Ports", 19955, listen=[{"host": "0.0.0.0", "port": 8481, "kind": "wifi"},
                                                                {"host": "127.0.0.1", "port": 8489, "kind": "bluetooth"},
                                                                {"host": "127.0.0.1", "port": 8482, "kind": "wifi"}]))
        self.assertEqual(k.dialback_ports(), [8481])   # loopback listeners and Bluetooth are nothing to dial back


if __name__ == "__main__":
    unittest.main()
