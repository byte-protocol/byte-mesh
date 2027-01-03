"""The dialer's kind names the link on both sides (task ccd0, 21.12.2026).

Real case: the laptop dials the phone's listener over the owner's WireGuard tunnel with a fixed address of kind "internet";
the phone's TCP listener is kind "wifi". Before 0.88 the phone's offer said "wifi" and the laptop's "internet" for the same
link, route_selection.edges dropped it, and the phone on mobile data had «No route to this device» to the laptop's internet
gateway although the link was alive. No network is touched: a socket pair stands for the TCP connection.
"""
import socket
import threading
import unittest

from mesh import link as linkmod
from mesh import route_selection
from mesh.crypto import Sealer, SigningKey, canonical, verify


class FakeNode:
    """What handshake() needs of a node: a signing key, a sealer and a signed profile."""

    def __init__(self, name):
        self.signing_key, self.sealer, self.public_name = SigningKey(), Sealer(), name

    def profile(self):
        sb = {"id": self.signing_key.id, "x": self.sealer.pub, "name": self.public_name}
        sb["sig"] = self.signing_key.sign(b"BYTE-profile|" + canonical({k: sb[k] for k in ("id", "x", "name")}))
        return sb

    @staticmethod
    def profile_valid(sb):
        return verify(sb["id"], b"BYTE-profile|" + canonical({k: sb[k] for k in ("id", "x", "name")}), sb["sig"])


def pair(dial_kind, listen_kind, old_dialer=False):
    """Handshake between a dialer and a listener over a socket pair; returns (dialer link, listener link)."""
    a, b = socket.socketpair()
    me, you = FakeNode("laptop"), FakeNode("phone")
    out = {}

    def listen():
        out["l"] = linkmod.handshake(b, you, b"k" * 32, False, listen_kind, "10.20.0.201:5")

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    if old_dialer:   # a dialer before 0.88 sends no kind: the listener's kind stays
        orig = linkmod.canonical
        linkmod.canonical = lambda o: orig({k: v for k, v in o.items() if k != "kind"} if isinstance(o, dict) else o)
        try:
            out["d"] = linkmod.handshake(a, me, b"k" * 32, True, dial_kind, "10.20.0.4:8481")
        finally:
            linkmod.canonical = orig
    else:
        out["d"] = linkmod.handshake(a, me, b"k" * 32, True, dial_kind, "10.20.0.4:8481")
    t.join(5)
    for l in out.values():
        l.sock.close()
    return out["d"], out["l"]


class LinkKind(unittest.TestCase):
    def test_1_listener_takes_the_dialers_internet_kind(self):
        d, l = pair("internet", "wifi")
        self.assertEqual((d.kind, l.kind), ("internet", "internet"))

    def test_2_wifi_stays_wifi(self):
        d, l = pair("wifi", "wifi")
        self.assertEqual((d.kind, l.kind), ("wifi", "wifi"))

    def test_3_a_listener_of_another_kind_keeps_its_own(self):
        d, l = pair("internet", "bluetooth")   # not a TCP listener: its kind is the truth of its way
        self.assertEqual((d.kind, l.kind), ("internet", "bluetooth"))

    def test_4_a_made_up_kind_is_not_adopted(self):
        d, l = pair("bluetooth", "wifi")   # a TCP link is never Bluetooth, whatever the dialer claims
        self.assertEqual(l.kind, "wifi")

    def test_5_an_older_dialer_without_kind_leaves_the_listener_as_before(self):
        d, l = pair("internet", "wifi", old_dialer=True)
        self.assertEqual((d.kind, l.kind), ("internet", "wifi"))

    def test_6_edges_count_a_link_one_side_still_calls_wifi_as_internet(self):
        """An older listener (0.87) names the tunnel link "wifi", the dialer "internet": the route choice keeps it."""
        topo = {"L": {"links": [{"to": "P", "kind": "internet", "kbit": 1000, "rtt_ms": 250}]},
                "P": {"links": [{"to": "L", "kind": "wifi", "kbit": 1000, "rtt_ms": 250}]}}
        e = route_selection.edges(topo)
        self.assertEqual(e[("L", "P")]["kind"], "internet")
        self.assertEqual(e[("P", "L")]["kind"], "internet")
        topo["P"]["links"][0]["kind"] = "bluetooth"   # two different real ways: still no edge
        self.assertEqual(route_selection.edges(topo), {})


if __name__ == "__main__":
    unittest.main()
