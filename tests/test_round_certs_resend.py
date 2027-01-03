"""Rounds.on_link hands a returning peer the certificates it did NOT get yet (release watch run 5, task 0251).

Found on the real devices on 29.12.2026 (tools/fleet/divergence.py): the PC held no certificate for 14 rounds the server
had certified (109-120, 123, 163, 164) and told its user «never certified, nothing minted» for them, while its ledger held
the money of those rounds from the checkpoint. One way there: `on_link` noted the handed-over rounds in `sent_certs`
BEFORE sending; a link that died in the middle of the loop left the peer without the rest for good (every later link of
that peer started above them). Now the note follows every successful send, and the settled event carries the digest of
the body so two devices' logs can be compared round by round."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import rounds as roundsmod  # noqa: E402
from tests.test_round_places import Link, S, collect, net_of  # noqa: E402


class DyingLink(Link):
    """Sends fail from the n-th «round» message on (the socket died in the middle of the hand-over)."""

    def __init__(self, die_at):
        super().__init__()
        self.die_at = die_at

    def send(self, m):
        if m.get("type") == "round" and sum(1 for x in self.out if x.get("type") == "round") >= self.die_at:
            raise OSError("link died")
        super().send(m)


def certified_node():
    """A node that holds the certificates of rounds S, S+1, S+2 (S from the lab round, the two others copies of it with
    the round number changed: on_link only hands them over, it does not check them again)."""
    g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
    for X in Rs:
        X.settle(S)
    cert = collect(Rs, 0)
    R = Rs[3]
    assert R.take_round_cert(cert)
    for s in (S + 1, S + 2):
        R.certs[s] = dict(cert, round=dict(cert["round"], round=s))
    R.now = lambda t=None: S + 10
    return nodes[3], R, cert


class ResendAfterDeadLink(unittest.TestCase):
    def test_peer_gets_the_rest_with_its_next_link(self):
        node, R, cert = certified_node()
        self.assertEqual(sorted(R.certs), [S, S + 1, S + 2])
        peer_id = "ab" * 32
        dying = DyingLink(die_at=1)
        dying.peer = {"id": peer_id}
        R.on_link(dying)
        got = [m["cert"]["round"]["round"] for m in dying.out if m.get("type") == "round"]
        self.assertEqual(got, [S], "one certificate went over, then the link died")
        self.assertEqual(R.sent_certs.get(peer_id), S, "only what was really handed over is noted")
        back = Link()
        back.peer = {"id": peer_id}
        R.on_link(back)
        got = [m["cert"]["round"]["round"] for m in back.out if m.get("type") == "round"]
        self.assertEqual(got, [S + 1, S + 2], "the returning peer gets exactly the rest")
        self.assertEqual(R.sent_certs.get(peer_id), S + 2)
        again = Link()
        again.peer = {"id": peer_id}
        R.on_link(again)
        self.assertEqual([m for m in again.out if m.get("type") == "round"], [], "nothing twice")

    def test_link_dead_before_the_first_certificate_notes_nothing(self):
        node, R, cert = certified_node()
        peer_id = "cd" * 32
        dying = DyingLink(die_at=0)
        dying.peer = {"id": peer_id}
        R.on_link(dying)
        self.assertNotIn(peer_id, R.sent_certs)
        back = Link()
        back.peer = {"id": peer_id}
        R.on_link(back)
        self.assertEqual([m["cert"]["round"]["round"] for m in back.out if m.get("type") == "round"], [S, S + 1, S + 2])

    def test_settled_event_carries_the_digest(self):
        node, R, cert = certified_node()
        ev = [(text, kw) for kind, text, kw in node.events if kind == "round" and kw.get("how") == "certified" and kw.get("round") == S]
        self.assertEqual(len(ev), 1)
        text, kw = ev[0]
        self.assertEqual(kw["digest"], roundsmod.Rounds.digest(cert["round"]))
        self.assertTrue(text.endswith(" · digest " + kw["digest"][:12]), text)


if __name__ == "__main__":
    unittest.main()
