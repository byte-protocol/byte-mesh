"""Rounds.on_link hands the beacon history to a peer ONCE; a link that comes back gets the rounds since (release watch
run 6, task 9c92, 29.12.2026).

Measured on the real devices with 0.139 (run 4, task 3ca1): the phone on mobile data fell off the entry-point server
every few minutes and every reconnect moved 2.4 MB in each direction within 2.5 minutes; 75-85 % of a fresh link's first
megabyte was the beacon history of KEEP_ROUNDS = 288 rounds that `on_link` sent to EVERY new link, also to a peer that
had it already. The burst choked the slow link («Resource temporarily unavailable»), the node dropped it, and the next
handshake started the next burst. Now `sent_hist` notes, per peer, the round up to which the history went over (after
every chunk, so a link that dies in the middle leaves nothing behind for good), and the next link of that peer starts one
round below it."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import rounds as roundsmod  # noqa: E402
from tests.test_round_places import Link, S, net_of  # noqa: E402

BACK = 100   # rounds of history the node holds in the test (the real node: KEEP_ROUNDS = 288)


class DyingLink(Link):
    """Sends fail from the n-th «beacon» message on (the socket died in the middle of the hand-over)."""

    def __init__(self, die_at):
        super().__init__()
        self.die_at = die_at

    def send(self, m):
        if m.get("type") == "beacon" and sum(1 for x in self.out if x.get("type") == "beacon") >= self.die_at:
            raise OSError("link died")
        super().send(m)


def node_with_history():
    """A node whose beacon list holds the pairs of BACK more rounds behind the lab round (the lab round copied forward,
    round by round: on_link only hands them over, it does not check them again) while the last of them runs."""
    g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
    R = Rs[0]
    have = sorted(R.msgs)
    assert have, "the lab network left beacon messages behind"
    src = R.msgs[have[-1]]
    for r in range(have[-1] + 1, have[-1] + 1 + BACK):
        R.msgs[r] = {acc: {k: dict(m, round=r) for k, m in v.items() if m} for acc, v in src.items()}
    R.first, R.last = have[0], have[-1] + BACK   # the last copied round is NOW + 1 (a commitment for the next round)
    R.now = lambda t=None: R.last - 1
    return R


def beacons(link):
    return [m for m in link.out if m.get("type") == "beacon"]


def rounds_sent(link):
    return sorted({m["round"] for b in beacons(link) for m in b["list"]})


def hist_bytes(link):
    return sum(len(json.dumps(b, separators=(",", ":"))) for b in beacons(link))


def link_of(peer_id):
    l = Link()
    l.peer = {"id": peer_id}
    return l


class HistoryOncePerPeer(unittest.TestCase):
    def test_returning_peer_gets_the_rounds_since_only(self):
        R = node_with_history()
        first = link_of("ab" * 32)
        R.on_link(first)
        self.assertEqual(rounds_sent(first)[0], R.first, "a peer never seen gets the whole history")
        self.assertEqual(rounds_sent(first)[-1], R.last)
        self.assertEqual(R.sent_hist["ab" * 32], R.now(), "noted up to the round that runs now")
        back = link_of("ab" * 32)
        R.on_link(back)
        self.assertEqual(rounds_sent(back), [R.now() - 1, R.now(), R.last],
                         "the link that came back: one round back from the hand-over")
        ratio = hist_bytes(back) / hist_bytes(first)
        self.assertLess(ratio, 0.05, f"the second handshake carries {ratio:.1%} of the first")

    def test_another_peer_still_gets_everything(self):
        R = node_with_history()
        R.on_link(link_of("ab" * 32))
        other = link_of("cd" * 32)
        R.on_link(other)
        self.assertEqual(rounds_sent(other)[0], R.first)
        self.assertEqual(rounds_sent(other)[-1], R.last)

    def test_link_without_peer_id_keeps_the_old_way(self):
        R = node_with_history()
        for _ in range(2):   # a lab link without a peer: the whole history every time (nothing to note it under)
            l = Link()
            R.on_link(l)
            self.assertEqual(rounds_sent(l)[0], R.first)
        self.assertEqual(R.sent_hist, {})

    def test_dying_link_leaves_nothing_behind(self):
        R = node_with_history()
        total = len(R._history(R.now() - roundsmod.KEEP_ROUNDS))
        self.assertGreater(total, 512, "more than one chunk, so a link can die between two")
        dying = DyingLink(die_at=1)
        dying.peer = {"id": "ef" * 32}
        R.on_link(dying)
        got1 = rounds_sent(dying)
        self.assertEqual(len(beacons(dying)), 1, "one chunk went over, then the link died")
        noted = R.sent_hist["ef" * 32]
        self.assertEqual(noted, got1[-1] - 1, "noted one round below the chunk's last round (it may be cut in two)")
        back = link_of("ef" * 32)
        R.on_link(back)
        got2 = rounds_sent(back)
        self.assertEqual(got2[0], noted - 1)
        self.assertEqual(sorted(set(got1) | set(got2)), list(range(R.first, R.last + 1)), "together: every round")
        self.assertLess(len(got2), len(got1), "the rest is smaller than what went over first")
        self.assertEqual(R.sent_hist["ef" * 32], R.now())


if __name__ == "__main__":
    unittest.main()
