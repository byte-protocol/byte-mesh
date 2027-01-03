"""«seed:chip» (docs/REWARD.md §21, task 5194, owner 24.12.2026 «Ja»): in a network whose genesis name carries the tag,
the round seed takes only the reveals of accounts with a verified chip place; a free key reveals like everybody and moves
nothing (one chip = at most one bit). A network without the tag (generalprobe 7 and older) is unchanged.

python -I -X utf8 -m unittest discover -s tests -p test_seed_chip.py
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, lottery, rounds as roundsmod  # noqa: E402
from mesh.balance import Rejected  # noqa: E402
from tests.test_audit_gaps import ROUND_S, FakeNode, beacon_pairs, feed, lap_end  # noqa: E402

S = 5


def net(seed):
    g = fairnet.make("seed test", start=int(time.time()) - 100 * ROUND_S, round_s=ROUND_S, dev=True, seed=seed, commit=None)   # raw beacons (task 3812)
    chip, free = FakeNode(g), FakeNode(g)   # chip holds a place, free is a key without any chip
    places = {chip.account.id: "L:chip-0"}
    pairs = beacon_pairs(g["network"], [chip.account, free.account], S + 1)
    Rs = []
    for x in (chip, free):
        R = roundsmod.Rounds(x)
        R.place_of = places.get
        feed(R, pairs)
        R.now = lambda t=None: S + 2
        R.clock = lap_end(R, S)
        Rs.append(R)
    return g, chip, free, Rs


class SeedChip(unittest.TestCase):
    def test_tag_in_the_name_and_the_id(self):
        g = fairnet.make("x", seed="chip")
        self.assertIn(" | lot:place | seed:chip", g["name"])   # «| stake:live» follows since 0.112 (task 4616)
        self.assertTrue(fairnet.seed_chip(g))
        fairnet.check(g)
        plain = fairnet.make("x", seed=None)
        self.assertFalse(fairnet.seed_chip(plain))
        self.assertNotEqual(g["network"], plain["network"])
        with self.assertRaises(Rejected):   # nobody bolts the tag onto an existing network: the name is part of the id
            fairnet.check(dict(plain, name=plain["name"] + " | seed:chip"))
        self.assertTrue(fairnet.seed_chip(fairnet.make("default of 0.108")))   # the default of every new block

    def test_plain_network_takes_every_timely_reveal(self):
        g, chip, free, Rs = net(None)
        R = Rs[0]
        self.assertEqual(sorted(R.seed_inputs(S + 1)), sorted([chip.account.id, free.account.id]))
        self.assertEqual(R.closing(S + 1), sorted([chip.account.id, free.account.id]))
        both = lottery.seed(lottery.genesis_seed(g["network"]), S + 1, list(R.beacon.timely(S + 1).values()))
        self.assertEqual(R.seed(S + 1), both)

    def test_chip_network_takes_only_the_chip_places(self):
        g, chip, free, Rs = net("chip")
        R, Rfree = Rs
        self.assertEqual(list(R.seed_inputs(S + 1)), [chip.account.id])
        self.assertEqual(R.closing(S + 1), [chip.account.id])          # no chip place, no seat
        only = lottery.seed(lottery.genesis_seed(g["network"]), S + 1, [R.beacon.timely(S + 1)[chip.account.id]])
        self.assertEqual(R.seed(S + 1), only)
        self.assertEqual(Rfree.seed(S + 1), only)                       # the free key's own node derives the same seed
        body = R.body(S)
        self.assertEqual(body["revealers"], [chip.account.id])
        self.assertEqual(body["relays"], [chip.account.id])
        self.assertEqual(body["seed"], only.hex())
        self.assertEqual(R.incompatible(S, body), "")
        self.assertEqual(Rfree.incompatible(S, body), "")
        # a proposer that lets the free key into the seed is refused by every voter
        bad = dict(body, revealers=sorted([chip.account.id, free.account.id]))
        bad["seed"] = lottery.seed(lottery.genesis_seed(g["network"]), S + 1, list(R.beacon.timely(S + 1).values())).hex()
        self.assertEqual(R.incompatible(S, bad), "a revealer without a chip place")
        self.assertEqual(Rfree.incompatible(S, bad), "a revealer without a chip place")


if __name__ == "__main__":
    unittest.main()
