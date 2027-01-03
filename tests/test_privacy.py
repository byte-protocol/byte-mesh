"""Privacy slider (mesh/privacy.py, docs/PRIVACY.md): number of relays, level, relay choice, speed filter, real nodes.

Unit part (owner 22.12.2026 17:49-17:59, task gp7-privacy): the plan has exactly n relays = n devices drawn at random
from the whole network (uniform among the eligible neighbours at every position, backtracking, the last one linked to the
destination), each device once, no preference by load / price / speed / line, only devices with a verified chip place
(one chip = one link of a chain), the level is the number of relays only (no owner information anywhere, no level
«own»), a chain is kept and a fallen relay replaced for exactly its position, «too few» only when no chain of n eligible
devices exists, the speed filter is strict and says so, 0 relays without a direct way falls back.
Real part: six nodes on 127.0.0.1 (each with a lab chip place), every pair linked. Chat with 0, 1 and 3 relays:
the destination records which neighbour it saw (the sender itself only with 0 relays); a call with 3 relays travels
as an onion invitation and every relay of the chain knows only its two neighbours.

python -I -X utf8 -m unittest tests.test_privacy -v
"""
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby, privacy  # noqa: E402
from mesh.call import audio as audiomod  # noqa: E402
from mesh.node import Node  # noqa: E402

ALL_WAYS = [w for w in nearby.WAYS if w != "laser"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=20, step=0.1):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


def topo_of(spec):
    """spec: {id: {"owner", "links": [(to, kbit)], "load", "price"}} -> offers with links in both directions."""
    t = {i: {"id": i, "name": i, "account": i, "price": v.get("price", 100), "load": v.get("load", 0),
             "links": []} for i, v in spec.items()}
    for i, v in spec.items():
        for to, kbit in v.get("links", []):
            for a, b in ((i, to), (to, i)):
                if not any(x["to"] == b for x in t[a]["links"]):
                    t[a]["links"].append({"to": b, "kind": "wifi", "kbit": kbit, "rtt_ms": 10})
    return t


def full(ids, kbit=50000, **extra):
    return {i: dict({"links": [(j, kbit) for j in ids if j != i]}, **extra.get(i, {})) for i in ids}


def place_of(account):
    """Every test node has a verified chip place of its own (a TPM or an attested phone in real life)."""
    return "T:" + account if account else None


def plan(t, me, dest, cfg, seed=0, **kw):
    kw.setdefault("place_of", place_of)
    return privacy.plan(t, me, dest, privacy.clean(cfg), rng=random.Random(seed), **kw)


class Plan(unittest.TestCase):
    def test_levels(self):
        """The level is the number of relays only, the same for everyone (22.12.2026): no `own`, nothing about owners."""
        self.assertEqual(privacy.level(0)["color"], "red")
        self.assertEqual(privacy.level(0)["text"], "Direct: peer sees your address")
        self.assertEqual(privacy.level(1)["color"], "yellow")
        self.assertEqual(privacy.level(2)["text"], "Hidden from peer, relay knows both ends")
        self.assertEqual(privacy.level(3)["color"], "green")
        self.assertEqual(privacy.level(7)["text"], "Anonymous (onion-encrypted)")
        self.assertEqual(privacy.level(2)["relays"], 2)
        self.assertNotIn("own", privacy.LEVELS)
        self.assertFalse(hasattr(privacy, "owner"))
        self.assertFalse(hasattr(privacy, "independent"))

    def test_clean_free_slider(self):
        self.assertEqual(privacy.clean({"relays": 4})["relays"], 4)
        self.assertEqual(privacy.clean({"relays": 7})["relays"], 5)          # 0-5 (owner 12.12. 07:22, before 23:54: 0-10)
        self.assertEqual(privacy.clean({})["online_min"], 2)                  # online at least 2 relays (07:22)
        self.assertEqual(privacy.clean({"relays": 99})["relays"], privacy.MAX_RELAYS)
        self.assertEqual(privacy.clean({"relays": -3})["relays"], 0)
        c = privacy.clean({"min_mbit": 5, "max_mbit": 2})
        self.assertEqual(c["max_mbit"], 5)                                    # max never below min
        self.assertIsNone(privacy.clean({"max_mbit": None})["max_mbit"])      # open by default

    def test_exact_relays_each_device_once_random(self):
        ids = ["me", "dest"] + [f"r{i}" for i in range(8)]
        t = topo_of(full(ids))
        chains = set()
        for seed in range(30):
            p = plan(t, "me", "dest", {"relays": 3}, seed)
            self.assertEqual(len(p["hops"]), 4)
            self.assertEqual(p["hops"][-1], "dest")
            self.assertEqual(len(set(p["hops"][:-1])), 3)         # every device once
            self.assertNotIn("me", p["hops"])
            self.assertEqual(p["level"]["color"], "green")
            self.assertIsNone(p["note"])
            self.assertEqual(p["eligible"], 8)
            chains.add(tuple(p["hops"]))
        self.assertGreater(len(chains), 20)   # a new random chain per connection

    def test_draw_is_uniform_over_the_whole_network(self):
        """owner 22.12.2026: relays are drawn at random from the whole network, no preference by distance, load, price,
        speed or line. Eight eligible devices with very different loads, prices and speeds, 3 relays, 2000 draws: every
        device is in about 3/8 of the chains (chi-square over 8 cells, 7 degrees of freedom, far below the 99.9 % bound
        24.3), and every device is first about equally often."""
        ids = ["me", "dest"] + [f"r{i}" for i in range(8)]
        extra = {"r0": {"load": 900, "price": 500}, "r1": {"load": 0, "price": 0}, "r2": {"load": 400}, "r3": {"price": 1}}
        spec = full(ids, **extra)
        spec["r4"]["links"] = [(j, 200000 if j != "me" else 50000) for j in ids if j != "r4"]   # the fastest links
        spec["r5"]["links"] = [(j, 300) for j in ids if j != "r5"]                                # the slowest links
        t = topo_of(spec)
        for l in t["me"]["links"]:
            if l["to"] in ("r6", "r7"):
                l["net"] = "p:sameline"                                                            # on my line
        rng = random.Random(42)
        draws, firsts = 2000, {}
        counts = {f"r{i}": 0 for i in range(8)}
        for _ in range(draws):
            p = privacy.plan(t, "me", "dest", privacy.clean({"relays": 3}), rng=rng, place_of=place_of)
            for h in p["hops"][:-1]:
                counts[h] += 1
            firsts[p["hops"][0]] = firsts.get(p["hops"][0], 0) + 1
        expect = draws * 3 / 8
        chi = sum((c - expect) ** 2 / expect for c in counts.values())
        self.assertLess(chi, 24.3, counts)
        for c in counts.values():
            self.assertAlmostEqual(c / expect, 1.0, delta=0.15, msg=counts)
        chi_first = sum((c - draws / 8) ** 2 / (draws / 8) for c in firsts.values())
        self.assertLess(chi_first, 24.3, firsts)

    def test_no_preference_for_the_idle_or_the_fast_one(self):
        """Before 22.12. the least loaded relay was taken in 30 of 40 draws; now load, speed and price do not weigh."""
        ids = ["me", "dest", "busy1", "busy2", "idle"]
        t = topo_of(full(ids, **{"busy1": {"load": 500, "price": 300}, "busy2": {"load": 400}, "idle": {"load": 0, "price": 0}}))
        picks = [plan(t, "me", "dest", {"relays": 1}, s)["hops"][0] for s in range(600)]
        for x in ("busy1", "busy2", "idle"):
            self.assertAlmostEqual(picks.count(x) / 200, 1.0, delta=0.2, msg=picks.count(x))
        for prefer in ("fast", "cheap"):   # `prefer` no longer touches the relays (it may only ever steer the gateway)
            picks = [plan(t, "me", "dest", {"relays": 1, "prefer": prefer}, s)["hops"][0] for s in range(300)]
            self.assertGreater(min(picks.count(x) for x in ("busy1", "busy2", "idle")), 60)

    def test_every_relaying_device_is_drawn_chip_or_not(self):
        """owner 16.12.2026 13:52 (HARD) «Every device may relay» and 25.12.2026 23:59 «all relays recognised and
        used at random» (task fed9): every device with its relay switch on is drawn, with or without a verified chip;
        the chip decides the round reward only. Two accounts on one chip are still one link of a chain; a chipless
        device is its own place (one device = one link). The hook CHIP_RELAYS_ONLY (off) restores the chain of chips
        of 22.12.-25.12. for a test."""
        ids = ["me", "dest", "chip1", "chip2", "chip3", "nochip"]
        t = topo_of(full(ids))
        places = {"chip1": "T:a", "chip2": "T:b", "chip3": "T:c"}
        drawn = set()
        for seed in range(20):
            p = plan(t, "me", "dest", {"relays": 3}, seed, place_of=places.get)
            self.assertEqual(len(p["hops"]), 4)
            self.assertTrue(set(p["hops"][:-1]) <= {"chip1", "chip2", "chip3", "nochip"})
            self.assertEqual(p["eligible"], 4)
            drawn |= set(p["hops"][:-1])
        self.assertIn("nochip", drawn, "a chipless device is drawn like every other")
        c = privacy.candidates(t, "me", "dest", privacy.clean({}), place_of=places.get)
        self.assertIn("nochip", c)
        self.assertEqual(c["nochip"]["place"], "nochip")
        self.assertEqual(c["chip1"]["place"], "T:a")
        self.assertNotIn("owner", c["chip1"])
        for seed in range(20):   # four set, four devices: a chain of four, every device once
            p = plan(t, "me", "dest", {"relays": 4}, seed, place_of=places.get)
            self.assertEqual(set(p["hops"][:-1]), {"chip1", "chip2", "chip3", "nochip"})
        p = plan(t, "me", "dest", {"relays": 5}, 1, place_of=places.get)   # five set, four devices: too few, says so
        self.assertIsNone(p["hops"])
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual(p["possible"]["relays"], 4)
        self.assertEqual(p["short"], "Only 4 of 5 relays reachable right now.")
        self.assertEqual(p["why"], "Only 4 other devices relay for others in this network right now; every relay is one device.")
        places2 = dict(places, chip3="T:a")                                   # chip3 shares the chip of chip1: one of them
        for seed in range(20):
            p = plan(t, "me", "dest", {"relays": 3}, seed, place_of=places2.get)
            self.assertEqual(len(p["hops"]), 4)
            self.assertFalse({"chip1", "chip3"} <= set(p["hops"]))
        p = plan(t, "me", "dest", {"relays": 4}, 1, place_of=places2.get)
        self.assertIsNone(p["hops"])                                          # two chips + one chipless cannot make four links
        p = plan(t, "me", "dest", {"relays": 4}, 1, place_of=None)            # no chip book at all: every device is itself
        self.assertEqual(set(p["hops"][:-1]), {"chip1", "chip2", "chip3", "nochip"})
        self.assertEqual(p["eligible"], 4)
        old = privacy.CHIP_RELAYS_ONLY
        privacy.CHIP_RELAYS_ONLY = True
        try:
            for seed in range(10):   # the hook on: the chain of 22.12.: chips only, nochip never
                p = plan(t, "me", "dest", {"relays": 3}, seed, place_of=places.get)
                self.assertEqual(set(p["hops"][:-1]), {"chip1", "chip2", "chip3"})
            p = plan(t, "me", "dest", {"relays": 4}, 1, place_of=places.get)
            self.assertIsNone(p["hops"])
            self.assertIn("with a verified chip", p["why"])
        finally:
            privacy.CHIP_RELAYS_ONLY = old

    def test_own_devices_relay_and_are_a_destination_like_anyone(self):
        """Real home 22.12.2026: PC, laptop, tethering phone, phone A, phone C, Notebook are one own-devices group, the
        everyday phone hangs on the laptop only. The owner rule left the PC with «No relay available, you set 3». Now
        the chain runs over three of the devices (they are paid per hop like anyone) and the level is green (3 relays);
        nothing in the result names an owner. An own device as the destination gets its relays like any other (no `own`)."""
        own = ["pc", "mac", "phone_a", "phone_c", "phone_b", "surface"]
        spec = full(own)
        spec["phone"] = {"links": [("mac", 9000)]}
        t = topo_of(spec)
        for seed in range(10):
            p = plan(t, "pc", "phone", {}, seed)
            self.assertEqual(len(p["hops"]), 4)
            self.assertEqual(p["hops"][-2:], ["mac", "phone"])          # only the laptop reaches the phone
            self.assertEqual(len(set(p["hops"])), 4)
            self.assertEqual(p["level"]["color"], "green")
            self.assertIsNone(p["fallback"])
            self.assertIsNone(p["note"])
            for key in ("independent", "owners", "independent_owners", "own_device"):
                self.assertNotIn(key, p)
        p = plan(t, "pc", "surface", {}, 3)                              # an own device as the destination: 3 relays, green
        self.assertEqual(len(p["hops"]), 4)
        self.assertEqual(p["level"]["color"], "green")
        pv = privacy.preview(t, "pc", privacy.clean({}), place_of=place_of)
        self.assertEqual(pv["eligible"], 6)
        self.assertIsNone(pv["owners"])

    def test_a_relay_that_cannot_pay_forward_is_not_drawn(self):
        """1.1.2027 (task 0b79): BYTE-FjordBC with 0 BYTE sat in a chain of three and the payment hung there (a relay pays
        the next hop forward from its own balance, no credit). `cfg["can_pay"]` (node._relay_can_pay) leaves such a device
        out of the draw, `broke` counts them and the note says so; without the hook every relaying device is drawn."""
        t = topo_of(full(["me", "d", "r1", "r2", "r3", "r4"]))
        poor = {"r3", "r4"}
        cfg = dict(privacy.clean({"relays": 2}), can_pay=lambda nid, a: nid not in poor)
        for seed in range(12):
            p = privacy.plan(t, "me", "d", cfg, rng=random.Random(seed), place_of=place_of)
            self.assertEqual(set(p["hops"][:-1]), {"r1", "r2"}, p)
            self.assertEqual((p["eligible"], p["broke"]), (2, 2))
        p = privacy.plan(t, "me", "d", dict(cfg, relays=3), rng=random.Random(0), place_of=place_of)
        self.assertIsNone(p["hops"])
        self.assertIn("2 more devices would relay but hold too little BYTE to pay the next hop forward", p["note"])
        self.assertEqual(p["possible"]["relays"], 2, "what IS possible counts only relays that can pay")
        free = plan(t, "me", "d", {"relays": 3}, 0)
        self.assertEqual((free["eligible"], free.get("broke")), (4, None))
        self.assertEqual(len(free["hops"]), 4)

    def test_node_relay_can_pay_reads_the_ledger(self):
        """node._relay_can_pay: balance at the relay's own rate for the bytes of the request; a free relay always may, an
        unproven account (None) never, no ledger = no filter."""
        from types import SimpleNamespace
        from mesh.node import Node
        ledger = SimpleNamespace(balance=lambda acc: {"rich": 5_000, "poor": 0, "some": 150}.get(acc, 0))
        ok = Node._relay_can_pay(SimpleNamespace(ledger=ledger), 1)
        self.assertTrue(ok("a", {"account": "rich", "price": 100}))
        self.assertFalse(ok("b", {"account": "poor", "price": 100}))
        self.assertTrue(ok("c", {"account": "some", "price": 100}))
        self.assertFalse(ok("c", {"account": "some", "price": 200}), "150 units do not pay 200 forward")
        self.assertTrue(ok("d", {"account": "poor", "price": 0}), "a free relay pays nothing forward")
        self.assertFalse(ok("e", {"account": None, "price": 100}), "an unproven account is no relay")
        self.assertFalse(Node._relay_can_pay(SimpleNamespace(ledger=ledger), 3000)("c", {"account": "rich", "price": 100}))
        self.assertIsNone(Node._relay_can_pay(SimpleNamespace(ledger=None), 1))

    def test_one_neighbour_only_builds_three_relays(self):
        """The everyday phone (one neighbour, the laptop): the first hop is forced (a draw from a set of size 1, no
        special case), behind the laptop enough chip devices hang: a chain of 3 to the gateway exists."""
        t = topo_of({"phone": {"links": [("mac", 9000)]},
                     "mac": {"links": [("pc", 9000), ("phone_a", 9000), ("phone_c", 9000)]},
                     "pc": {"links": [("phone_a", 9000), ("phone_c", 9000), ("gw", 9000)]},
                     "phone_a": {"links": [("phone_c", 9000), ("gw", 9000)]}, "phone_c": {"links": [("gw", 9000)]}, "gw": {}})
        seconds = set()
        for seed in range(30):
            p = plan(t, "phone", "gw", {}, seed)
            self.assertEqual(len(p["hops"]), 4)
            self.assertEqual(p["hops"][0], "mac")
            self.assertEqual(len(set(p["hops"])), 4)
            seconds.add(p["hops"][1])
        self.assertEqual(seconds, {"pc", "phone_a", "phone_c"})
        p = plan(t, "phone", "gw", {"relays": 5}, 1)                     # 5 set, 4 devices between: too few, honest
        self.assertIsNone(p["hops"])
        self.assertEqual(p["possible"]["relays"], 4)
        self.assertEqual(p["short"], "Only 4 of 5 relays reachable right now.")

    def test_chain_is_kept_and_a_fallen_relay_is_replaced_in_place(self):
        """owner 22.12.2026: the chain of a connection stays while every relay is there; a relay that falls away (off the
        map, relay switch off, link gone) is replaced by a random draw for exactly that position, the others stay."""
        ids = ["me", "dest"] + [f"r{i}" for i in range(8)]
        t = topo_of(full(ids))
        p = plan(t, "me", "dest", {"relays": 3}, 1)
        keep = p["hops"][:-1]
        for seed in range(5):
            q = plan(t, "me", "dest", {"relays": 3}, seed, keep=keep)
            self.assertEqual(q["hops"], p["hops"])
            self.assertTrue(q["kept"])
        gone = keep[1]
        t2 = {k: v for k, v in t.items() if k != gone}                          # the middle relay left the map
        q = plan(t2, "me", "dest", {"relays": 3}, 2, keep=keep)
        self.assertEqual((q["hops"][0], q["hops"][2], q["hops"][3]), (keep[0], keep[2], "dest"))
        self.assertNotIn(gone, q["hops"])
        self.assertEqual(len(set(q["hops"])), 4)
        self.assertTrue(q["kept"])
        t3 = topo_of(full(ids))
        t3[keep[0]]["relay_paused"] = True                                       # the first relay switched relaying off
        q = plan(t3, "me", "dest", {"relays": 3}, 2, keep=keep)
        self.assertEqual(q["hops"][1:], p["hops"][1:])
        self.assertNotIn(keep[0], q["hops"])
        t4 = topo_of(full(ids))
        t4[keep[2]]["links"] = [l for l in t4[keep[2]]["links"] if l["to"] != "dest"]   # the last one lost its link to dest
        q = plan(t4, "me", "dest", {"relays": 3}, 2, keep=keep)
        self.assertEqual(q["hops"][:2], keep[:2])
        self.assertNotEqual(q["hops"][2], keep[2])
        self.assertIn((q["hops"][2], "dest"), privacy.route_selection.edges(t4))
        q = plan(t, "me", "dest", {"relays": 2}, 2, keep=keep)                 # the number changed: a fresh chain
        self.assertEqual(len(q["hops"]), 3)
        self.assertFalse(q["kept"])
        t5 = topo_of(full(["me", "dest", "a", "b"]))                             # an unknown relay in the chain: replaced
        q = plan(t5, "me", "dest", {"relays": 2}, 2, keep=["a", "zz"])
        self.assertEqual(q["hops"], ["a", "b", "dest"])
        self.assertTrue(q["kept"])
        q = plan(t5, "me", "dest", {"relays": 2}, 2, keep=["zz", "yy"])          # nothing of it left: a fresh chain
        self.assertEqual(set(q["hops"][:-1]), {"a", "b"})

    def test_chipless_devices_are_relays_of_the_chain(self):
        """0.102 (task 1999) drew chips only and let a chipless laptop CARRY between them, uncounted. Since 0.127 (task
        fed9, owner 16.12. 13:52 / 25.12. 23:59) the laptop is a relay like every other device: home phone P - laptop
        L (no chip) - PC - hotspot phone H - gateway G: with 3 relays the chain is L, PC, H (the only path), each counted;
        with 2 relays a chain of two of them, nobody carries uncounted; every device at most once; the destination
        never relays; a device with its relay switch off is out. With the hook CHIP_RELAYS_ONLY the carrier rule of
        0.102 is still there for a test."""
        spec = {"P": {"links": [("L", 5000)]}, "L": {"links": [("PC", 50000), ("G", 50000)]},
                "PC": {"links": [("H", 20000)]}, "H": {"links": [("G", 20000)]}, "G": {}}
        t = topo_of(spec)
        chips = {"P", "PC", "H"}
        pl = lambda a: ("T:" + a) if a in chips else None   # noqa: E731
        p = privacy.plan(t, "P", "G", privacy.clean({"relays": 3}), rng=random.Random(1), place_of=pl)
        self.assertEqual(p["hops"], ["L", "PC", "H", "G"])        # L, PC and H are the three relays
        self.assertEqual(p["chain_ids"], ["L", "PC", "H"])
        self.assertEqual(p["carriers"], 0)
        self.assertEqual(p["level"]["relays"], 3)
        self.assertEqual(p["eligible"], 3)
        q = privacy.plan(t, "P", "G", privacy.clean({"relays": 2}), rng=random.Random(1), place_of=pl)
        self.assertIsNone(q["hops"])                              # no chain of exactly two: L alone (1) or L-PC-H (3)
        self.assertEqual(q["possible"]["relays"], 1)
        q = privacy.plan(t, "P", "G", privacy.clean({"relays": 1}), rng=random.Random(1), place_of=pl)
        self.assertEqual(q["hops"], ["L", "G"])                   # the chipless laptop is the one relay
        # four set, three relaying devices: too few, honestly
        q = privacy.plan(t, "P", "G", privacy.clean({"relays": 4}), rng=random.Random(1), place_of=pl)
        self.assertIsNone(q["hops"])
        self.assertEqual(q["fallback"], "too_few")
        self.assertEqual(q["possible"]["relays"], 3)
        # the destination itself never relays: P - G(gateway) - PC: no relay chain to G over G
        t3 = topo_of({"P": {"links": [("G", 5000)]}, "G": {"links": [("PC", 50000)]}, "PC": {}})
        q = privacy.plan(t3, "P", "G", privacy.clean({"relays": 1}), rng=random.Random(1), place_of=pl)
        self.assertIsNone(q["hops"])
        self.assertEqual(q["possible"]["relays"], 0)
        # a device with its relay switch off is no relay (and no carrier)
        t4 = topo_of(spec)
        t4["L"]["relay_paused"] = True
        q = privacy.plan(t4, "P", "G", privacy.clean({"relays": 1}), rng=random.Random(1), place_of=pl)
        self.assertIsNone(q["hops"])
        old = privacy.CHIP_RELAYS_ONLY
        privacy.CHIP_RELAYS_ONLY = True
        try:   # the hook on: the carrier rule of 0.102, L carries uncounted between the chips
            p = privacy.plan(t, "P", "G", privacy.clean({"relays": 2}), rng=random.Random(1), place_of=pl)
            self.assertEqual(p["hops"], ["L", "PC", "H", "G"])
            self.assertEqual(p["chain_ids"], ["PC", "H"])
            self.assertEqual(p["carriers"], 1)
            self.assertEqual(p["eligible"], 2)
        finally:
            privacy.CHIP_RELAYS_ONLY = old

    def test_chipless_and_chip_devices_drawn_uniformly_and_kept(self):
        """The draw is uniform over chip and chipless devices alike (task fed9): me - {L, M} (no chip) - {A, B} (chips) -
        dest; with 2 relays every chain is one of L/M then one of A/B, each about equally often; a kept chain goes on
        with a fallen relay replaced in place (the carrier rule of 0.102 is gone: nothing is uncounted)."""
        spec = {"me": {"links": [("L", 5000), ("M", 5000)]}, "L": {"links": [("A", 5000), ("B", 5000)]},
                "M": {"links": [("A", 5000), ("B", 5000)]}, "A": {"links": [("dest", 5000)]}, "B": {"links": [("dest", 5000)]},
                "dest": {}}
        t = topo_of(spec)
        pl = lambda a: ("T:" + a) if a in ("A", "B") else None   # noqa: E731
        first, second = {"L": 0, "M": 0}, {"A": 0, "B": 0}
        for seed in range(400):
            p = privacy.plan(t, "me", "dest", privacy.clean({"relays": 2}), rng=random.Random(seed), place_of=pl)
            self.assertEqual(len(p["hops"]), 3)                  # relay, relay, dest
            self.assertEqual(p["carriers"], 0)
            first[p["hops"][0]] += 1
            second[p["hops"][1]] += 1
        self.assertGreater(min(first.values()), 150)
        self.assertGreater(min(second.values()), 150)
        p = privacy.plan(t, "me", "dest", privacy.clean({"relays": 2}), rng=random.Random(3), place_of=pl)
        keep = p["chain_ids"]
        t2 = {k: v for k, v in t.items() if k != keep[0]}   # the first relay left: the second stays, the first is redrawn
        q = privacy.plan(t2, "me", "dest", privacy.clean({"relays": 2}), rng=random.Random(9), place_of=pl, keep=keep)
        self.assertEqual(q["chain_ids"][1], keep[1])
        self.assertNotEqual(q["chain_ids"][0], keep[0])
        self.assertTrue(q["kept"])

    def test_speed_filter_strict_and_clear(self):
        spec = {"me": {"links": [("s1", 2000), ("f1", 90000), ("f2", 90000)]},
                "s1": {"links": [("dest", 2000)]}, "f1": {"links": [("f2", 90000), ("dest", 90000)]},
                "f2": {"links": [("dest", 90000)]}, "dest": {}}
        t = topo_of(spec)
        p = plan(t, "me", "dest", {"relays": 1, "min_mbit": 10}, 2)
        self.assertIn(p["hops"][0], ("f1", "f2"))
        p = plan(t, "me", "dest", {"relays": 3, "min_mbit": 10})
        self.assertIsNone(p["hops"])
        self.assertIn("Only 2 relays match your filter, 3 needed", p["note"])
        p = plan(t, "me", "dest", {"relays": 3, "min_mbit": 0, "max_mbit": 5})   # one candidate: singular (task 4c8f, G13)
        self.assertIn("Only 1 relay matches your filter, 3 needed", p["note"])
        p = plan(t, "me", "dest", {"relays": 1, "min_mbit": 0, "max_mbit": 5})
        self.assertEqual(p["hops"][0], "s1")                                   # upper limit: only the slow one

    def test_zero_without_direct_falls_back(self):
        t = topo_of({"me": {"links": [("r", 9000)]}, "r": {"links": [("dest", 9000)]}, "dest": {}})
        p = plan(t, "me", "dest", {"relays": 0})
        self.assertIsNone(p["hops"])
        self.assertEqual(p["fallback"], "no_direct")

    def test_default_three_and_chosen(self):
        """owner 14.12. 18:19: 3 relays from the factory; whoever set a number keeps it (also configs from before)."""
        self.assertEqual(privacy.DEFAULT_RELAYS, 3)
        c = privacy.clean({})
        self.assertEqual((c["relays"], c["chosen"]), (3, False))
        self.assertEqual(privacy.clean(None)["relays"], 3)
        c = privacy.clean({"relays": 1})
        self.assertEqual((c["relays"], c["chosen"]), (1, True))
        c = privacy.clean({"min_mbit": 5}, old={"relays": 0})            # a config from before 14.12. holding 0: kept
        self.assertEqual((c["relays"], c["chosen"]), (0, True))
        c = privacy.clean({"min_mbit": 5}, old={"min_mbit": 1})          # a config without a number: 3
        self.assertEqual((c["relays"], c["chosen"]), (3, False))
        c = privacy.clean({"prefer": "cheap"}, old=privacy.clean({}))    # the factory default stays «not chosen»
        self.assertEqual((c["relays"], c["chosen"]), (3, False))

    def test_too_few_says_what_is_possible(self):
        """Fewer relays than set: never a silent block; `possible` = what is reachable, a short note for the app.
        Only when no chain of n eligible devices exists (22.12.2026); the texts name no owner."""
        t = topo_of(full(["me", "dest", "r1", "r2"]))
        p = plan(t, "me", "dest", {"relays": 3}, 3)
        self.assertIsNone(p["hops"])
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual(p["possible"]["relays"], 2)
        self.assertEqual(p["possible"]["level"]["color"], "yellow")
        self.assertEqual(len(p["possible"]["hops"]), 3)
        self.assertEqual(p["short"], "Only 2 of 3 relays reachable right now.")
        t = topo_of(full(["me", "dest", "r1", "r2"]))                      # 5 set, 2 and 1 and direct possible: every option
        p = plan(t, "me", "dest", {"relays": 5}, 3)
        self.assertEqual([o["relays"] for o in p["options"]], [2, 1, 0])
        self.assertEqual([o["level"]["color"] for o in p["options"]], ["yellow", "yellow", "red"])
        self.assertEqual(p["possible"]["relays"], 2)
        t = topo_of(full(["me", "dest"]))                                 # only the direct way
        p = plan(t, "me", "dest", {})
        self.assertEqual(p["possible"]["relays"], 0)
        self.assertEqual(p["possible"]["level"]["color"], "red")
        self.assertEqual(p["short"], "No relay available, you set 3.")
        t = topo_of({"me": {"links": [("r1", 9000)]}, "r1": {}, "dest": {}})   # nothing reaches dest
        p = plan(t, "me", "dest", {})
        self.assertIsNone(p["possible"])
        self.assertEqual(p["short"], "No route to this device right now.")
        t = topo_of({"me": {"links": [("a", 9000), ("b", 9000)]}, "a": {"links": [("dest", 9000)]},
                     "b": {"links": [("dest", 9000)]}, "dest": {}})
        p = plan(t, "me", "dest", {"relays": 2}, 1)
        self.assertIsNone(p["hops"])                                      # a and b are not linked: no chain of 2 devices
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual(p["possible"]["relays"], 1)
        self.assertEqual(p["short"], "Only 1 of 2 relays reachable right now.")
        for text in (p["note"], p["short"]):
            self.assertNotIn("owner", text.lower())

    def test_more_relays_than_set_is_said_honestly(self):
        """The only way runs over MORE devices than set (real 21.12.2026, task cb9a: the phone on mobile data reaches the
        laptop only, the laptop the PC, the PC the gateway; slider 1): the note says that, never the nonsense «Only 2 of 1
        relays reachable»; the option offers that chain (2 relays, yellow) and «Search with 2 relays» takes it."""
        t = topo_of({"me": {"links": [("mac", 9000)]}, "mac": {"links": [("pc", 9000)]},
                     "pc": {"links": [("gw", 9000)]}, "gw": {}})
        p = plan(t, "me", "gw", {"relays": 1}, 1)
        self.assertIsNone(p["hops"])
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual(p["possible"]["relays"], 2)
        self.assertEqual(p["possible"]["level"]["color"], "yellow")
        self.assertEqual(p["short"], "Reachable only over 2 relays right now.")
        p = plan(t, "me", "gw", {"relays": 2}, 1)
        self.assertEqual(p["hops"], ["mac", "pc", "gw"])
        self.assertIsNone(p["note"])

    def test_route_over_the_destinations_other_device_is_a_route_like_any(self):
        """Real 20.12.2026 (task 4de8): PC and laptop one group, the Phone B reaches the PC only over the laptop. The laptop
        is a relay like any other now: slider 3 says «Only 1 of 3», the option «1 relay» is yellow, slider 1 goes."""
        t = topo_of({"phone_b": {"links": [("mac", 9000)]}, "mac": {"links": [("pc", 9000)]}, "pc": {}})
        p = plan(t, "phone_b", "pc", {}, 1)
        self.assertEqual(p["fallback"], "too_few")
        self.assertEqual([o["relays"] for o in p["options"]], [1])
        self.assertEqual(p["options"][0]["level"]["color"], "yellow")
        self.assertEqual(p["short"], "Only 1 of 3 relays reachable right now.")
        p = plan(t, "phone_b", "pc", {"relays": 1}, 1)
        self.assertEqual(p["hops"], ["mac", "pc"])
        self.assertEqual(p["level"]["color"], "yellow")
        self.assertIsNone(p["fallback"])
        self.assertIsNone(p["note"])


class RealNodes(unittest.TestCase):
    N_RELAYS = 4

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-privacy-")
        cls.nodes = {}
        names = ["Sender", "Dest"] + [f"Relay{i}" for i in range(1, cls.N_RELAYS + 1)]
        for name in names:
            c = {"name": name, "data_dir": os.path.join(cls.folder, name), "join_key": "45" * 32, "token": "t", "pause_relay": False, "markup": 0,
                 "app_port": free_port(), "price": 0, "relay_free": True, "listen": [], "connect": [],
                 "nearby": {"interval": 1, "allowed": ALL_WAYS}, "contacts_only": False,
                 "lab_loopback": True}   # many nodes on one machine stand for many devices (Sybil guard: node._net_tag)
            p = os.path.join(cls.folder, name + ".json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(c, f)
            n = Node(p)
            n.nearby.drivers = {w: nearby.ExternalDriver(w) for w in ALL_WAYS}
            n.calls.audio_factory = lambda role: audiomod.LoopAudio()
            cls.nodes[name] = n
        ns = list(cls.nodes.values())
        for i, a in enumerate(ns):
            for b in ns[i + 1:]:
                port = free_port()
                b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
                a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        places = {n.account.id: "L:" + n.name for n in ns}   # every lab node a verified chip of its own (node._wire_places)
        for n in ns:
            n.cfg["lab_places"] = places
            n.online = True
            n.start()
        everyone = {n.signing_key.id for n in ns}
        assert wait(lambda: all(everyone - {n.signing_key.id} <= set(n.topo) and
                                len(n.links) == len(ns) - 1 for n in ns), 40), "mesh did not come up"
        time.sleep(2)
        cls.timings = {}

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            n.calls.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)
        if cls.timings:
            print("\nchat over 127.0.0.1 per number of relays (ms):", cls.timings)

    def chat(self, relays):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": relays}})
        r = s.send_chat(d.signing_key.id, f"hello with {relays} relays")
        self.assertEqual(r["state"], "delivered", r)
        seen = d.seen_log[-1]
        self.timings.setdefault(relays, []).append(r["stat"]["duration_ms"])
        return r, seen

    def test_chat_zero_one_three(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        r, seen = self.chat(0)
        self.assertEqual(len(r["stat"]["route"]), 2)
        self.assertEqual(seen["hop"], s.signing_key.id)
        self.assertTrue(seen["direct"])
        self.assertEqual(d.chat[-1]["seen_from"]["hop_name"], "Sender")
        r, seen = self.chat(1)
        self.assertEqual(len(r["stat"]["route"]), 3)
        self.assertNotEqual(seen["hop"], s.signing_key.id)
        self.assertTrue(seen["hop_name"].startswith("Relay"))
        self.assertFalse(seen["direct"])
        r, seen = self.chat(3)
        route = r["stat"]["route"]
        self.assertEqual(len(route), 5)
        self.assertEqual(len(set(route[1:4])), 3)
        self.assertTrue(all(x.startswith("Relay") for x in route[1:4]))
        self.assertEqual(seen["hop_name"], route[3])           # the destination sees only the last relay
        st = s.privacy_state()
        self.assertEqual(st["level"]["color"], "green")
        self.assertIn(3, st["measured"])
        s.settings({"privacy": {"relays": 0}})

    def test_online_at_least_two_relays(self):
        """owner 12.12. 07:22: over the internet at least 2 relays, offline the slider as it is (0 = direct)."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 0}})
        try:
            s._route_online = lambda c, t=None: True                # the way to Dest runs over the internet
            r = s.send_chat(d.signing_key.id, "online, slider at 0")
            self.assertEqual(r["state"], "delivered", r)
            route = r["stat"]["route"]
            self.assertEqual(len(route), 4)                   # Sender, 2 relays, Dest
            self.assertTrue(all(x.startswith("Relay") for x in route[1:3]))
            rr = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            self.assertEqual(rr["privacy"]["online_min"], 2)
            s.settings({"privacy": {"relays": 0, "min_mbit": 100000}})   # not enough relays: said, nothing sent with fewer
            rr = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            self.assertIsNone(rr["chosen"])
            self.assertIn("Over the internet at least 2 relays", rr["note"])
            s.settings({"privacy": {"relays": 0, "min_mbit": 0}})
            del s._route_online                               # offline (only direct ways): 0 = direct
            r = s.send_chat(d.signing_key.id, "offline, slider at 0")
            self.assertEqual(len(r["stat"]["route"]), 2)
        finally:
            s.__dict__.pop("_route_online", None)
            s.settings({"privacy": {"relays": 0, "min_mbit": 0}})

    def test_chain_kept_per_connection_new_one_per_destination(self):
        """owner 22.12.2026: the chain of a connection (area, destination) stays while its relays are there, so eight chats
        to Dest travel the same chain; another destination gets its own random chain; a new number of relays, a new chain."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 2}})
        try:
            chains = {tuple(s.send_chat(d.signing_key.id, "x")["stat"]["route"]) for _ in range(8)}
            self.assertEqual(len(chains), 1)
            other = self.nodes["Relay1"]
            r = s.routes_for("send", {"type": "payment", "node": other.signing_key.id}, 2000)
            self.assertEqual(len(r["chosen"]["hops"]), 3)
            self.assertFalse(r["privacy"]["kept"])                    # its own first draw
            s.settings({"privacy": {"relays": 3}})
            r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            self.assertEqual(len(r["chosen"]["hops"]), 4)
            self.assertFalse(r["privacy"]["kept"])
        finally:
            s.settings({"privacy": {"relays": 0}})

    def test_filter_too_strict_says_so(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3, "min_mbit": 100000}})
        r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
        self.assertIsNone(r["chosen"])
        self.assertIn("match your filter", r["note"])
        s.settings({"privacy": {"relays": 0, "min_mbit": 0}})

    def test_default_three_from_factory(self):
        """A node whose config never held `privacy` runs with 3 relays, not chosen; the state tells the app the default."""
        n = self.nodes["Relay1"]
        self.assertNotIn("privacy", n.cfg)
        c = n.privacy_cfg()
        self.assertEqual((c["relays"], c["chosen"]), (3, False))
        st = n.privacy_state()
        self.assertEqual((st["default"], st["max"], st["online_min"]), (3, 5, 2))
        self.assertEqual(st["level"]["color"], "green")

    def test_continue_with_fewer_is_one_tap(self):
        """5 relays set, 4 there: the route says what is possible, the message goes with the one-time override only."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 5}})
        try:
            r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            self.assertIsNone(r["chosen"])
            pv = r["privacy"]
            self.assertEqual((pv["fallback"], pv["set"], pv["default"]), ("too_few", 5, 3))
            self.assertEqual(pv["possible"]["relays"], self.N_RELAYS)
            self.assertEqual(pv["possible"]["level"]["color"], "green")
            self.assertEqual([o["relays"] for o in pv["options"]], [4, 3, 2, 1, 0])   # every choice, best first
            self.assertEqual(pv["short"], f"Only {self.N_RELAYS} of 5 relays reachable right now.")
            w = s.send_chat(d.signing_key.id, "waits")                     # without the override: waits, says why
            self.assertEqual(w["state"], "outbox")
            self.assertEqual(w["privacy"]["fallback"], "too_few")
            self.assertEqual(w["privacy"]["possible"]["relays"], self.N_RELAYS)
            self.assertIn("reachable right now", w["note"])
            r2 = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000, relays=self.N_RELAYS)
            self.assertEqual(len(r2["chosen"]["hops"]), self.N_RELAYS + 1)
            self.assertEqual(r2["privacy"]["override"], self.N_RELAYS)
            self.assertEqual(r2["privacy"]["set"], 5)
            ok = s.send_chat(d.signing_key.id, "continue with fewer", relays=self.N_RELAYS)
            self.assertEqual(ok["state"], "delivered", ok)
            self.assertEqual(len(ok["stat"]["route"]), self.N_RELAYS + 2)
            self.assertEqual(s.privacy_cfg()["relays"], 5)                 # the setting itself did not move
        finally:
            with s.lock:
                s.outbox[:] = [e for e in s.outbox if e.get("text") != "waits"]
            s.settings({"privacy": {"relays": 0}})

    def test_own_device_is_a_destination_like_any_other(self):
        """owner 22.12.2026: no special case for own devices. Sender and Dest in one own-devices group, slider 3: the
        payment route has 3 relays and the level green, nothing says `own` or `own_device` (before: direct, level «own»)."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        with s.lock:   # 0.111: the offer carries no `owner` any more (task 803e); an old node's offer may still say it
            s.topo[d.signing_key.id]["owner"] = s.offer().get("owner") or s.account.id
            self.assertNotIn("owner", s.offer(), "the offer must not tell which devices share a wallet (22.12. HART)")
            self.assertTrue(all("net" not in l for l in s.offer()["links"]), "no address hash per link (reversible)")
        try:
            r = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            self.assertEqual(len(r["chosen"]["hops"]), 4, r.get("privacy"))
            self.assertEqual(r["privacy"]["level"]["color"], "green")
            self.assertNotIn("own_device", r["privacy"])
            self.assertNotIn("independent", r["privacy"])
            with s.lock:
                s.topo[d.signing_key.id]["exit"] = {"price": 101}
            r = s.routes_for("browse", {"type": "web", "node": d.signing_key.id}, 2000)   # the own gateway: relays in front
            self.assertEqual(len(r["chosen"]["hops"]), 4, r.get("privacy"))
            self.assertEqual(r["privacy"]["level"]["color"], "green")
        finally:
            with s.lock:
                s.topo[d.signing_key.id].pop("exit", None)
            s.settings({"privacy": {"relays": 0}})

    def test_chain_stays_for_the_connection_and_a_fallen_relay_is_replaced(self):
        """owner 22.12.2026: per (area, destination) the chain is kept while every relay is there; a relay that left the
        map is replaced for exactly its position; the chain is dropped with the destination."""
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        s.__dict__.pop("_privacy_chains", None)   # no chain from an earlier test of this class
        try:
            r1 = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
            hops = r1["chosen"]["hops"]
            self.assertEqual(len(hops), 4)
            self.assertFalse(r1["privacy"]["kept"])
            for _ in range(3):
                r2 = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
                self.assertEqual(r2["chosen"]["hops"], hops)
                self.assertTrue(r2["privacy"]["kept"])
            gone = hops[1]
            with s.lock:
                saved = s.topo.pop(gone)
            try:
                r3 = s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
                self.assertEqual((r3["chosen"]["hops"][0], r3["chosen"]["hops"][2:]), (hops[0], hops[2:]))
                self.assertNotIn(gone, r3["chosen"]["hops"])
                self.assertTrue(r3["privacy"]["kept"])
            finally:
                with s.lock:
                    s.topo[gone] = saved
            with s.lock:
                dsaved = s.topo.pop(d.signing_key.id)
            try:
                s.routes_for("send", {"type": "payment", "node": d.signing_key.id}, 2000)
                self.assertNotIn(("send", d.signing_key.id), s._privacy_chains)   # dropped with the destination
            finally:
                with s.lock:
                    s.topo[d.signing_key.id] = dsaved
        finally:
            s.settings({"privacy": {"relays": 0}})

    def test_call_three_relays_onion_invite(self):
        s, d = self.nodes["Sender"], self.nodes["Dest"]
        s.settings({"privacy": {"relays": 3}})
        st = s.calls.start(d.signing_key.id)
        # on 127.0.0.1 the ringing answer can be back before start() returns its state (race seen 12.12., task 0c2c)
        self.assertIn(st["call"]["state"], ("calling", "ringing"))
        route = list(s.calls.call.route)
        self.assertEqual(len(route), 4)
        self.assertTrue(wait(lambda: d.calls.call and d.calls.call.state == "incoming"))
        d.calls.accept()
        self.assertTrue(wait(lambda: s.calls.call and s.calls.call.state == "active"))
        cid = s.calls.call.cid
        by_id = {n.signing_key.id: n for n in self.nodes.values()}
        chain = [s.signing_key.id] + route
        for i, rid in enumerate(route[:-1]):     # every relay knows only its two neighbours
            c = by_id[rid].calls.circuits.get(cid)
            self.assertIsNotNone(c, by_id[rid].name)
            self.assertEqual({c["a"], c["b"]}, {chain[i], chain[i + 2]})
        seen = [e for e in d.seen_log if e["what"] == "call"][-1]
        self.assertEqual(seen["hop"], route[-2])     # the callee sees the last relay, not the caller
        self.assertFalse(seen["direct"])
        time.sleep(2)
        self.assertEqual(len(s.calls.call.route), 4)  # never moved to the direct link
        s.calls.hangup()
        self.assertTrue(wait(lambda: d.calls.call is None))
        s.settings({"privacy": {"relays": 0}})


if __name__ == "__main__":
    unittest.main()
