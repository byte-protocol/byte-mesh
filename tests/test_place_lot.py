"""Place lot (owner 21.12.2026 22:41, task a2db; docs/PLACE-LOT.md, docs/REWARD.md §18): taking part in the free control
channel IS the lot of the round reward.

- Every chip place of the closing list (commit + reveal in time, chip-signed) weighs `lottery.PLACE_LOT` (1 B) for free each
  round; what its drawn wage tickets bring comes on top. Role «relay» for everybody; the «start» role is reached only
  without the chip rule (lab path) and on networks minted before 0.89.
- HARD condition (owner 21.12.2026 21:57): a device with 0 balance earns from its first round without paying anything.
- A quiet round with stake pays its relays (before: the relay pot went to the stakers or stayed unminted).
- Sybil: a key without a chip holds no place and no lot; k accounts on one chip are one lot (owner 16.12.2026 13:52,
  15.12.2026 23:39).
- Control-channel bytes never weigh per byte: the round body has no such input (task 8675: chatter is free to make).
- The node's own wage ticket is OFF by default (setting `wage_ticket` 0); the setting still works when the owner sets it.
- Only in a network whose genesis name carries the tag «lot:place» (`fairnet.place_lot`, the default of every block made
  since 0.90): a money rule never changes under a running network (generalprobe 6 keeps the start-share rule).

python -I -X utf8 -m unittest discover -s tests -t . -p test_place_lot.py
"""
import json
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, lottery, notary, reward, rounds as roundsmod  # noqa: E402
from mesh.balance import Ledger, Rejected  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attack_4de8 import S, ask_all, cert_of, place_net  # noqa: E402
from tests.test_audit_gaps import FakeNode, genesis  # noqa: E402
from tests.test_round_places import holds  # noqa: E402

NET = "net-a2db"
R = 5


def four_places():
    accs = sorted(SigningKey().id for _ in range(4))
    return accs, {a: f"L:chip-{i}" for i, a in enumerate(accs)}.get


def derive(relays, place_of, tickets=(), stakes=None, whole=True, seed=None, place_lot=True):
    return lottery.derive(NET, R, seed or secrets.token_bytes(32), relays, list(tickets), place_of, stakes or {}, True, 0, whole,
                          place_lot)


def by_role(rr):
    out = {}
    for q in rr:
        out.setdefault(q["chip"]["role"], {})[q["to"]] = q["amount"]
    return out


class PlaceLot(unittest.TestCase):
    def test_every_chip_place_weighs_one_free_lot(self):
        accs, pl = four_places()
        rr = derive(accs, pl)
        got = by_role(rr)
        self.assertEqual(set(got), {"relay"}, "role relay for everybody, no start share any more")
        self.assertEqual(sorted(got["relay"]), accs)
        self.assertEqual({q["chip"]["lots"] for q in rr}, {lottery.PLACE_LOT})
        self.assertEqual({q["chip"]["total"] for q in rr}, {4 * lottery.PLACE_LOT})
        self.assertEqual(sum(got["relay"].values()), reward.reward(R), "payout:whole, nobody staked: the whole reward to the places")
        self.assertEqual(len({v // 10 ** 6 for v in got["relay"].values()}), 1, "equal shares")
        for q in rr:
            reward.check_receipt(q, NET)
        # a network without payout:whole: the relay pot (80 %) to the places, the stakers' 20 % stay unminted
        old = by_role(derive(accs, pl, whole=False))
        self.assertEqual(set(old), {"relay"})
        self.assertEqual(set(old["relay"].values()), {reward.pots(R)[0] // 4})

    def test_quiet_round_with_stake_pays_the_relays(self):
        """The gap of task 5c88: stake in the network, nobody paid a wage ticket. Before 0.89 the stakers took the whole
        round (payout:whole) or the 80 % stayed unminted; now the relays hold their places' lots and get their 80 %."""
        accs, pl = four_places()
        staker = accs[0]
        got = by_role(derive(accs, pl, stakes={staker: 1000}))
        self.assertEqual(set(got), {"relay", "confirm"})
        self.assertEqual(got["confirm"], {staker: reward.pots(R)[1]}, "20 % to the one staker")
        self.assertEqual(sum(got["relay"].values()), reward.pots(R)[0], "80 % to the four places")
        self.assertEqual(sorted(got["relay"]), accs, "the staker's place earns like every other place")
        old = by_role(derive(accs, pl, stakes={staker: 1000}, whole=False))
        self.assertEqual(sum(old["relay"].values()), reward.pots(R)[0] - reward.pots(R)[0] % 4)
        self.assertEqual(old["confirm"], {staker: reward.pots(R)[1]})

    def test_wage_tickets_add_weight_on_top(self):
        accs, pl = four_places()
        payer = SigningKey().id
        seed = secrets.token_bytes(32)
        rr = derive(accs, pl, tickets=[(payer, 1, lottery.MIN_LOT)], seed=seed)
        drawn = lottery.route(seed, f"{payer}:1", accs, place_of=pl, shared=True)
        self.assertEqual(len(set(drawn)), 3)
        lots = {q["to"]: q["chip"]["lots"] for q in rr if q["chip"]["role"] == "relay"}
        for a in accs:
            self.assertEqual(lots[a], lottery.PLACE_LOT + (lottery.MIN_LOT // 3 if a in drawn else 0))
        B = lottery.PLACE_LOT   # 1 B in the units of the network: 100 (legacy) or 10^8 (units:8)
        self.assertEqual(sorted(lots.values()), [B, B + B // 3, B + B // 3, B + B // 3])
        got = by_role(rr)
        self.assertEqual(sum(got["route"].values()), lottery.MIN_LOT, "the ticket itself goes to the drawn places")
        self.assertEqual(sum(got["relay"].values()), reward.reward(R))
        # real traffic decides: a 1-MB ticket makes the drawn places weigh a million times the free lot
        rr = derive(accs, pl, tickets=[(payer, 2, 10 ** 8)], seed=seed)
        lots = {q["to"]: q["chip"]["lots"] for q in rr if q["chip"]["role"] == "relay"}
        quiet = [a for a in accs if a not in lottery.route(seed, f"{payer}:2", accs, place_of=pl, shared=True)][0]
        self.assertEqual(lots[quiet], lottery.PLACE_LOT)
        self.assertGreater(min(v for a, v in lots.items() if a != quiet), 10 ** 7)
        self.assertGreater(by_role(rr)["relay"][quiet], 0, "the place that only took part still earns something")

    def test_keys_without_a_chip_hold_no_lot(self):
        chip = SigningKey().id
        sybil = [SigningKey().id for _ in range(1000)]
        got = by_role(derive(sorted(sybil + [chip]), {chip: "L:chip"}.get))
        self.assertEqual(got, {"relay": {chip: reward.reward(R)}}, "1000 keys without a chip: nothing; the one chip: all")

    def test_k_accounts_on_one_chip_are_one_lot(self):
        many = [SigningKey().id for _ in range(5)]
        one = SigningKey().id
        pl = dict.fromkeys(many, "L:chip-a")
        pl[one] = "L:chip-b"
        got = by_role(derive(sorted(many + [one]), pl.get))
        self.assertEqual(len(got["relay"]), 2, "two places, two receipts")
        self.assertIn(one, got["relay"])
        self.assertEqual(len(set(many) & set(got["relay"])), 1, "one drawn account of the five")
        self.assertEqual(len(set(got["relay"].values())), 1, "the same amount for both places")

    def test_only_in_a_network_with_the_tag(self):
        """A money rule never changes under a running network: without «lot:place» in the genesis name (generalprobe 6 and
        every block before 0.90) the start-share rule stays, so nodes of different versions mint the same receipts."""
        accs, pl = four_places()
        old = derive(accs, pl, place_lot=False)
        self.assertEqual({q["chip"]["role"] for q in old}, {"start"})
        self.assertEqual(sum(q["amount"] for q in old), reward.reward(R))
        quiet = by_role(derive(accs, pl, stakes={accs[0]: 1000}, place_lot=False))
        self.assertEqual(set(quiet), {"confirm"}, "the old rule: the stakers take the whole quiet round")
        # the tag is the default of every new block; a block without it is the old form; the tag cannot be added later
        g = fairnet.make("Example headline", dev=True, round_s=20, seed=None, stake=None)   # «| stake:live» would follow since 0.112 (task 4616)
        self.assertTrue(g["name"].endswith(" | lot:place | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node") and fairnet.place_lot(g))   # «| commit:node» follows since 0.132 (task 3812)
        self.assertTrue(fairnet.payout_whole(fairnet.make("x", payout="whole", seed=None)))
        both = fairnet.make("x", payout="whole", seed=None, stake=None)
        self.assertTrue(both["name"].endswith(" | payout:whole | lot:place | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node") and fairnet.payout_whole(both) and fairnet.place_lot(both))
        plain = fairnet.make("Example headline", dev=True, round_s=20, lot=None, seed=None)
        self.assertFalse(fairnet.place_lot(plain))
        self.assertNotIn("lot:place", plain["name"])
        fairnet.check(plain)
        with self.assertRaises(Rejected):
            fairnet.check(dict(plain, name=plain["name"] + " | lot:place"))
        with self.assertRaises(Rejected):
            fairnet.check(dict(g, name=g["name"].replace(" | lot:place", "")))
        # the bundled main network block of generalprobe 7 (0.100) carries the tag (the one of generalprobe 6 had none)
        main = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mesh", "mainnet_genesis.json"), encoding="utf-8"))
        self.assertTrue(fairnet.place_lot(main))
        self.assertTrue(fairnet.payout_whole(main))
        # through settle: the ledger's genesis decides
        for block, role in ((g, "relay"), (plain, "start")):
            led = Ledger(block, SigningKey(), bindings={})
            new = lottery.settle(led, 3, secrets.token_bytes(32), accs, place_of=pl, stakes={}, shared=True)
            self.assertEqual({q["chip"]["role"] for q in new}, {role}, block["name"])

    def test_without_the_chip_rule_the_old_start_rule_stays(self):
        accs, _ = four_places()
        rr = lottery.derive(NET, R, secrets.token_bytes(32), accs, [], None, {}, False, 0, True)
        self.assertEqual({q["chip"]["role"] for q in rr}, {"start"})
        self.assertEqual(sum(q["amount"] for q in rr), reward.reward(R))

    def test_deterministic(self):
        accs, pl = four_places()
        seed = secrets.token_bytes(32)
        payer = SigningKey().id
        a = derive(accs, pl, tickets=[(payer, 1, 500)], stakes={accs[1]: 7}, seed=seed)
        b = derive(accs, pl, tickets=[(payer, 1, 500)], stakes={accs[1]: 7}, seed=seed)
        self.assertEqual(a, b)


class ZeroBalanceDevice(unittest.TestCase):
    """Three chip places, none has ever had a BYTE; round S is certified by them and every one of them earns."""

    def test_earns_from_its_first_round_without_paying(self):
        g, nodes, Rs, pl = place_net(3)
        for x in nodes:
            self.assertEqual(x.ledger.available(), 0, "never had a BYTE")
        for Rd in Rs:
            self.assertEqual(Rd.ticket_amount(), 0, "the own wage ticket is off by default")
            self.assertIsNone(Rd._buy_ticket(S))
            Rd.settle(S)
        P = Rs[0]
        body = P.open[S]
        self.assertEqual(sorted(body["relays"]), sorted(x.account.id for x in nodes))
        self.assertEqual(body["tickets"], [], "nobody paid anything")
        self.assertEqual(set(body), {"network", "round", "seed", "relays", "revealers", "places", "tickets", "stakes", "fees"},
                         "the inputs of the round: no byte count of the control channel among them")
        votes = ask_all(P, Rs, body)
        self.assertEqual(len(votes), 3)
        cert = cert_of(P, body, votes)
        self.assertIsNotNone(cert)
        want = reward.pots(S)[0] // 3   # the dev genesis of the lab has no payout:whole: 80 % to the places
        for x, Rd in zip(nodes, Rs):
            self.assertTrue(holds(Rd, cert))   # a voter holds it from its own vote already (task dc24)
            mine = [q for q in x.ledger.entries() if reward.is_rule(q) and q["to"] == x.account.id]
            self.assertEqual([(q["chip"]["role"], q["amount"]) for q in mine], [("relay", want)])
            self.assertEqual(x.ledger.available(), want, "earned in its first round, paid nothing")
            self.assertFalse([q for q in x.ledger.entries() if q.get("from") == x.account.id], "no payment went out")
            self.assertFalse([e for e in x.events if e[0] == "wage_ticket"], "no «Wage ticket» event: the History card is gone")

    def test_a_fourth_node_without_a_chip_earns_nothing(self):
        g, nodes, Rs, pl = place_net(3, extra=1)
        for Rd in Rs:
            Rd.settle(S)
        P = Rs[0]
        body = P.open[S]
        self.assertNotIn(nodes[3].account.id, body["places"])
        votes = ask_all(P, Rs[:3], body)
        cert = cert_of(P, body, votes)
        self.assertIsNotNone(cert)
        for Rd in Rs:
            self.assertTrue(holds(Rd, cert))
        self.assertEqual(nodes[3].ledger.available(), 0, "no chip: no place, no lot")
        self.assertGreater(nodes[0].ledger.available(), 0)


class TicketSetting(unittest.TestCase):
    def test_default_off_setting_works(self):
        n = FakeNode(genesis())
        Rd = roundsmod.Rounds(n)
        self.assertEqual(Rd.ticket_amount(), 0)
        n.cfg["wage_ticket"] = lottery.MIN_LOT
        self.assertEqual(Rd.ticket_amount(), lottery.MIN_LOT)
        n.cfg["wage_ticket"] = 5 * lottery.MIN_LOT // 2
        self.assertEqual(Rd.ticket_amount(), 5 * lottery.MIN_LOT // 2)
        n.cfg["wage_ticket"] = lottery.MIN_LOT - 1
        self.assertEqual(Rd.ticket_amount(), 0, "below the minimum receipt: off")
        n.cfg["wage_ticket"] = "x"
        self.assertEqual(Rd.ticket_amount(), 0)


if __name__ == "__main__":
    unittest.main()
