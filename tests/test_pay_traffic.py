"""Pay by receipted traffic (owner 26.12.2026 17:56, task b4d1; docs/REWARD.md §32): the relay pot of a round goes to the
chip places in proportion to the traffic others paid them in that round, not by a lot.

- Only a paid, signed relaying receipt of the round counts («relay:<r>:<nonce>», at least MIN_LOT); wage tickets, rule
  receipts, receipts of another round and a device paying its own chip place do not.
- Who forwarded nothing gets nothing from the relay pot while others forwarded; a round without any traffic splits the
  relay pot equally between the chip places that took part; no chip = no place = no weight; k accounts on one chip = one place.
- Deterministic (any order of the receipts, same receipts), the whole round is paid out, every receipt passes reward.check_receipt.
- Only in a network whose genesis name carries «pay:traffic» (fairnet.pay_traffic); every older network derives bit for bit as before.
- In the node: the round body carries `traffic` only then, a voter signs only traffic its own ledger holds, the certified
  round pays the places in proportion.
- Known limit, shown by a test and not hidden: two chips of ONE owner paying each other raise that owner's share (docs §32).

python -I -X utf8 -m unittest discover -s tests -t . -p test_pay_traffic.py
"""
import json
import os
import random
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, fairnet, lottery, reward  # noqa: E402
from mesh.balance import Rejected  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests import test_attack_4de8 as t4de8  # noqa: E402
from tests.test_attack_4de8 import S, ask_all, cert_of, place_net  # noqa: E402
from tests.test_audit_gaps import fund  # noqa: E402
from tests.test_round_places import holds  # noqa: E402

NET = "net-b4d1"
R = 7
B = lottery.MIN_LOT


def places(n=4):
    accs = sorted(SigningKey().id for _ in range(n))
    return accs, {a: f"L:chip-{i}" for i, a in enumerate(accs)}.get


def rec(payer, to, amount, counter=1, r=R, ref=None):
    return {"network": NET, "from": payer, "to": to, "amount": amount, "counter": counter,
            "reference": ref or lottery.relay_reference(r, secrets.token_hex(8))}


def derive(relays, place_of, receipts=(), stakes=None, whole=True, seed=None, pay=True, r=R):
    seed = seed or secrets.token_bytes(32)
    tr = lottery.traffic_by_account(receipts, r, place_of)
    return lottery.derive(NET, r, seed, relays, [], place_of, stakes or {}, True, 0, whole, True, tr, pay)


def paid(rr):
    return {q["to"]: q["amount"] for q in rr}


class Rule(unittest.TestCase):
    def test_split_follows_the_traffic(self):
        accs, pl = places()
        payer = SigningKey().id
        rr = derive(accs, pl, [rec(payer, accs[0], 10 * B, 1), rec(payer, accs[1], 30 * B, 2), rec(payer, accs[2], 60 * B, 3)])
        got = paid(rr)
        pot = reward.reward(R)
        self.assertNotIn(accs[3], got, "forwarded nothing: nothing")
        self.assertEqual(sum(got.values()), pot, "payout:whole, nobody staked: the whole reward")
        for a, share in ((accs[0], 10), (accs[1], 30), (accs[2], 60)):
            self.assertAlmostEqual(got[a] / pot, share / 100, places=6)
        for q in rr:
            reward.check_receipt(q, NET)
            self.assertEqual(q["chip"]["role"], "relay")

    def test_quiet_round_splits_equally_between_the_places(self):
        accs, pl = places()
        got = paid(derive(accs, pl, []))
        self.assertEqual(sorted(got), accs)
        self.assertLessEqual(max(got.values()) - min(got.values()), 1)
        self.assertEqual(sum(got.values()), reward.reward(R))

    def test_what_does_not_count(self):
        accs, pl = places()
        payer = SigningKey().id
        good = rec(payer, accs[0], 5 * B, 1)
        bad = [
            rec(payer, accs[1], 5 * B, 2, r=R + 1),                         # another round
            rec(payer, accs[1], 5 * B, 3, r=R - 1),
            rec(payer, accs[1], B - 1, 4),                                  # below the minimum receipt
            rec(payer, accs[1], 5 * B, 5, ref=lottery.route_reference(R)),  # a wage ticket is no forwarded data
            rec(payer, accs[1], 5 * B, 6, ref="note:hello"),
            rec(payer, reward.RULE_ACCOUNT, 5 * B, 7),                      # to the rule account
            rec(reward.RULE_ACCOUNT, accs[1], 5 * B, 8),                    # from the rule account
            rec(accs[1], accs[1], 5 * B, 9),                                # paying oneself
        ]
        self.assertEqual(lottery.traffic_by_account([good] + bad, R, pl), {accs[0]: 5 * B})
        # a receipt to an account that holds no chip place is named in the body but weighs nothing in the pot
        stranger = SigningKey().id
        both = [good, rec(payer, stranger, 99 * B, 10)]
        self.assertEqual(lottery.traffic_by_account(both, R, pl)[stranger], 99 * B)
        self.assertEqual(paid(derive(accs, pl, both)), {accs[0]: reward.reward(R)})

    def test_a_device_paying_its_own_chip_place_counts_nothing(self):
        accs, _ = places(3)
        pl = {accs[0]: "L:chip-A", accs[1]: "L:chip-A", accs[2]: "L:chip-B"}.get   # two accounts on one chip
        far = SigningKey().id
        rs = [rec(accs[1], accs[0], 50 * B, 1),      # same chip: nothing
              rec(far, accs[2], 10 * B, 2)]
        self.assertEqual(lottery.traffic_by_account(rs, R, pl), {accs[2]: 10 * B})

    def test_no_chip_no_place_no_weight_and_one_place_per_chip(self):
        accs, _ = places(3)
        pl = {accs[0]: "L:chip-A", accs[1]: "L:chip-A"}.get       # accs[2]: no chip
        payer = SigningKey().id
        rs = [rec(payer, accs[0], 4 * B, 1), rec(payer, accs[1], 6 * B, 2), rec(payer, accs[2], 90 * B, 3)]
        got = paid(derive(accs, pl, rs))
        self.assertEqual(len(got), 1, "the two accounts of one chip are ONE place; the keyless account has none")
        self.assertNotIn(accs[2], got)
        self.assertEqual(sum(got.values()), reward.reward(R))

    def test_deterministic_in_any_order(self):
        accs, pl = places(5)
        payers = [SigningKey().id for _ in range(6)]
        rs = [rec(random.choice(payers), random.choice(accs), random.randint(1, 50) * B, i) for i in range(40)]
        seed = secrets.token_bytes(32)
        a = derive(accs, pl, rs, seed=seed)
        random.shuffle(rs)
        b = derive(accs, pl, rs, seed=seed)
        self.assertEqual(a, b)
        self.assertEqual(sum(q["amount"] for q in a), reward.reward(R), "every unit paid out, remainders by largest remainder")

    def test_with_stake_the_split_stays_20_80(self):
        accs, pl = places(3)
        payer = SigningKey().id
        rr = derive(accs, pl, [rec(payer, accs[0], B, 1), rec(payer, accs[1], 3 * B, 2)], stakes={accs[2]: 5})
        roles = {}
        for q in rr:
            roles[q["chip"]["role"]] = roles.get(q["chip"]["role"], 0) + q["amount"]
        pot_relay, pot_stake = reward.pots(R)
        self.assertEqual(roles["relay"], pot_relay)
        self.assertEqual(roles["confirm"], pot_stake)

    def test_old_networks_derive_as_before(self):
        accs, pl = places()
        payer = SigningKey().id
        seed = secrets.token_bytes(32)
        tr = lottery.traffic_by_account([rec(payer, accs[0], 10 * B, 1)], R, pl)
        old = lottery.derive(NET, R, seed, accs, [], pl, {}, True, 0, True, True)
        same = lottery.derive(NET, R, seed, accs, [], pl, {}, True, 0, True, True, tr, False)
        self.assertEqual(old, same, "traffic is ignored without the tag: the place lot of 0.90-0.131")
        self.assertEqual(len(set(paid(old).values())), 1, "four equal place lots")


class Tag(unittest.TestCase):
    def test_tag_binds_the_rule_to_the_network(self):
        plain = fairnet.make("Example headline", dev=True, round_s=20)
        self.assertFalse(fairnet.pay_traffic(plain))
        self.assertNotIn("pay:traffic", plain["name"])
        g = fairnet.make("Example headline", dev=True, round_s=20, pay="traffic")
        self.assertTrue(fairnet.pay_traffic(g) and g["name"].endswith(" | pay:traffic"))
        fairnet.check(g)
        with self.assertRaises(Rejected):
            fairnet.check(dict(plain, name=plain["name"] + " | pay:traffic"))
        with self.assertRaises(Rejected):
            fairnet.check(dict(g, name=g["name"].replace(" | pay:traffic", "")))

    def test_the_bundled_main_network_carries_it(self):   # since the network reset of dress rehearsal 8 (0.133, task 0df5)
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mesh", "mainnet_genesis.json")
        with open(path, encoding="utf-8") as f:
            self.assertTrue(fairnet.pay_traffic(json.load(f)))


class KnownLimit(unittest.TestCase):
    def test_two_chips_of_one_owner_paying_each_other_raise_the_share(self):
        """Shown, not hidden (docs/REWARD.md §32): the owner of places A and B lets A pay B (and B pay A) with money that
        goes in a circle. It costs him nothing but the receipts, and A and B take the pot. The cure is the route draw:
        the sender cannot choose the relays, so the circle can not be closed (next step, §32)."""
        accs, pl = places(5)
        honest = SigningKey().id
        rs = [rec(honest, accs[2], 10 * B, 1), rec(honest, accs[3], 10 * B, 2), rec(honest, accs[4], 10 * B, 3)]
        before = paid(derive(accs, pl, rs))
        loop = rs + [rec(accs[0], accs[1], 10 ** 6 * B, 4), rec(accs[1], accs[0], 10 ** 6 * B, 5)]
        after = paid(derive(accs, pl, loop))
        self.assertNotIn(accs[0], before)
        self.assertGreater(after[accs[0]] + after[accs[1]], 0.99 * reward.reward(R))


def pay_net(n):
    """place_net with a genesis that carries «pay:traffic»."""
    orig = t4de8.genesis
    t4de8.genesis = lambda: fairnet.make("audit gaps", start=orig()["start"], round_s=orig()["round_s"], dev=True, seed=None,
                                         pay="traffic", commit=None)
    try:
        return place_net(n)
    finally:
        t4de8.genesis = orig


class InTheNode(unittest.TestCase):
    def test_body_vote_and_payout(self):
        g, nodes, Rs, pl = pay_net(3)
        self.assertTrue(fairnet.pay_traffic(g))
        payer = SigningKey()
        for x in nodes:
            fund(x.ledger, payer.id, 10 ** 6 * B)
        accs = [x.account.id for x in nodes]
        q1 = balance.sign_receipt(payer, g["network"], accs[0], 30 * B, 1, lottery.relay_reference(S, "aa" * 8))
        q2 = balance.sign_receipt(payer, g["network"], accs[1], 10 * B, 2, lottery.relay_reference(S, "bb" * 8))
        for x in nodes:
            x.ledger.absorb_list([q1, q2])
            self.assertTrue(x.ledger.redeemed.get(f"{payer.id}:1"), "the receipt is in the ledger")
        for Rd in Rs:
            Rd.settle(S)
        P = Rs[0]
        body = P.open[S]
        self.assertEqual(body["traffic"], {accs[0]: 30 * B, accs[1]: 10 * B})
        # a body that names more than the voters' ledgers hold is not signed
        fat = dict(body, traffic={accs[0]: 31 * B, accs[1]: 10 * B})
        self.assertIn("traffic", Rs[1].incompatible(S, fat))
        self.assertEqual(Rs[1].incompatible(S, body), "")
        votes = ask_all(P, Rs, body)
        self.assertEqual(len(votes), 3)
        cert = cert_of(P, body, votes)
        self.assertIsNotNone(cert)
        pot = reward.pots(S)[0]   # the dev block has no payout:whole: 80 % to the places, the remainder stays unminted
        for x, Rd in zip(nodes, Rs):
            self.assertTrue(holds(Rd, cert))
            mine = {q["to"]: q["amount"] for q in x.ledger.entries() if reward.is_rule(q)}
            self.assertEqual(mine[accs[0]], pot * 30 // 40)
            self.assertEqual(mine[accs[1]], pot * 10 // 40)
            self.assertNotIn(accs[2], mine, "forwarded nothing: nothing")

    def test_an_old_network_body_has_no_traffic_key(self):
        g, nodes, Rs, pl = place_net(3)
        for Rd in Rs:
            Rd.settle(S)
        self.assertNotIn("traffic", Rs[0].open[S])


if __name__ == "__main__":
    unittest.main(verbosity=1)
