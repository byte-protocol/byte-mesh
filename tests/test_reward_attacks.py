"""Attacks on the round reward (task 9699): circular traffic, Sybil accounts, two friends, Sybil relays.

Setting: 50 EB per round split by lots (mesh/lottery.py). Honest payers pay one relay per round. The attacker owns
relays and as many old payer accounts as he likes (keys are free); his fee goes to himself, so his net cost is zero.
He pays only when the draw he can compute while paying lands on his own relay (skipping). Every simulation runs the
SAME attacker against two rules:
- OLD (up to 0.41, frozen copy below): a lot = a receipt to the relay drawn with the seed known while paying.
- NEW (mesh/lottery.lots since 0.42): one ticket per payer, its lot goes to the relay drawn with the closing seed
  seed_{r+1} among the relays paid in the round, whoever was paid.

Measured: the attacker's share of the reward over many rounds against his fair share (his part of the relay list).

python -X utf8 -m unittest discover -s tests -p test_reward_attacks.py
python -X utf8 tests/test_reward_attacks.py --table      (prints the numbers for the docs)
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import lottery, reward  # noqa: E402

NET = "f" * 64


def old_lots(receipts, r, seed_r, relays, first_seen):
    """The lot rule up to 0.41 (frozen for the comparison): a receipt of round r to exactly the relay drawn for the
    payer with seed_r, one per payer, payer old enough."""
    best = {}
    for q in receipts:
        p = lottery.parse_reference(q.get("reference"))
        if p is None or p[0] != r or q["amount"] < lottery.MIN_LOT or q["from"] == q["to"]:
            continue
        if q["to"] != lottery.draw(seed_r, q["from"], relays):
            continue
        fr = first_seen.get(q["from"])
        if fr is None or r - fr < lottery.AGE_ROUNDS:
            continue
        if q["from"] not in best or q["counter"] < best[q["from"]]["counter"]:
            best[q["from"]] = q
    out = {}
    for q in best.values():
        out[q["to"]] = out.get(q["to"], 0) + 1
    return out


def acc(tag, i):
    return f"{tag}{i:05d}".ljust(64, "0")


class World:
    """Honest relays and payers plus attacker groups. groups = [(relay count, payer account count), ...]; every group
    is one owner (two groups = two friends who pay each other's relays)."""

    def __init__(self, honest_relays=10, honest_payers=50, groups=((1, 0),), seed=7):
        self.rng = random.Random(seed)
        self.honest = [acc("h", i) for i in range(honest_relays)]
        self.payers = [acc("p", i) for i in range(honest_payers)]
        self.groups = []
        for g, (nr, npay) in enumerate(groups):
            self.groups.append(([acc(f"a{g}", i) for i in range(nr)], [acc(f"x{g}", i) for i in range(npay)]))
        self.att = {x for rel, _ in self.groups for x in rel}
        self.relays = self.honest + sorted(self.att)
        self.first = {p: 0 for p in self.payers + [p for _, ps in self.groups for p in ps]}
        self.counter = 0

    def q(self, payer, relay, r):
        self.counter += 1
        return {"network": NET, "from": payer, "to": relay, "amount": 1 * reward.UNITS_PER_BYTE, "counter": self.counter,
                "reference": lottery.relay_reference(r, os.urandom(8).hex()), "chip": None, "sig": "00" * 64}

    def round_receipts(self, r, known):
        qs = [self.q(p, lottery.draw(known, p, self.relays), r) for p in self.payers]
        for g, (rel, pays) in enumerate(self.groups):
            friend = self.groups[(g + 1) % len(self.groups)][0]
            targets = set(rel) | set(friend)                 # own relays, and the friend's relays
            # every attacker relay is paid once by another account (so it is eligible under the new rule too)
            for x in rel:
                qs.append(self.q(pays[0] if pays else self.payers[0], x, r))
            for p in pays:
                d = lottery.draw(known, p, self.relays)
                if d in targets:                             # circular traffic: pays only when it lands at home
                    qs += [self.q(p, d, r) for _ in range(3)]   # and pumps a bit, for good measure
        return qs

    def run(self, rule, rounds=60, weights=None):
        got = {"att": 0, "all": 0}
        known = self.rng.randbytes(32)
        for r in range(lottery.AGE_ROUNDS, lottery.AGE_ROUNDS + rounds):
            close = self.rng.randbytes(32)
            qs = self.round_receipts(r, known)
            if rule == "old":
                won, s = old_lots(qs, r, known, self.relays, self.first), known
            else:
                won, s = lottery.lots(qs, r, close, self.relays, self.first, weights=weights), close
            for q in reward.rule_receipts(NET, r, won, s.hex()):
                got["all"] += q["amount"]
                if q["to"] in self.att:
                    got["att"] += q["amount"]
            known = close
        return got["att"] / got["all"]


def share(rule, **kw):
    rounds = kw.pop("rounds", 60)
    weights = kw.pop("weights", None)
    return World(**kw).run(rule, rounds, weights)


class CircularTraffic(unittest.TestCase):
    """Attack 1 (Kreisverkehr): 1 relay of 11, A old accounts that pay his own relay with his own money."""

    def test_old_rule_pays_the_circle(self):
        fair = 1 / 11
        self.assertAlmostEqual(share("old", groups=((1, 0),)), fair, delta=0.03)
        self.assertGreater(share("old", groups=((1, 2000),)), 0.7)         # measured 0.80: the gap

    def test_new_rule_circle_gains_nothing(self):
        fair = 1 / 11
        for a in (0, 200, 2000):
            self.assertAlmostEqual(share("new", groups=((1, a),)), fair, delta=0.03, msg=f"A={a}")

    def test_economics_profit_is_zero_cost_is_not(self):
        """Profit of the circle = share with the attack - share without, times the reward. Its cost is never below
        zero (fees come back, bandwidth and time do not), so the attack cannot pay off."""
        with_attack = share("new", groups=((1, 2000),), rounds=120, seed=3)
        without = share("new", groups=((1, 0),), rounds=120, seed=3)
        self.assertLess(with_attack - without, 0.02)


class SybilAccounts(unittest.TestCase):
    """Attack 2a: many accounts (no relays added). New rule: the share stays at the relay share."""

    def test_accounts_do_not_buy_share(self):
        fair = 2 / 12
        self.assertGreater(share("old", groups=((2, 3000),)), 0.8)
        self.assertAlmostEqual(share("new", groups=((2, 3000),)), fair, delta=0.03)


class Friends(unittest.TestCase):
    """Attack 3: two friends with one relay each pay each other's relay (and their own) with 1000 accounts each."""

    def test_two_friends(self):
        fair = 2 / 12
        self.assertGreater(share("old", groups=((1, 1000), (1, 1000))), 0.7)
        self.assertAlmostEqual(share("new", groups=((1, 1000), (1, 1000))), fair, delta=0.03)


class SybilRelays(unittest.TestCase):
    """Attack 2b: extra relay ids. Under the new rule the share is the share of the eligible list: linear in ids
    (the named limit, a place costs a reveal and one receipt) and NOTHING more; with the weights hook (stake) splitting
    one stake over many ids gains nothing."""

    def test_uniform_list_is_linear_not_more(self):
        fair = 11 / 21
        old = share("old", groups=((11, 2000),))
        new = share("new", groups=((11, 2000),))
        self.assertGreater(old, 0.95)                                      # measured 0.98
        self.assertAlmostEqual(new, fair, delta=0.04)

    def test_stake_weights_make_splitting_useless(self):
        def stake_share(ids):
            w = World(groups=((ids, 500),))
            weights = {x: 100 for x in w.honest}                           # every honest relay stakes 100
            for x in w.att:
                weights[x] = 100 * 2 // ids                               # the attacker splits a stake of 200
            return w.run("new", 80, weights)
        one, many = stake_share(1), stake_share(10)
        fair = 200 / 1200
        self.assertAlmostEqual(one, fair, delta=0.04)
        self.assertAlmostEqual(many, fair, delta=0.04)


def table():
    rows = [("circle, 1 relay of 11, 0 accounts", ((1, 0),), 1 / 11),
            ("circle, 1 relay of 11, 200 accounts", ((1, 200),), 1 / 11),
            ("circle, 1 relay of 11, 2000 accounts", ((1, 2000),), 1 / 11),
            ("two friends, 1 relay each, 1000 accounts each", ((1, 1000), (1, 1000)), 2 / 12),
            ("11 relay ids of 21, 2000 accounts", ((11, 2000),), 11 / 21)]
    print("| Attack | fair share | old rule (0.41) | new rule (0.42) |\n|---|---|---|---|")
    for name, groups, fair in rows:
        print(f"| {name} | {fair * 100:.1f} % | {share('old', groups=groups) * 100:.1f} % | "
              f"{share('new', groups=groups) * 100:.1f} % |")


if __name__ == "__main__":
    if "--table" in sys.argv:
        table()
    else:
        unittest.main()
