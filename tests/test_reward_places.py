"""Sybil relays without stake (task d7ce, owner 15.12.2026 11:53: W25 «Platz nach Pfand gewichten» = NO).

mesh/places.py turns the observers' attestations into places (one real line = one place); mesh/lottery.lots(place_of=)
counts lines, not ids, and sends the lot of a paying line to the places it really paid. This file:
- unit tests of the place rule in lots() and of places.place_map (thresholds, a lying observer below 1/3);
- the attack simulation: the SAME attacker against the rule of 0.42 (uniform over the paid relay ids) and the rule with
  places, with the places taken from real attestations of five observers, one of them the attacker's (19 % weight,
  who gives each of his ids its own tag).

Model (LineWorld): 10 honest relay lines, 50 honest paying lines; an honest payer picks a relay LINE (a real device:
traffic goes where the device is, more ids on one device do not give it more bandwidth) and pays one of its ids. The
attacker owns lines, relay ids on them and payer accounts (keys are free), attested on his lines or without a line;
his fees go to himself (net cost 0). His best play under the place rule: accounts on line j pay his relays on line j+1
(a line cannot pay itself), every one of his ids is paid by some own account, and he pumps a bit.

python -X utf8 -m unittest discover -s tests -p test_reward_places.py
python -X utf8 tests/test_reward_places.py --table      (prints the numbers for the docs)
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import lottery, places, reward  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

NET = "f" * 64
R = lottery.AGE_ROUNDS + 5


def acc(tag, i):
    return f"{tag}{i:05d}".ljust(64, "0")


def q(payer, relay, r=R, counter=1, amount=1 * reward.UNITS_PER_BYTE):
    return {"network": NET, "from": payer, "to": relay, "amount": amount, "counter": counter,
            "reference": lottery.relay_reference(r, os.urandom(8).hex()), "chip": None, "sig": "00" * 64}


class PlaceRule(unittest.TestCase):
    """lots(place_of=...) itself."""

    def setUp(self):
        self.first = {}

    def lots(self, qs, relays, line, seed=b"\x01" * 32):
        for x in qs:
            self.first.setdefault(x["from"], 0)
        return lottery.lots(qs, R, seed, relays, self.first, place_of=line.get)

    def test_ids_on_one_line_share_one_place(self):
        hon = acc("h", 0)
        syb = [acc("s", i) for i in range(30)]
        line = {hon: "H", acc("p", 0): "P", acc("o", 0): "O"} | {x: "S" for x in syb}
        self.first[acc("o", 0)] = R - 1                                 # young: makes all eligible, no ticket
        qs = [q(acc("o", 0), x, counter=100 + i) for i, x in enumerate([hon] + syb)]
        qs += [q(acc("p", 0), x, counter=i) for i, x in enumerate([hon] + syb)]   # p0 paid the honest relay and 30 ids
        on_syb = sum(1 for s in range(400) if set(self.lots(qs, [hon] + syb, line, seed=s.to_bytes(32, "big"))) <= set(syb))
        self.assertAlmostEqual(on_syb / 400, 1 / 2, delta=0.08)        # 30 ids = 1 place of 2, not 30 of 31

    def test_a_flood_of_free_keys_is_one_ticket(self):
        hon = [acc("h", i) for i in range(3)]
        att = acc("a", 0)
        line = {h: f"H{i}" for i, h in enumerate(hon)} | {att: "A"} | {acc("p", i): f"P{i}" for i in range(3)}
        free = [acc("x", i) for i in range(2000)]
        qs = [q(acc("p", i), hon[i], counter=i) for i in range(3)]       # three honest customers, none of them his
        qs += [q(f, att, counter=10 + i) for i, f in enumerate(free)]    # 2000 free keys pay the attacker's relay
        won = self.lots(qs, hon + [att], line)
        self.assertEqual(sum(won.values()), 4)                          # 3 customers + ONE ticket for all free keys
        self.assertLessEqual(won.get(att, 0), 1)

    def test_a_line_cannot_pay_itself(self):
        line = {acc("a", 0): "L", acc("a", 1): "L", acc("h", 0): "H"}
        won = self.lots([q(acc("a", 0), acc("a", 1)), q(acc("a", 0), acc("h", 0), counter=2)],
                        [acc("a", 1), acc("h", 0)], line)
        self.assertEqual(won, {acc("h", 0): 1})                         # a1 not eligible, the ticket goes to h0

    def test_lot_follows_the_customer_and_is_capped(self):
        rel = [acc("r", i) for i in range(6)]
        line = {x: f"R{i}" for i, x in enumerate(rel)} | {acc("p", 0): "P0", acc("o", 0): "O0"}
        self.first[acc("o", 0)] = R - 1                                 # o0 is young: makes all six eligible, no ticket
        qs = [q(acc("o", 0), x, counter=10 + i) for i, x in enumerate(rel)]
        qs += [q(acc("p", 0), rel[0], counter=1), q(acc("p", 0), rel[1], counter=2),
               q(acc("p", 0), rel[1], counter=3, amount=50 * reward.UNITS_PER_BYTE)]
        landed = set()
        for s in range(64):
            won = self.lots(qs, rel, line, seed=bytes([s]) * 32)
            self.assertEqual(sum(won.values()), 1)                     # one lot per paying line, however much it pays
            landed |= set(won)
        self.assertEqual(landed, {rel[0], rel[1]})                      # only the relays it paid, both of them

    def test_unattested_tickets_never_feed_unattested_relays(self):
        hon, syb = acc("h", 0), [acc("s", i) for i in range(20)]
        free = [acc("x", i) for i in range(500)]
        qs = [q(free[i], syb[i % 20], counter=i) for i in range(500)] + [q(acc("p", 0), hon, counter=999)]
        won = self.lots(qs, [hon] + syb, {hon: "H", acc("p", 0): "P"})
        self.assertEqual(set(won), {hon})                               # 500 free accounts paid the Sybils: all lots to h

    def test_without_attested_places_it_is_the_0_42_rule(self):
        rel = [acc("r", i) for i in range(4)]
        qs = [q(acc("p", i), rel[i % 4], counter=i) for i in range(40)]
        for x in qs:
            self.first.setdefault(x["from"], 0)
        seed = b"\x07" * 32
        self.assertEqual(lottery.lots(qs, R, seed, rel, self.first, place_of=lambda a: None),
                         lottery.lots(qs, R, seed, rel, self.first))

    def test_young_payer_and_late_receipt_still_count_nothing(self):
        line = {acc("p", 0): "P", acc("h", 0): "H"}
        self.first[acc("p", 0)] = R - 1
        self.assertEqual(lottery.lots([q(acc("p", 0), acc("h", 0))], R, b"\x02" * 32, [acc("h", 0)], self.first,
                                      place_of=line.get), {})
        self.first[acc("p", 0)] = 0
        self.assertEqual(lottery.lots([q(acc("p", 0), acc("h", 0))], R, b"\x02" * 32, [acc("h", 0)], self.first,
                                      place_of=line.get, in_time=lambda _q: False), {})


class PlaceMap(unittest.TestCase):
    def setUp(self):
        self.obs = [SigningKey() for _ in range(5)]
        self.w = {k.id: 100 for k in self.obs[:4]} | {self.obs[4].id: 90}   # observer 4 = attacker, 90/490 = 18 %
        self.secret = {k.id: os.urandom(16) for k in self.obs}

    def att(self, k, seen_lines, r=R):
        return places.attest(k, NET, r, {a: places.seen_tag(self.secret[k.id], r, ln) for a, ln in seen_lines.items()})

    def test_lines_merge_and_split_honestly(self):
        world = {"h0": "ip0", "h1": "ip1", "s0": "ipS", "s1": "ipS", "s2": "ipS"}
        ms = [self.att(k, world) for k in self.obs[:4]]
        ms.append(self.att(self.obs[4], {a: (a if a.startswith("s") else "same") for a in world}))   # the liar
        pm = places.place_map(ms, NET, R, self.w)
        self.assertEqual(pm["s0"], pm["s1"])
        self.assertEqual(pm["s1"], pm["s2"])                         # the liar cannot split the Sybils
        self.assertNotEqual(pm["h0"], pm["h1"])                      # nor merge the honest relays
        self.assertNotEqual(pm["h0"], pm["s0"])

    def test_attested_needs_two_thirds(self):
        ms = [self.att(k, {"a": "ip"}) for k in self.obs[:3]]          # 300 of 490 = 61 %
        self.assertEqual(places.place_map(ms, NET, R, self.w), {})
        ms.append(self.att(self.obs[3], {"a": "ip"}))                    # 400 of 490 = 82 %
        self.assertEqual(places.place_map(ms, NET, R, self.w), {"a": "a"})

    def test_tags_are_opaque_and_per_observer(self):
        t1 = places.seen_tag(self.secret[self.obs[0].id], R, "p:198.51.100.4")
        t2 = places.seen_tag(self.secret[self.obs[1].id], R, "p:198.51.100.4")
        self.assertNotEqual(t1, t2)
        self.assertNotIn("198.51.100.4", t1)
        self.assertNotEqual(t1, places.seen_tag(self.secret[self.obs[0].id], R + 1, "p:198.51.100.4"))

    def test_filler_keys_cannot_split_a_line(self):
        """Review d7ce H1: every observer honest, the attacker shows each one its own filler key between his ids."""
        w = {k.id: 100 for k in self.obs}
        ids = [acc("s", 10 * i) for i in range(11)]
        ms = []
        for j, k in enumerate(self.obs):
            seen = {x: "S" for x in ids} | {acc("s", 10 * i + 1 + j): "S" for i in range(11)} | {"h0": "H0", "h1": "H1"}
            ms.append(self.att(k, seen))
        pm = places.place_map(ms, NET, R, w)
        self.assertEqual(len({pm[x] for x in ids}), 1)
        self.assertNotEqual(pm["h0"], pm["h1"])

    def test_an_observer_with_two_attestations_has_no_say(self):
        """Review d7ce M3: the result must not depend on the order of arrival."""
        honest = [self.att(k, {"a": "ip", "b": "ip"}) for k in self.obs[:3]]
        two = [self.att(self.obs[3], {"a": "ip", "b": "ip"}), self.att(self.obs[3], {"a": "x"})]
        w = {k.id: 100 for k in self.obs[:4]}
        self.assertEqual(places.place_map(honest + two, NET, R, w), places.place_map(honest + two[::-1], NET, R, w))
        self.assertEqual(places.place_map(honest + two, NET, R, w), {"a": "a", "b": "a"})   # the three others decide

    def test_malformed_input_does_not_crash(self):
        good = self.att(self.obs[0], {"a": "ip"})
        junk = [None, 5, "x", {"observer": ["list"], "round": R}, {"observer": {"d": 1}}, dict(good, observer=None)]
        self.assertEqual(places.place_map(junk + [good], NET, R, {self.obs[0].id: "lots", ("t",): 3, "z": None}), {})
        self.assertEqual(places.place_map(junk + [good], NET, R, {self.obs[0].id: 1}), {"a": "a"})

    def test_junk_forged_unweighted_other_round_self(self):
        good = self.att(self.obs[0], {"a": "ip"})
        forged = dict(good, seen={"a": "other"})
        self.assertFalse(places.check(forged, NET))
        self.assertFalse(places.check({"network": NET}, NET))
        self.assertFalse(places.check(dict(good, network="0" * 64), NET))
        self.assertTrue(places.check(good, NET))
        stranger = SigningKey()
        ms = [self.att(k, {"a": "ip"}) for k in self.obs[:4]] + [places.attest(stranger, NET, R, {"b": "x"})]
        self.assertNotIn("b", places.place_map(ms, NET, R, self.w))       # no weight, no say
        self.assertEqual(places.place_map(ms, NET, R + 1, self.w), {})     # other round
        selfie = [places.attest(k, NET, R, {k.id: "me"}) for k in self.obs]
        self.assertEqual(places.place_map(selfie, NET, R, self.w), {})     # nobody attests itself
        self.assertEqual(places.place_map(ms, NET, R, {}), {})


class LineWorld:
    """groups = [dict(lines, ids, accounts, attested)]; every group is one owner (two groups = two friends)."""

    def __init__(self, groups=(), honest_relays=10, honest_payers=50, hops=1, seed=11, liar=True, newcomer=False,
                 customers=True):
        self.rng = random.Random(seed)
        self.customers = customers                      # False: no honest payer ever routes over the attacker
        self.hops = hops
        self.relay_lines = {f"hr{i}": [acc("h", i)] for i in range(honest_relays)}
        self.payer_line = {acc("p", i): f"hp{i}" for i in range(honest_payers)}
        self.line = {a: ln for ln, ids in self.relay_lines.items() for a in ids} | dict(self.payer_line)
        self.newcomer = acc("n", 0) if newcomer else None
        if newcomer:                                    # a small honest relay that starts today with one customer
            self.line[self.newcomer] = "new"
            self.line[acc("c", 0)] = "c0"
        self.groups = []
        for g, gr in enumerate(groups):
            lines = [f"a{g}L{j}" for j in range(gr["lines"])]
            ids = [acc(f"a{g}r", i) for i in range(gr["ids"])]
            pays = [acc(f"a{g}x", i) for i in range(gr["accounts"])]
            for i, x in enumerate(ids):
                self.line[x] = lines[i % len(lines)]
                self.relay_lines.setdefault(lines[i % len(lines)], []).append(x)
            for i, p in enumerate(pays):
                if gr.get("attested", True):
                    self.line[p] = lines[i % len(lines)]
            self.groups.append((lines, ids, pays))
        self.att = {x for _, ids, _ in self.groups for x in ids}
        self.relays = sorted(x for ids in self.relay_lines.values() for x in ids) + ([self.newcomer] if newcomer else [])
        self.first = {p: 0 for p in list(self.payer_line) + [p for *_, ps in self.groups for p in ps] + [acc("c", 0)]}
        self.counter = 0
        self.place_of = self._attested(liar)

    def _attested(self, liar):
        """The places as five observers attest them (four honest with 100, the attacker's with 90 of 490 weight, who
        gives each of his own ids and accounts its own line)."""
        obs = [SigningKey() for _ in range(5)]
        w = {k.id: 100 for k in obs[:4]} | {obs[4].id: 90}
        ms = []
        for i, k in enumerate(obs):
            sec = os.urandom(16)
            lying = liar and i == 4
            seen = {a: places.seen_tag(sec, R, (a if lying and (a in self.att or a.startswith("a")) else ln))
                    for a, ln in self.line.items()}
            ms.append(places.attest(k, NET, R, seen))
        pm = places.place_map(ms, NET, R, w)
        return pm.get

    def q(self, payer, relay, r):
        self.counter += 1
        return q(payer, relay, r, self.counter)

    def round_receipts(self, r):
        lines = sorted(ln for ln in self.relay_lines if self.customers or not ln.startswith("a"))
        qs = []
        for p in self.payer_line:                       # honest: pick relay LINES, pay one id of each
            for ln in self.rng.sample(lines, self.hops):
                qs.append(self.q(p, self.rng.choice(self.relay_lines[ln]), r))
        if self.newcomer:
            qs.append(self.q(acc("c", 0), self.newcomer, r))
        for g, (lines_g, ids, pays) in enumerate(self.groups):
            friend = self.groups[(g + 1) % len(self.groups)]
            targets = ids + friend[1]
            for i, x in enumerate(ids):                 # every id paid once, from an account of another own line
                cand = [p for p in pays if self.line.get(p) != self.line[x]] or pays or list(self.payer_line)[:1]
                qs.append(self.q(cand[i % len(cand)], x, r))
            for p in pays:                              # and every account pays home (circle), pumping a bit
                for x in self.rng.sample(targets, min(3, len(targets))):
                    qs.append(self.q(p, x, r))
        return qs

    def run(self, rule, rounds=40):
        got = {"att": 0, "all": 0, "honest": {}, "new": 0}
        for r in range(R, R + rounds):
            close = self.rng.randbytes(32)
            qs = self.round_receipts(r)
            won = lottery.lots(qs, r, close, self.relays, self.first,
                               place_of=self.place_of if rule == "places" else None)
            for x, n in won.items():
                got["all"] += n
                if x in self.att:
                    got["att"] += n
                elif x == self.newcomer:
                    got["new"] += n
                else:
                    got["honest"][x] = got["honest"].get(x, 0) + n
        hon = got["honest"]
        per_line = (sum(hon.values()) / max(1, len([x for x in self.relays if x.startswith("h")]))) / got["all"]
        return {"att": got["att"] / got["all"], "honest_line": per_line, "new": got["new"] / got["all"]}


def run(rule, groups, **kw):
    rounds = kw.pop("rounds", 40)
    return LineWorld(groups, **kw).run(rule, rounds)


G = dict  # readability


class SybilRelaysWithoutStake(unittest.TestCase):
    def test_many_ids_on_one_line(self):
        g = [G(lines=1, ids=11, accounts=2000)]
        self.assertGreater(run("uniform", g)["att"], 0.45)                 # 0.42: 11 of 21 ids, measured 0.52
        res = run("places", g)
        self.assertLess(res["att"], 0.12)                                   # one line of 11: what its real customers pay
        self.assertLessEqual(res["att"], res["honest_line"] + 0.02)        # never more than one honest relay line

    def test_ids_without_line_and_free_accounts(self):
        g = [G(lines=1, ids=11, accounts=2000, attested=False)]
        self.assertGreater(run("uniform", g)["att"], 0.45)
        res = run("places", g)
        self.assertLessEqual(res["att"], res["honest_line"] + 0.02)

    def test_several_bought_lines_are_linear_not_more(self):
        g = [G(lines=4, ids=40, accounts=2000)]
        u, p = run("uniform", g), run("places", g)
        self.assertGreater(u["att"], 0.7)                                   # 40 of 50 ids
        # 4 lines: each one ticket to another own line = 4 lots of 54 paying lines, plus honest customers' share
        self.assertLess(p["att"], 4 * (p["honest_line"] + 0.02) + 4 / 54)

    def test_two_friends(self):
        g = [G(lines=1, ids=5, accounts=1000), G(lines=1, ids=5, accounts=1000)]
        u, p = run("uniform", g), run("places", g)
        self.assertGreater(u["att"], 0.4)
        self.assertLess(p["att"], 2 * (p["honest_line"] + 0.02) + 2 / 52)

    def test_no_customers_no_lots(self):
        g = [G(lines=1, ids=11, accounts=2000, attested=False)]
        self.assertGreater(run("uniform", g, customers=False)["att"], 0.45)
        self.assertLess(run("places", g, customers=False)["att"], 0.01)   # one ticket for all free keys, nothing else

    def test_three_relays_per_payer_same_result(self):
        g = [G(lines=1, ids=11, accounts=2000)]
        p = run("places", g, hops=3)
        self.assertLessEqual(p["att"], p["honest_line"] + 0.02)

    def test_small_honest_relay_earns_from_day_one(self):
        res = run("places", [], newcomer=True, rounds=1)
        self.assertGreater(res["new"], 0)                                   # round one: it relayed, it earns
        res = run("places", [], newcomer=True, rounds=40)
        self.assertAlmostEqual(res["new"], 1 / 51, delta=0.002)            # its one customer of 51 paying lines


def table():
    rows = [("circle: 1 relay of 11, 2000 accounts on his line", [G(lines=1, ids=1, accounts=2000)]),
            ("two friends: 1 line, 5 ids, 1000 accounts each", [G(lines=1, ids=5, accounts=1000)] * 2),
            ("11 relay ids on 1 line, 2000 accounts", [G(lines=1, ids=11, accounts=2000)]),
            ("11 relay ids, 2000 accounts, none attested", [G(lines=1, ids=11, accounts=2000, attested=False)]),
            ("40 relay ids on 4 rented lines, 2000 accounts", [G(lines=4, ids=40, accounts=2000)]),
            ("11 relay ids on 1 line, 3 relays per payer", [G(lines=1, ids=11, accounts=2000)], 3),
            ("11 relay ids, no honest customer, 2000 free keys", [G(lines=1, ids=11, accounts=2000, attested=False)], 1,
             False)]
    print("| Attack (10 honest relay lines, 50 honest paying lines) | 0.42 (uniform over ids) | with places "
          "| one honest relay line |\n|---|---|---|---|")
    for row in rows:
        name, groups, hops, cust = row[0], row[1], (row[2] if len(row) > 2 else 1), (row[3] if len(row) > 3 else True)
        u, p = run("uniform", groups, hops=hops, customers=cust), run("places", groups, hops=hops, customers=cust)
        print(f"| {name} | {u['att'] * 100:.1f} % | {p['att'] * 100:.1f} % | {p['honest_line'] * 100:.1f} % |")
    one, forty = run("places", [], newcomer=True, rounds=1), run("places", [], newcomer=True, rounds=40)
    print(f"\nNew small honest relay that starts today with one customer: round 1 {one['new'] * 100:.1f} %, "
          f"40 rounds {forty['new'] * 100:.1f} % (its customer share 1/51 = 2.0 %)")


if __name__ == "__main__":
    if "--table" in sys.argv:
        table()
    else:
        unittest.main()
