"""Verifiable relay draw (mesh/lottery.py; owner 14.12.2026 19:50 / 20:29 «provably random relay draw»).

- Beacon: commit-reveal with signatures; a reveal without its commitment, with another nonce or another node's
  signature does not count; the seed depends on every revealed nonce and on nothing else; a withheld reveal changes the
  seed but cannot pick it.
- Draw: deterministic, checkable by anyone, close to uniform over the relay list, a payer cannot influence it.
- Lots (task 9699): one ticket per payer and round, only after AGE_ROUNDS, only paid (>= MIN_LOT), payer and relay of
  different owners; its lot goes to the relay drawn with the closing seed among the relays paid in that round; late
  tickets (in_time hook) and unlisted relays count nothing; weighted draw for the stake hook.
- Attack simulation: an attacker with relay share x who pumps unlimited self-trade gets x, and skipping with 2000 free
  accounts gets him x as well (up to 0.41 it was 0.55). The full attack set: tests/test_reward_attacks.py.

python -X utf8 -m unittest discover -s tests -p test_lottery.py
"""
import os
import random
import unittest

from mesh import lottery, reward, units
from mesh.crypto import SigningKey

NET = "f" * 64


def relay_receipt(payer, relay, r, counter, amount=500, nonce=None):   # 5.00 BYTE in units (1 BYTE = 100)
    return {"network": NET, "from": payer, "to": relay, "amount": amount, "counter": counter,
            "reference": lottery.relay_reference(r, nonce or os.urandom(16).hex()), "chip": None, "sig": "00" * 64}


def setUpModule():
    units.configure(units.DECIMALS_OLD, units.SUPPLY_LEGACY)   # these fixtures count 1 BYTE = 100 units and a day as 144 rounds of 600 s (lottery.AGE_ROUNDS follows the rule, 86 at 1000 s)


def tearDownModule():
    units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)


class BeaconTest(unittest.TestCase):
    def setUp(self):
        self.k1, self.k2, self.k3 = SigningKey(), SigningKey(), SigningKey()
        self.n1, self.n2, self.n3 = os.urandom(32), os.urandom(32), os.urandom(32)

    def test_commit_reveal_and_seed(self):
        b = lottery.Beacon(NET)
        for k, n in ((self.k1, self.n1), (self.k2, self.n2), (self.k3, self.n3)):
            self.assertTrue(b.take_commit(lottery.commit(k, NET, 1, n)))
        self.assertTrue(b.take_reveal(lottery.reveal(self.k1, NET, 1, self.n1)))
        self.assertTrue(b.take_reveal(lottery.reveal(self.k2, NET, 1, self.n2)))
        # no commitment -> no reveal; other nonce -> refused; other round -> refused; forged signature -> refused
        self.assertFalse(b.take_reveal(lottery.reveal(SigningKey(), NET, 1, os.urandom(32))))
        self.assertFalse(b.take_reveal(lottery.reveal(self.k3, NET, 1, os.urandom(32))))
        self.assertFalse(b.take_reveal(lottery.reveal(self.k3, NET, 2, self.n3)))
        m = lottery.reveal(self.k3, NET, 1, self.n3)
        m["sig"] = lottery.reveal(self.k1, NET, 1, self.n3)["sig"]
        self.assertFalse(b.take_reveal(m))
        self.assertFalse(b.take_reveal("junk"))
        self.assertEqual(b.revealed(1), sorted([self.k1.id, self.k2.id]))
        s1 = b.seed(1)
        self.assertEqual(s1, lottery.seed(lottery.genesis_seed(NET), 1,
                                          [lottery.reveal(self.k2, NET, 1, self.n2), lottery.reveal(self.k1, NET, 1, self.n1)]))
        self.assertEqual(len(s1), 32)
        # the third reveal arriving later changes seed 1 (a withholder removes only its own nonce)
        b2 = lottery.Beacon(NET)
        for k, n in ((self.k1, self.n1), (self.k2, self.n2), (self.k3, self.n3)):
            b2.take_commit(lottery.commit(k, NET, 1, n))
            b2.take_reveal(lottery.reveal(k, NET, 1, n))
        self.assertNotEqual(b2.seed(1), s1)
        # rounds chain: seed 5 differs from seed 4 even without reveals, and equals the explicit derivation
        self.assertNotEqual(b2.seed(5), b2.seed(4))
        self.assertEqual(b2.seed(2), lottery.seed(b2.seed(1), 2, []))
        with self.assertRaises(lottery.BadBeacon):
            b.seed(-1)

    def test_first_commitment_of_a_node_stays(self):
        b = lottery.Beacon(NET)
        b.take_commit(lottery.commit(self.k1, NET, 3, self.n1))
        b.take_commit(lottery.commit(self.k1, NET, 3, self.n2))      # a second commitment does not replace the first
        self.assertFalse(b.take_reveal(lottery.reveal(self.k1, NET, 3, self.n2)))
        self.assertTrue(b.take_reveal(lottery.reveal(self.k1, NET, 3, self.n1)))

    def test_commit_check_refuses_junk(self):
        self.assertFalse(lottery.check_commit({"network": NET}, NET))
        m = lottery.commit(self.k1, NET, 1, self.n1)
        self.assertFalse(lottery.check_commit(dict(m, round="1"), NET))
        self.assertFalse(lottery.check_commit(dict(m, network="0" * 64), NET))
        self.assertTrue(lottery.check_commit(m, NET))

    def test_commit_and_reveal_window(self):
        """Review 15.12. (task 9699): a commitment for round r only during round r-1, a reveal only during round r."""
        b = lottery.Beacon(NET)
        self.assertFalse(b.take_commit(lottery.commit(self.k1, NET, 5, self.n1), current=5))    # too late
        self.assertTrue(b.take_commit(lottery.commit(self.k1, NET, 5, self.n1), current=4))
        self.assertFalse(b.take_reveal(lottery.reveal(self.k1, NET, 5, self.n1), current=6))    # too late
        self.assertTrue(b.take_reveal(lottery.reveal(self.k1, NET, 5, self.n1), current=5))

    def test_late_reveal_is_not_lost_in_a_cached_seed(self):
        a, b = lottery.Beacon(NET), lottery.Beacon(NET)
        for k, n in ((self.k1, self.n1), (self.k2, self.n2)):
            for x in (a, b):
                x.take_commit(lottery.commit(k, NET, 1, n))
        b.take_reveal(lottery.reveal(self.k1, NET, 1, self.n1))
        b.take_reveal(lottery.reveal(self.k2, NET, 1, self.n2))
        a.take_reveal(lottery.reveal(self.k1, NET, 1, self.n1))
        a.seed(7)                                                    # read before the second reveal arrives
        a.take_reveal(lottery.reveal(self.k2, NET, 1, self.n2))
        self.assertEqual(a.seed(1), b.seed(1))
        self.assertEqual(a.seed(7), b.seed(7))


class DrawTest(unittest.TestCase):
    def test_deterministic_and_checkable(self):
        relays = [SigningKey().id for _ in range(7)]
        s = os.urandom(32)
        p = SigningKey().id
        d = lottery.draw(s, p, relays)
        self.assertIn(d, relays)
        self.assertEqual(d, lottery.draw(s, p, list(reversed(relays))))            # list order is irrelevant
        self.assertEqual(d, lottery.draw(s, p, relays + [relays[0]]))               # duplicates are irrelevant
        with self.assertRaises(lottery.BadBeacon):
            lottery.draw(s, p, [])

    def test_close_to_uniform(self):
        relays = [SigningKey().id for _ in range(10)]
        s = os.urandom(32)
        counts = {r: 0 for r in relays}
        for _ in range(20_000):
            counts[lottery.draw(s, SigningKey().id if False else os.urandom(32).hex(), relays)] += 1
        for c in counts.values():
            self.assertTrue(1800 < c < 2200, counts)       # expected 2000, sd 42

    def test_payer_cannot_influence_the_draw(self):
        """With the seed fixed, a payer has ONE draw per round; new keys are the only way to look again (the age rule
        makes that a day of waiting per key)."""
        relays = [SigningKey().id for _ in range(5)]
        s = os.urandom(32)
        p = SigningKey().id
        self.assertEqual(len({lottery.draw(s, p, relays) for _ in range(10)}), 1)
        # and the draw changes with the seed, which the payer does not know before the reveals
        self.assertGreater(len({lottery.draw(os.urandom(32), p, relays) for _ in range(40)}), 1)


class LotsTest(unittest.TestCase):
    """Tickets (task 9699): one per payer and round; the lot goes to the relay drawn with the CLOSING seed among the
    relays paid in that round, whoever the payer paid."""

    def setUp(self):
        self.relays = sorted(SigningKey().id for _ in range(4))
        self.seed = os.urandom(32)
        self.payer = SigningKey().id
        self.old = relay_receipt(self.payer, self.relays[0], 0, 0)          # first seen in round 0

    def test_references(self):
        self.assertEqual(lottery.parse_reference("relay:12:abcd"), (12, "abcd"))
        self.assertEqual(lottery.parse_reference("relay:-1:abcd"), (-1, "abcd"))
        for bad in ("relay:abc", "relay:1:", "renew:x", "", None, 5, "relay:x:y"):
            self.assertIsNone(lottery.parse_reference(bad), bad)
        self.assertEqual(lottery.parse_reference(lottery.relay_reference(3, "ff")), (3, "ff"))

    def test_one_ticket_per_payer_lands_on_the_drawn_eligible_relay(self):
        r = 200
        a, b = self.relays[0], self.relays[1]
        qs = [self.old,
              relay_receipt(self.payer, a, r, 7),
              relay_receipt(self.payer, a, r, 8),                     # pumping: no second ticket
              relay_receipt(self.payer, b, r, 9),                     # b paid too: eligible, no second ticket
              relay_receipt(self.payer, self.relays[2], r + 1, 10),   # other round
              relay_receipt(self.payer, self.relays[2], r, 11, amount=0),                    # not paid
              dict(relay_receipt(self.payer, self.relays[3], r, 12), reference="renew:x"),   # not relaying
              relay_receipt(self.relays[3], self.relays[3], r, 1),    # self-payment: neither ticket nor eligible
              relay_receipt(reward.RULE_ACCOUNT, self.relays[3], r, 2)]   # a rule receipt is never a ticket
        won = lottery.draw(self.seed, self.payer, [a, b])
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {won: 1})
        self.assertEqual(lottery.lots(qs, r + 1, self.seed, self.relays), {self.relays[2]: 1})
        self.assertEqual(lottery.lots(qs, r + 2, self.seed, self.relays), {})

    def test_only_listed_relays_are_eligible(self):
        """A relay that did not reveal for the closing round (withheld or never listed) gets no lot."""
        r = 200
        outsider = SigningKey().id
        qs = [self.old, relay_receipt(self.payer, outsider, r, 5)]
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {})
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays + [outsider]), {outsider: 1})

    def test_young_payers_do_not_count(self):
        r = 300
        young = SigningKey().id
        d = self.relays[1]
        qs = [relay_receipt(young, d, r - 10, 0), relay_receipt(young, d, r, 1)]
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {})
        qs = [relay_receipt(young, d, r - lottery.AGE_ROUNDS, 0), relay_receipt(young, d, r, 1)]
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {d: 1})
        self.assertEqual(lottery.first_rounds(qs), {young: r - lottery.AGE_ROUNDS})

    def test_payer_key_hook_collapses_accounts_of_one_line(self):
        r = 300
        qs = []
        for p in (SigningKey().id, SigningKey().id):
            qs += [relay_receipt(p, self.relays[0], 0, 0), relay_receipt(p, self.relays[1], r, 1)]
        self.assertEqual(sum(lottery.lots(qs, r, self.seed, self.relays).values()), 2)
        self.assertEqual(sum(lottery.lots(qs, r, self.seed, self.relays, payer_key=lambda q: "line-1").values()), 1)

    def test_owner_key_payer_and_relay_must_differ(self):
        """Receipts between accounts of one owner (own devices) are neither a ticket nor make the relay eligible."""
        r = 300
        mine = self.relays[1]
        qs = [relay_receipt(self.payer, self.relays[0], 0, 0), relay_receipt(self.payer, mine, r, 1)]
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {mine: 1})
        same = lambda acc: "me" if acc in (self.payer, mine) else acc   # noqa: E731
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays, owner_key=same), {})

    def test_in_time_hook_drops_late_tickets(self):
        r = 300
        q = relay_receipt(self.payer, self.relays[1], r, 1)
        qs = [self.old, q]
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays), {self.relays[1]: 1})
        self.assertEqual(lottery.lots(qs, r, self.seed, self.relays, in_time=lambda x: x is not q), {})

    def test_weighted_draw(self):
        s = os.urandom(32)
        w = {self.relays[0]: 3, self.relays[1]: 1, self.relays[2]: 0}
        counts = {x: 0 for x in self.relays}
        for i in range(8000):
            counts[lottery.draw(s, f"p{i}", self.relays, w)] += 1
        self.assertEqual(counts[self.relays[2]] + counts[self.relays[3]], 0)    # weight 0 / missing: never drawn
        self.assertAlmostEqual(counts[self.relays[0]] / 8000, 0.75, delta=0.03)
        with self.assertRaises(lottery.BadBeacon):
            lottery.draw(s, "p", self.relays, {})


class AttackSimulation(unittest.TestCase):
    """Fixed reward per round split by lots. Honest payers pay one relay per round. The attacker owns a share x of the
    eligible relays and tries pumping and skipping with many free accounts. The rule draws with the closing seed, which
    nobody knows while paying (the attacker can only use the seed he knows). Shares are measured over many rounds."""

    def simulate(self, rounds, honest_payers, honest_relays, attacker_relays, attacker_payers, pump, skip, seed=1):
        rng = random.Random(seed)
        relays = [f"h{i:02d}" + "0" * 61 for i in range(honest_relays)] + [f"a{i:02d}" + "0" * 61 for i in range(attacker_relays)]
        att = set(relays[honest_relays:])
        payers = [f"p{i:04d}" + "0" * 59 for i in range(honest_payers)]
        apayers = [f"x{i:04d}" + "0" * 59 for i in range(attacker_payers)]
        first = {p: 0 for p in payers + apayers}
        got_att = got_all = 0
        counter = 0
        known = rng.randbytes(32)
        for r in range(lottery.AGE_ROUNDS, lottery.AGE_ROUNDS + rounds):
            close = rng.randbytes(32)
            qs = []
            for p in payers:
                qs.append(relay_receipt(p, lottery.draw(known, p, relays), r, counter)); counter += 1
            for p in apayers:
                d = lottery.draw(known, p, relays)
                if skip and d not in att:
                    continue                      # the attacker only pays when the seed he knows hits his relay
                for _ in range(pump):
                    qs.append(relay_receipt(p, d, r, counter)); counter += 1
            won = lottery.lots(qs, r, close, relays, first)
            rr = reward.rule_receipts(NET, r, won, close.hex())
            got_all += sum(q["amount"] for q in rr)
            got_att += sum(q["amount"] for q in rr if q["to"] in att)
            known = close
        return got_att / got_all if got_all else 0.0

    def test_pumping_gives_nothing(self):
        x = 10 / 100
        plain = self.simulate(rounds=150, honest_payers=200, honest_relays=90, attacker_relays=10, attacker_payers=20,
                              pump=1, skip=False)
        pumped = self.simulate(rounds=150, honest_payers=200, honest_relays=90, attacker_relays=10, attacker_payers=20,
                               pump=50, skip=False)
        self.assertAlmostEqual(plain, x, delta=0.02)
        self.assertAlmostEqual(pumped, plain, delta=0.005)     # 50x the receipts, same share

    def test_skipping_with_a_large_free_pool_gives_nothing(self):
        """Up to 0.41 this was the named limit: (x*T + x*A)/(T + x*A) = 0.55 with 2000 free accounts. With tickets
        drawn by the closing seed the attacker stays at x."""
        x = 10 / 100
        share = self.simulate(rounds=100, honest_payers=200, honest_relays=90, attacker_relays=10, attacker_payers=2000,
                              pump=1, skip=True)
        self.assertAlmostEqual(share, x, delta=0.02)

if __name__ == "__main__":
    unittest.main()
