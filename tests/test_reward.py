"""Round reward (mesh/reward.py) and the fair genesis in the ledger (owner 14.12.2026 19:46 / 20:29; BYTE like
Bitcoin, minted from nothing up to the cap of the rule (1.585 ZB since 0.125, 21 YB in old networks): owner 16.12.2026 11:43/11:44, task 85c1).

- Schedule: 50 EB in round 0, half after 210,000 rounds, never below one unit, the sum is EXACTLY 21 YB (closed formula
  and round by round at every boundary); dates of the first halvings.
- Rule receipts: deterministic, floor division, sum never above the round reward, tampering (amount, relay, round,
  counter, proof, a «fees» field of 0.65) is refused.
- Ledger: the circulation starts at 0 (nothing on any account), only record_rule mints, a round never mints more than its
  reward, the circulation never passes 21 YB, fees paid to the rule account burn (leave the circulation), nobody can pay
  from it (no key), gossip cannot inject rule receipts, rule receipts survive state()/reload, every node with the same
  inputs derives the same receipts and the same circulation.

python -X utf8 -m unittest discover -s tests -p test_reward.py
"""
import unittest

from mesh import fairnet, lottery, reward, units

B = units.scale(units.DECIMALS_NEW)   # the unit of a block made by fairnet.make: eight decimals (task 44bc)
from mesh.balance import Ledger, Rejected
from mesh.crypto import SigningKey

SEED = "ab" * 32


def ledger_for(g, k=None):
    return Ledger(g, k or SigningKey(), bindings={})


class Schedule(unittest.TestCase):
    """The three issuance rules: LEGACY = 21 YB, 50 EB, 210,000 rounds + a tail of one unit (every block before 0.122);
    2^82 (task 44bc, 0.122-0.124) = 2^82 units a round, halved every 2^16 rounds, total 2^16 x (2^83 - 1) units; 2^80 (task
    0a10, the default since 0.125) = 2^80 units a round, the same halving, total 2^16 x (2^81 - 1) = 2^97 - 2^16 units; every
    halving of a power-of-two rule is exact."""

    def tearDown(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)   # the default since 0.133 (task 2b49)

    def test_constants_of_the_2_80_rule(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)   # the rule of 0.125-0.131, still a valid tag
        # owner 25.12.2026 23:29 (task 0a10): exactly 2^80 units a round, the yearly-ish halving by an integer shift, 80
        # halvings down to one unit, then nothing
        self.assertEqual((units.DECIMALS, units.SUPPLY), (8, units.SUPPLY_2_80))
        self.assertEqual(reward.ROUND_REWARD, 2 ** 80)
        self.assertEqual(reward.ROUND_REWARD, 1208925819614629174706176)                     # 12.09 PB at eight decimals
        self.assertEqual(reward.HALVING_ROUNDS, 2 ** 16)
        self.assertEqual(reward.TOTAL, 2 ** 16 * (2 ** 81 - 1))
        self.assertEqual(reward.TOTAL, 2 ** 97 - 2 ** 16)
        self.assertEqual(reward.TOTAL, 158456325028528675187087835136)                       # 1.585 ZB
        self.assertEqual(reward.SCHEDULE_TOTAL, reward.TOTAL)                                # no tail: popcount 1
        self.assertEqual(reward.ERAS, 81)                                                    # 80 halvings, era 80 pays one unit
        self.assertEqual(reward.LAST_ROUND, 81 * 2 ** 16 - 1)                                # 5,308,415: last unit after about 101 years (main payout about 10 years)
        self.assertEqual(units.fmt(reward.TOTAL), "1584563250285286751870.87835136")
        self.assertEqual(units.fmt(reward.ROUND_REWARD), "12089258196146291.74706176")
        self.assertEqual(units.fmt_amount(reward.TOTAL), "1.58 ZB")
        self.assertEqual(units.fmt_amount(reward.ROUND_REWARD), "12.08 PB")
        self.assertEqual(units.fmt_amount(reward.reward(0) * 144), "1.74 EB")                # a day
        self.assertEqual(units.fmt_amount(reward.emitted(52_560)), "635.41 EB")              # 365 days
        for e in range(reward.ERAS):                                                         # every halving exact
            self.assertEqual(reward.reward(e * reward.HALVING_ROUNDS) * 2 ** e, reward.ROUND_REWARD)
        self.assertEqual(reward.reward(80 * reward.HALVING_ROUNDS), 1)
        self.assertEqual(reward.reward(81 * reward.HALVING_ROUNDS), 0)
        self.assertEqual(reward.eras()[80]["date"], "2126-09-10")                             # the last era of one unit a round
        self.assertEqual(reward.emitted(reward.HALVING_ROUNDS), 2 ** 96)                      # era 0 = 2^96 units = 792 EB
        self.assertEqual(reward.emitted(reward.HALVING_ROUNDS) * 2, reward.TOTAL + 2 ** 16)   # = half + the 2^16 units of the eras to come
        self.assertEqual(reward.emitted(reward.LAST_ROUND + 1), reward.TOTAL)
        self.assertEqual(reward.reward(reward.LAST_ROUND), 1)
        self.assertEqual(reward.reward(reward.LAST_ROUND + 1), 0)
        self.assertEqual(reward.TOTAL.bit_length(), 97)                                      # u128 and Python int fit
        self.assertEqual(reward.pots(0), (2 ** 80 - 2 ** 80 * 200 // 1000, 2 ** 80 * 200 // 1000))   # 20 % floored, relays the rest

    def test_constants_of_the_legacy_homage(self):
        units.configure(units.DECIMALS_OLD, units.SUPPLY_LEGACY)
        self.assertEqual(reward.TOTAL_BYTE, 21 * 10 ** 24)
        self.assertEqual(reward.ROUND_REWARD_BYTE, 50 * 10 ** 18)
        self.assertEqual(reward.HALVING_ROUNDS, 210_000)
        self.assertEqual(reward.ROUND_S, 600)
        self.assertEqual(reward.TOTAL, 2 * reward.ROUND_REWARD * reward.HALVING_ROUNDS)
        self.assertEqual(reward.TOTAL, 21 * 10 ** 24 * 100)
        self.assertEqual(reward.ERAS, 73)
        units.configure(units.DECIMALS_NEW, units.SUPPLY_LEGACY)                     # the homage counted in eight decimals
        self.assertEqual((reward.TOTAL, reward.ERAS), (21 * 10 ** 24 * 10 ** 8, 93))

    def test_constants_of_the_power_of_two_rule(self):
        # owner 25.12.2026 14:49-14:51 (task 44bc, blocks of 0.122-0.124): start reward and halving interval as powers of
        # two, every halving exact; since 0.125 the default is 2^80 (23:29, task 0a10), the 2^82 tag stays valid
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_82)
        self.assertEqual((units.DECIMALS, units.SUPPLY), (8, units.SUPPLY_2_82))
        self.assertEqual(reward.ROUND_REWARD, 2 ** 82)
        self.assertEqual(reward.HALVING_ROUNDS, 2 ** 16)
        self.assertEqual(reward.TOTAL, 2 ** 16 * (2 ** 83 - 1))
        self.assertEqual(reward.TOTAL, 633825300114114700748351537152)              # 6.338 ZB at eight decimals
        self.assertEqual(reward.ERAS, 83)
        self.assertEqual(reward.SCHEDULE_TOTAL, reward.TOTAL)                        # no tail needed: popcount 1
        self.assertEqual(reward.LAST_ROUND, 83 * 2 ** 16 - 1)
        self.assertAlmostEqual(reward.ROUND_REWARD_BYTE / 10 ** 15, 48.357, places=3)   # about 48 PB a round
        self.assertAlmostEqual(reward.TOTAL_BYTE / 10 ** 21, 6.338, places=3)
        self.assertEqual(reward.HALVING_ROUNDS * reward.ROUND_S, 65536 * 600)       # 455.1 days an era
        self.assertEqual(units.fmt_amount(reward.TOTAL), "6.33 ZB")
        self.assertEqual(units.fmt_amount(reward.ROUND_REWARD), "48.35 PB")
        for e in range(reward.ERAS):                                                 # every halving exact
            self.assertEqual(reward.reward(e * reward.HALVING_ROUNDS) * 2 ** e, reward.ROUND_REWARD)

    def test_halving(self):
        for dec, sp in ((units.DECIMALS_NEW, units.SUPPLY_2_80), (units.DECIMALS_NEW, units.SUPPLY_2_82), (units.DECIMALS_OLD, units.SUPPLY_LEGACY)):
            units.configure(dec, sp)
            H = reward.HALVING_ROUNDS
            self.assertEqual(reward.reward(0), reward.ROUND_REWARD)
            self.assertEqual(reward.reward(H - 1), reward.ROUND_REWARD)
            self.assertEqual(reward.reward(H), reward.ROUND_REWARD // 2)
            self.assertEqual(reward.reward(2 * H), reward.ROUND_REWARD // 4)
            self.assertEqual(reward.reward(-1), 0)
            last = reward.eras()[-1]
            self.assertEqual(last["reward"], 1)
            self.assertEqual(len(reward.eras()), reward.ERAS)
            # after the halvings: one unit per round until exactly TOTAL, then nothing (the tail is empty under POW2)
            self.assertEqual(reward.reward(reward.LAST_ROUND), 1)
            self.assertEqual(reward.reward(reward.LAST_ROUND + 1), 0)
            self.assertEqual(reward.reward(10 ** 12), 0)

    def test_schedule_sums_to_exactly_the_total(self):
        for dec, sp in ((units.DECIMALS_NEW, units.SUPPLY_2_80), (units.DECIMALS_NEW, units.SUPPLY_2_82),
                        (units.DECIMALS_OLD, units.SUPPLY_LEGACY), (units.DECIMALS_NEW, units.SUPPLY_LEGACY)):
            units.configure(dec, sp)
            self.assertEqual(reward.emitted(reward.LAST_ROUND + 1), reward.TOTAL)                # exact, to the unit
            self.assertEqual(reward.emitted(10 ** 12), reward.TOTAL)                             # and never more
            self.assertEqual(reward.emitted(reward.LAST_ROUND), reward.TOTAL - 1)
            # the halvings alone lose popcount(R) units per round of an era (25 for 5 x 10^21, 29 for 5 x 10^27, 1 for 2^80
            # and 2^82); only LEGACY makes them up with a tail to reach its round number (21 YB)
            pop = bin(reward.ROUND_REWARD).count("1")
            self.assertEqual(reward.TOTAL - reward.SCHEDULE_TOTAL, pop * reward.HALVING_ROUNDS if sp == units.SUPPLY_LEGACY else 0)
            self.assertEqual(reward.LAST_ROUND - reward.SCHEDULE_END + 1, reward.TOTAL - reward.SCHEDULE_TOTAL)
            # the closed formula is the sum of the rewards: brute force over the first rounds, at every era boundary
            # and around the end of the halvings and of the tail
            acc = 0
            for r in range(3000):
                self.assertEqual(reward.emitted(r), acc)
                acc += reward.reward(r)
            for r in [e * reward.HALVING_ROUNDS + d for e in range(100) for d in (-1, 0, 1)] + \
                    [reward.SCHEDULE_END + d for d in (-2, -1, 0, 1)] + [reward.LAST_ROUND + d for d in (-1, 0, 1, 2)]:
                if r >= 0:
                    self.assertEqual(reward.emitted(r + 1) - reward.emitted(r), reward.reward(r), r)
            # the whole sum era by era (independent of emitted): HALVING_ROUNDS x sum of the halved rewards + the tail
            eras = sum((reward.ROUND_REWARD >> k) * reward.HALVING_ROUNDS for k in range(reward.ERAS))
            self.assertEqual(eras + (reward.LAST_ROUND + 1 - reward.SCHEDULE_END), reward.TOTAL)

    def test_total_emission_halves(self):
        for dec, sp in ((units.DECIMALS_NEW, units.SUPPLY_2_80), (units.DECIMALS_NEW, units.SUPPLY_2_82), (units.DECIMALS_OLD, units.SUPPLY_LEGACY)):
            units.configure(dec, sp)
            H = reward.HALVING_ROUNDS
            self.assertEqual(reward.emitted(H), reward.ROUND_REWARD * H)                       # era 0
            self.assertEqual(reward.emitted(2 * H), reward.ROUND_REWARD * H * 3 // 2)         # era 1 = three quarters
            self.assertEqual(reward.emitted(0), 0)
        self.assertEqual(reward.emitted(reward.HALVING_ROUNDS), reward.TOTAL // 2)             # legacy: era 0 = half exactly
        for sp in (units.SUPPLY_2_80, units.SUPPLY_2_82):
            units.configure(units.DECIMALS_NEW, sp)
            self.assertEqual(reward.emitted(reward.HALVING_ROUNDS) * 2, reward.TOTAL + reward.HALVING_ROUNDS)   # power of two: half + the 2^16 missing units
            self.assertEqual(reward.emitted(52_560) * 1000 // reward.TOTAL, 401)              # first year (52,560 rounds): 40.1 % of all
            self.assertEqual(reward.emitted(4 * 52_560) * 1000 // reward.TOTAL, 888)          # four years 88.8 %
            self.assertEqual(reward.emitted(10 * 52_560) * 1000 // reward.TOTAL, 996)         # after ten years 99.6 %

    def test_rounds_and_dates(self):
        units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)   # 600-s rounds and the halving dates of 0.125-0.131; the linear rule: tests/test_linear_2b49.py
        self.assertEqual(reward.round_of(reward.START - 1), -1)
        self.assertEqual(reward.round_of(reward.START), 0)
        self.assertEqual(reward.round_of(reward.START + 599), 0)
        self.assertEqual(reward.round_of(reward.START + 600), 1)
        self.assertEqual(reward.round_start(144), reward.START + 86400)
        e = reward.eras()
        self.assertEqual(e[0]["date"], "2027-01-03")
        self.assertEqual(e[1]["date"], "2028-04-02")     # 65,536 rounds = 455.1 days later
        self.assertEqual(e[0]["minted_by_end"], reward.ROUND_REWARD * reward.HALVING_ROUNDS)
        units.configure(units.DECIMALS_OLD, units.SUPPLY_LEGACY)
        e = reward.eras()
        self.assertEqual(e[1]["date"], "2031-01-01")     # 210,000 rounds = 1458.33 days later
        self.assertEqual(e[0]["minted_by_end"], reward.TOTAL // 2)


class RuleReceipts(unittest.TestCase):
    def setUp(self):
        self.net = "n" * 64
        self.a, self.b, self.c = ("aa" * 32), ("bb" * 32), ("cc" * 32)

    def test_deterministic_floor_and_sum(self):
        lots = {self.b: 2, self.a: 1, self.c: 4}
        rr = reward.rule_receipts(self.net, 5, lots, SEED)
        self.assertEqual([q["to"] for q in rr], [self.a, self.b, self.c])          # sorted by relay
        self.assertEqual([q["amount"] for q in rr], [reward.pots(5)[0] * n // 7 for n in (1, 2, 4)])   # relays: 80 %
        self.assertLessEqual(sum(q["amount"] for q in rr), reward.reward(5))
        self.assertEqual([q["counter"] for q in rr], [(5 << 32) | i for i in range(3)])
        self.assertEqual(rr, reward.rule_receipts(self.net, 5, dict(reversed(list(lots.items()))), SEED))
        for q in rr:
            reward.check_receipt(q, self.net)
        self.assertEqual(reward.rule_receipts(self.net, 5, {}, SEED), [])
        self.assertEqual(reward.rule_receipts(self.net, -1, lots, SEED), [])

    def test_tampering_is_refused(self):
        q = reward.rule_receipts(self.net, 7, {self.a: 1, self.b: 1}, SEED)[0]
        for field, value in (("amount", q["amount"] + 1), ("to", self.c), ("reference", "reward:8"),
                             ("counter", (8 << 32)), ("sig", "0" * 128), ("from", self.a), ("network", "m" * 64)):
            bad = dict(q, **{field: value})
            with self.assertRaises(reward.BadRule, msg=field):
                reward.check_receipt(bad, self.net)
        bad = dict(q, chip=dict(q["chip"], lots=2))
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(bad, self.net)
        bad = dict(q, chip=dict(q["chip"], total=0))
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(bad, self.net)


class FairLedger(unittest.TestCase):
    def setUp(self):
        self.g = fairnet.make("Test headline of the day", seed=None, supply="2^80")   # these tests are about the cap of a rule with a total; the fine halving has none (tests/test_halving_8990.py)
        self.relay = SigningKey()
        self.L = ledger_for(self.g, self.relay)

    def test_circulation_starts_at_0_and_nobody_has_the_rule_key(self):
        self.assertEqual(self.g["allocation"], [])
        self.assertEqual(self.L.balance(reward.RULE_ACCOUNT), 0)
        self.assertEqual(self.L.total_supply(), 0)
        self.assertEqual(self.L.max_supply(), reward.TOTAL)
        self.assertEqual(self.L.balance(self.relay.id), 0)
        self.assertNotEqual(self.g["issuer"], reward.RULE_ACCOUNT)
        self.assertNotIn("sk", self.g)
        # a key the attacker makes up never maps to the rule account (it is a hash, not a public key of anyone)
        for _ in range(20):
            self.assertNotEqual(SigningKey().id, reward.RULE_ACCOUNT)

    def test_record_rule_credits_secure_spendable_money(self):
        other = SigningKey()
        rr = reward.rule_receipts(self.L.network, 3, {self.relay.id: 3, other.id: 1}, SEED)
        new = self.L.record_rule(rr)
        self.assertEqual(len(new), 2)
        self.assertEqual(self.L.balance(self.relay.id), reward.pots(3)[0] * 3 // 4)
        self.assertEqual(self.L.available(self.relay.id), reward.pots(3)[0] * 3 // 4)       # secure, not «offline»
        self.assertEqual(self.L.pending_in(), [])
        self.assertEqual(self.L.total_supply(), sum(q["amount"] for q in rr))                 # minted = circulating
        self.assertEqual(self.L.balance(reward.RULE_ACCOUNT), -sum(q["amount"] for q in rr))
        q = self.L.pay(other.id, 5 * B, "x")                                                  # the relay can spend it
        self.assertEqual(q["amount"], 5 * B)
        self.assertEqual(self.L.record_rule(rr), [])                                        # recorded once

    def test_gossip_cannot_inject_or_fake_rule_receipts(self):
        rr = reward.rule_receipts(self.L.network, 3, {self.relay.id: 1}, SEED)
        self.assertEqual(self.L.absorb_list(rr)["new"], 0)
        self.assertEqual(self.L.balance(self.relay.id), 0)
        fake = dict(rr[0], amount=reward.reward(3) * 2)
        fake["sig"] = reward._proof(fake)
        self.assertEqual(self.L.absorb_list([fake])["new"], 0)
        with self.assertRaises(Rejected):
            self.L.record_rule([fake])
        with self.assertRaises(Rejected):
            self.L.accept(rr[0], online=True)

    def test_rule_receipts_survive_reload(self):
        rr = reward.rule_receipts(self.L.network, 3, {self.relay.id: 1}, SEED)
        self.L.record_rule(rr)
        L2 = Ledger(self.g, self.relay, state=self.L.state(), bindings={})
        self.assertEqual(L2.balance(self.relay.id), reward.pots(3)[0])
        self.assertEqual(L2.available(self.relay.id), reward.pots(3)[0])
        self.assertEqual(L2.digest(), self.L.digest())

    def test_mint_never_above_the_round_reward_or_the_cap(self):
        with self.assertRaises(Rejected):
            self.L.record_rule([dict(q, amount=reward.TOTAL + 1) for q in
                                reward.rule_receipts(self.L.network, 0, {self.relay.id: 1}, SEED)])
        total = 0
        H = reward.HALVING_ROUNDS or reward.SCHEDULE_END // 2   # linear rule: no halving, take the middle
        for r in (0, 1, H - 1, H):
            total += sum(q["amount"] for q in self.L.record_rule(
                reward.rule_receipts(self.L.network, r, {self.relay.id: 1}, SEED)))
        self.assertEqual(total, sum(reward.pots(r)[0] for r in (0, 1, H - 1, H)))   # relays only (no stakers): 80 % each
        self.assertEqual(self.L.total_supply(), total)
        # a second, different derivation of a settled round (other lots): numbers already used are skipped (the first
        # version wins), the rest fills the round up to its reward and not one unit beyond
        other = SigningKey()
        again = reward.rule_receipts(self.L.network, 0, {other.id: 1}, SEED, notaries={other.id: 1})
        self.L.record_rule(again)
        self.assertEqual(self.L.minted_round[0], reward.reward(0))
        forged = {"network": self.L.network, "from": reward.RULE_ACCOUNT, "to": other.id, "amount": reward.reward(0),
                  "counter": 7, "reference": "reward:0",
                  "chip": {"kind": "rule", "round": 0, "lots": 1, "total": 1, "seed": SEED, "role": "start",
                           "pot": reward.reward(0)}}
        forged["sig"] = reward._proof(forged)
        reward.check_receipt(forged, self.L.network)                 # the shape is right ...
        with self.assertRaises(Rejected):                            # ... but the round has minted its reward already
            self.L.record_rule([forged])
        self.assertEqual(self.L.minted_round[0], reward.reward(0))
        self.assertEqual(self.L.total_supply(), total + reward.reward(0) - reward.pots(0)[0])
        # after the last round nothing is minted (reward 0 makes no receipt)
        self.assertEqual(reward.rule_receipts(self.L.network, reward.LAST_ROUND + 1, {self.relay.id: 1}, SEED), [])

    def test_cap_holds_even_if_every_round_paid_in_full(self):
        """A ledger whose rule account already paid out 21 YB minus one unit takes the very last unit and refuses
        any more, whatever round a receipt names."""
        L = self.L
        last = reward.reward(reward.LAST_ROUND)                     # 1 TB linear (0.133); one unit under the 2^80 rule
        L.outgoing[reward.RULE_ACCOUNT] = reward.TOTAL - last       # as if every round before had been minted in full
        # the start share goes to the chip places of the closing list (`lots` with 0), never to a 0-stake statement
        # alone (audit 16.12.2026 K2, task e6fa)
        start = reward.rule_receipts(L.network, reward.LAST_ROUND, {self.relay.id: 0}, SEED, notaries={self.relay.id: 0})
        self.assertEqual([x["amount"] for x in start], [last])       # the very last round (role start: everybody 0)
        self.assertEqual(reward.rule_receipts(L.network, reward.LAST_ROUND, {}, SEED, notaries={self.relay.id: 0}), [])
        self.assertEqual(L.record_rule(start)[0]["amount"], last)
        self.assertEqual(L.outgoing[reward.RULE_ACCOUNT], reward.TOTAL)
        more = reward.rule_receipts(L.network, 5, {self.relay.id: 0}, SEED, notaries={self.relay.id: 0})
        with self.assertRaises(Rejected):                            # the cap is reached: not one more unit
            L.record_rule(more)

    def test_fees_join_the_next_round_and_the_sum_stays(self):
        """A fee paid to the rule account (a name fee) leaves the circulation until the next round pays it out again with
        its reward (owner 16.12.2026 15:07): the circulation is back where it was plus that round's mint; the per-round
        cap is reward + the fees the chip names, never more; a chip claiming fees that nobody paid in fails the cap."""
        payer = SigningKey()
        self.L.record_rule(reward.rule_receipts(self.L.network, 1, {payer.id: 1}, SEED))   # fund the payer
        before = self.L.total_supply()
        P = Ledger(self.g, payer, state=self.L.state(), bindings={})
        fee = P.pay(reward.RULE_ACCOUNT, 40 * B, "namefee:" + "ab" * 16)
        self.L.absorb_list([fee])
        self.assertEqual(self.L.total_supply(), before - 40 * B)
        rr = reward.rule_receipts(self.L.network, 2, {self.relay.id: 1}, SEED, fees=40 * B)
        self.assertEqual(sum(q["amount"] for q in rr), reward.pots(2, 40 * B)[0])   # relay side of reward + fees
        self.assertTrue(all(q["chip"]["fees"] == 40 * B for q in rr))
        self.L.record_rule(rr)
        self.assertEqual(self.L.total_supply(), before + reward.pots(2, 40 * B)[0] - 40 * B)   # fee back out, no new BYTE beyond the reward
        # a round may not pay more than its reward plus the fees it names
        more = reward.rule_receipts(self.L.network, 3, {self.relay.id: 1}, SEED, fees=40 * B)
        too_much = dict(more[0], amount=more[0]["amount"] + 1)
        too_much["sig"] = reward._proof(too_much)
        with self.assertRaises(Rejected):
            self.L.record_rule([too_much])

    def test_same_inputs_same_receipts_same_circulation_on_every_node(self):
        """Determinism: three nodes (other keys, other order of the inputs) derive bit for bit the same rule receipts of
        a round and hold the same circulation."""
        nodes = [ledger_for(self.g) for _ in range(3)]
        payer = SigningKey()
        for L in nodes:
            L.record_rule(reward.rule_receipts(L.network, 1, {payer.id: 1}, SEED))
        P = Ledger(self.g, payer, state=nodes[0].state(), bindings={})
        relays = [SigningKey().id for _ in range(5)]
        tickets = [P.pay(reward.RULE_ACCOUNT, (3 + i) * B, lottery.route_reference(40)) for i in range(3)]
        seed_close = lottery.genesis_seed(self.g["network"])
        got = []
        for i, L in enumerate(nodes):
            L.absorb_list(tickets[::-1] if i % 2 else tickets)
            got.append(lottery.settle(L, 40, seed_close, relays[::-1] if i == 2 else relays, stakes={relays[0]: 0}))
        self.assertTrue(got[0])
        self.assertEqual(got[0], got[1])
        self.assertEqual(got[0], got[2])
        self.assertEqual(len({L.total_supply() for L in nodes}), 1)
        self.assertEqual(len({L.digest() for L in nodes}), 1)

    def test_settle_from_wage_tickets(self):
        """lottery.settle (task fe48, owner 15.12.2026 20:08): a wage ticket is paid INTO the rule account; after the
        round the closing seed draws three relays from all relays of the round, the rule pays the ticket out to them and
        the relay pot follows what they got. Relays the payer chose himself («relay:» receipts) get the fee only."""
        payer = SigningKey()
        relays = [self.relay.id] + [SigningKey().id for _ in range(3)]
        seed_close = lottery.genesis_seed(self.L.network)
        self.L.record_rule(reward.rule_receipts(self.L.network, 1, {payer.id: 1}, SEED))   # fund the payer
        P = Ledger(self.g, payer, state=self.L.state(), bindings={})
        free = P.pay(relays[0], 5 * B, lottery.relay_reference(200, "01" * 16))  # chosen relay: fee, no weight
        wage = P.pay(reward.RULE_ACCOUNT, 9 * B, lottery.route_reference(200))   # wage ticket of 9.00 BYTE
        self.L.absorb_list([free, wage])
        drawn = lottery.route(seed_close, f"{payer.id}:{wage['counter']}", relays)
        self.assertEqual(len(set(drawn)), 3)
        new = lottery.settle(self.L, 200, seed_close, relays)
        paid = {}
        for q in new:
            paid.setdefault(q["chip"]["role"], {})[q["to"]] = q["amount"]
        self.assertEqual(paid["route"], {x: 3 * B for x in drawn})                # the ticket, a third to each
        self.assertEqual(paid["relay"], {x: reward.pots(200)[0] // 3 for x in drawn})   # equal wage weight
        self.assertNotIn("confirm", paid)                                          # nobody staked: 20 % unminted
        self.assertEqual(lottery.settle(self.L, 200, seed_close, relays), [])  # idempotent
        # round 201: no tickets and no stake = everybody has 0: every relay of the closing list gets the same
        start = lottery.settle(self.L, 201, seed_close, relays)
        self.assertEqual(sorted(q["to"] for q in start), sorted(relays))
        self.assertEqual({q["amount"] for q in start}, {reward.reward(201) // 4})
        self.assertEqual({q["chip"]["role"] for q in start}, {"start"})
        self.assertEqual(lottery.settle(self.L, 202, seed_close, []), [])      # nobody taking part, nothing minted


if __name__ == "__main__":
    unittest.main()
