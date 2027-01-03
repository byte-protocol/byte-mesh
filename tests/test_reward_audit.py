"""Economy audit of the round reward (task 4de8): what the real ledger of generalprobe 5 shows, pinned as tests.

Recomputed from the PC and Laptop ledgers on 20.12.2026 (rounds 0-421, start 1797506400, 600-s rounds):
- one chip place (the PC) and no stake: the PC gets the whole RELAY pot (80 % = 40 EB) every round plus the wage tickets
  of the round (two of 1.00 BYTE, drawn to the one place = all of each ticket); the staker pot (20 %) is not minted.
  That is the «4000000000000000000200 units per round» of the app.
- rounds 0-9 (no ticket, no stake): on the real GP5 ledger role «start», the whole reward (50 EB) to the one chip place;
  since 0.89 (place lot, task a2db) such a round pays the chip place its relay pot (40 EB, role «relay») and the 20 %
  stay unminted in a network without payout:whole (the tests below pin the 0.89 rule).
- a ticket that is paid but not in the certified body (not in time) stays on the rule account: the payer's BYTE leave
  the circulation for good (2300-2400 units on the real ledger, all of one payer).
- the same round derived twice mints nothing more; another derivation of the same round never passes its reward.
- division remainders: the 20:80 split floors the staker pot (the remainder goes to the relays); inside a side the
  remainder is not minted; a ticket of 100 to three places pays 33 each and 1 unit stays on the rule account.

python -X utf8 -m unittest discover -s tests -t . -p test_reward_audit.py
"""
import unittest

from mesh import fairnet, lottery, reward, units

B = units.scale(units.DECIMALS_NEW)   # the unit of a block made by fairnet.make: eight decimals (task 44bc)
from mesh.balance import Ledger, Rejected
from mesh.crypto import SigningKey


def ledger_for(g, k=None):
    return Ledger(g, k or SigningKey(), bindings={})


class RealLedgerGP5(unittest.TestCase):
    def setUp(self):
        self.g = fairnet.make("Test headline of the day", seed=None)
        self.pc = SigningKey()
        self.other = SigningKey()         # on the closing list, but without a chip place (like 8b83… on the real ledger)
        self.L = ledger_for(self.g, self.pc)
        self.seed = lottery.genesis_seed(self.L.network)
        self.place = {self.pc.id: "T:pc-chip"}.get

    def _fund(self, who, r=1):
        self.L.record_rule(reward.rule_receipts(self.L.network, r, {who.id: 1}, "ab" * 32))
        return Ledger(self.g, who, state=self.L.state(), bindings={})

    def test_one_chip_place_two_tickets_no_stake(self):
        P = self._fund(self.other)
        r = 400
        t1 = P.pay(reward.RULE_ACCOUNT, B, lottery.route_reference(r))
        self.L.absorb_list([t1])
        tickets = [(self.other.id, t1["counter"], B), (self.pc.id, 7, B)]   # the PC's own ticket, as named in a body
        rr = lottery.derive(self.L.network, r, self.seed, [self.pc.id, self.other.id], tickets,
                            place_of=self.place, stakes={}, shared=True, place_lot=True)
        roles = {}
        for q in rr:
            roles.setdefault(q["chip"]["role"], []).append((q["to"], q["amount"]))
        self.assertEqual(roles["route"], [(self.pc.id, B), (self.pc.id, B)])   # one place: each ticket whole
        self.assertEqual(roles["relay"], [(self.pc.id, reward.pots(r)[0])])   # 40 EB: the relay pot
        self.assertNotIn("confirm", roles)                                              # nobody staked: 20 % unminted
        self.assertNotIn("start", roles)
        self.assertEqual(sum(q["amount"] for q in rr), reward.pots(r)[0] + 2 * B)   # the relay pot + two tickets: what the app shows per round

    def test_quiet_rounds_pay_the_chip_places_their_place_lot(self):
        rr = lottery.derive(self.L.network, 3, self.seed, [self.pc.id, self.other.id], [], place_of=self.place,
                            stakes={}, shared=True, place_lot=True)
        self.assertEqual([(q["to"], q["amount"], q["chip"]["role"]) for q in rr],
                         [(self.pc.id, reward.pots(3)[0], "relay")])                   # 40 EB (0.89), the device without chip: 0

    def test_a_ticket_outside_the_body_stays_on_the_rule_account(self):
        P = self._fund(self.other)
        late = P.pay(reward.RULE_ACCOUNT, B, lottery.route_reference(410))
        self.L.absorb_list([late])
        before = self.L.total_supply()
        rr = lottery.derive(self.L.network, 410, self.seed, [self.pc.id], [], place_of=self.place, stakes={}, shared=True, place_lot=True)
        self.L.record_rule(rr)
        self.assertEqual(self.L.total_supply(), before + reward.pots(410)[0])   # the place lot (0.89); the 100 never come back
        self.assertNotIn("route", {q["chip"]["role"] for q in rr})
        self.assertIn(lottery.route_reference(410), {q.get("reference") for q in self.L.entries()
                                                     if q.get("to") == reward.RULE_ACCOUNT})   # held, never paid out

    def test_no_double_mint_of_a_round(self):
        rr = lottery.derive(self.L.network, 20, self.seed, [self.pc.id], [], place_of=self.place, stakes={}, shared=True, place_lot=True)
        self.assertEqual(len(self.L.record_rule(rr)), 1)
        self.assertEqual(self.L.record_rule(rr), [])                                   # same receipts: recorded once
        other = SigningKey()
        rr2 = lottery.derive(self.L.network, 20, self.seed, [self.pc.id, other.id], [],
                             place_of={self.pc.id: "T:pc-chip", other.id: "T:x"}.get, stakes={}, shared=True, place_lot=True)
        with self.assertRaises(Rejected):                                              # a second body of the round
            self.L.record_rule(rr2)
        self.assertEqual(self.L.minted_round[20], reward.pots(20)[0])   # the relay pot of the place lot (0.89)

    def test_remainders(self):
        relay, stake = reward.pots(0, 7)
        total = reward.reward(0) + 7
        self.assertEqual((relay + stake, stake), (total, total * 200 // 1000))   # stake floored, the relays take the rest
        self.assertGreaterEqual(stake, reward.pots(0)[1])
        hops = lottery.route(self.seed, "k", ["a" * 64, "b" * 64, "c" * 64],
                             place_of={"a" * 64: "A", "b" * 64: "B", "c" * 64: "C"}.get, shared=True)
        rr = reward.rule_receipts(self.L.network, 5, {}, "ab" * 32, payouts=[(h, 100, 3) for h in hops])
        self.assertEqual([q["amount"] for q in rr if q["chip"]["role"] == "route"], [33, 33, 33])   # 1 unit stays


if __name__ == "__main__":
    unittest.main()
