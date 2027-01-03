"""Decentralisation audit of 27.12.2026 (task 93e2, docs/SECURITY-AUDIT-93E2.md): where the body of a round is the
proposer's view alone, the voters must not accept what the view LEAVES OUT.

- Z1 (audit 6373 B1 left a hole, found by the 93e2 audit): in a network with «pay:traffic» the check of the traffic a
  body names was one-way in EVERY lap («traffic not known here»: 0 is always ≤ what a voter holds), so a proposer
  could name only its own place's traffic (or none) and take the whole relay pot of the round, also in the first lap
  where tickets and reveals are already symmetric. Now in the first lap (`rounds.SYMMETRIC_LAPS`) the body must name
  EVERY relaying receipt this voter heard in time; from the next lap on the one-way check of gp7 holds (liveness).

python -I -X utf8 -m unittest discover -s tests -t . -p test_decentral_93e2.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, lottery, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attack_4de8 import S  # noqa: E402
from tests.test_audit_gaps import fund  # noqa: E402
from tests.test_pay_traffic import B, pay_net  # noqa: E402
from tests.test_security_3812_rounds import ticket, heard_ticket, genesis, place_nodes, lap_clock, beacon_pairs, feed, by_draw  # noqa: E402
from mesh import units  # noqa: E402


class TrafficLeftOut(unittest.TestCase):
    def _net(self):
        g, nodes, Rs, pl = pay_net(3)
        payer = SigningKey()
        for x in nodes:
            fund(x.ledger, payer.id, 10 ** 6 * B)
        accs = [x.account.id for x in nodes]
        q1 = balance.sign_receipt(payer, g["network"], accs[0], 30 * B, 1, lottery.relay_reference(S, "aa" * 8))
        q2 = balance.sign_receipt(payer, g["network"], accs[1], 10 * B, 2, lottery.relay_reference(S, "bb" * 8))
        for x in nodes:
            x.ledger.absorb_list([q1, q2])
        for R in Rs:
            R.heard.update({f"{payer.id}:1": S, f"{payer.id}:2": S})   # heard in round S by the gossip path (note_heard)
            R.settle(S)
        return accs, Rs, payer

    def test_a_body_that_names_only_the_proposers_traffic_is_refused_in_the_first_lap(self):
        accs, Rs, payer = self._net()
        P, V = Rs[0], Rs[1]
        full = P.open[S]
        self.assertEqual(full["traffic"], {accs[0]: 30 * B, accs[1]: 10 * B})
        slot0 = P.slot_key(S, P.k.account.id, 0)
        slot1 = P.slot_key(S, P.k.account.id, roundsmod.SYMMETRIC_LAPS)
        for kept in ({accs[0]: 30 * B}, {}, {accs[1]: 10 * B}, {accs[0]: 30 * B, accs[1]: 9 * B}):
            body = dict(full, traffic=kept)
            self.assertEqual(V.incompatible(S, body, slot0), "a relaying receipt heard in time here is left out", kept)
            self.assertEqual(V.incompatible(S, body, slot1), "", "lap 1: one-way, a late receipt never stalls a round (gp7)")
        self.assertEqual(V.incompatible(S, full, slot0), "", "the full body passes in the first lap")

    def test_the_voter_that_heard_a_receipt_late_does_not_stall_the_first_lap(self):
        accs, Rs, payer = self._net()
        P, V = Rs[0], Rs[1]
        late = dict(P.open[S], traffic={accs[0]: 30 * B})
        slot0 = P.slot_key(S, P.k.account.id, 0)
        # V heard the receipt of accs[1] only after round S: it is not «in time» there, so a body without it is fine
        V.heard[f"{payer.id}:2"] = S + 1
        self.assertEqual(V.incompatible(S, late, slot0), "")


class EarlyTicketLeftOut(unittest.TestCase):
    """Way 2 against the lenient laps: a ticket held here since an EARLIER round is refused-when-left-out in every lap."""

    def test_a_ticket_held_since_an_earlier_round_cannot_be_left_out_in_a_later_lap(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        for R in Rs:
            R.clock = lap_clock(R, S, 0)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
        first, second = by_draw(Rs, S)
        heard_ticket(first, q, S - 1)    # held since the round before
        heard_ticket(second, q, S)       # heard in round S itself (not early)
        for R in Rs:
            R.settle(S)
        body = dict(second.open[S], tickets=[])
        slot1 = second.slot_key(S, second.k.account.id, roundsmod.SYMMETRIC_LAPS)
        self.assertEqual(first.incompatible(S, body, slot1), "a ticket held here since an earlier round is left out")
        self.assertEqual(second.incompatible(S, body, slot1), "", "heard in round S only: the later laps stay one-way (gp7)")


class InvoiceRound(unittest.TestCase):
    """Z2: the debtor pays an invoice only for a round near the current one (the creditor names the round)."""

    def test_an_invoice_for_a_far_round_is_not_paid(self):
        import shutil
        import tempfile
        from tests.test_audit_dc24_relay import FakeLink, node
        from mesh.balance import create_genesis
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        d = node(folder, "D")
        d.set_genesis(create_genesis("BYTE-93e2-inv", [[d.account.id, 100000]]))
        d.online = True
        d.rounds.on = True
        d.rounds.now = lambda t=None: 100
        c = FakeLink(SigningKey().id, "C")
        d.links[c.id] = c
        d.payable[c.id] = 1000
        mine = SigningKey().id
        paid = lambda: [h for h, _ in c.sent if h.get("type") == "payment"]   # noqa: E731
        for r in (97, 103, 5, 10 ** 6):
            d._invoice(c, {"account": mine, "ref": lottery.relay_reference(r, "ab" * 8), "amount": 500})
        self.assertEqual(paid(), [], "the creditor picked a round far from now")
        d._invoice(c, {"account": mine, "ref": lottery.relay_reference(99, "ab" * 8), "amount": 500})
        d._invoice(c, {"account": mine, "ref": lottery.relay_reference(101, "cd" * 8), "amount": 100})
        self.assertEqual(len(paid()), 2)


class NameReservationCosts(unittest.TestCase):
    """Z3: a reservation binds the money of the reserving key for its fee window (no cap, capital in proportion)."""

    def test_one_fee_of_money_holds_one_reservation_not_many(self):
        from mesh import nameprice
        from tests.test_names_confirm import WAGE, World
        fee = nameprice.of_wage(WAGE, "alphabravo")   # exactly the fee of a 6+ letter name: 100,000 s of the 1-BYTE-a-day test wage (task b07f)
        w = World(money=fee)
        cs = [w.store() for _ in w.conf]
        mallory = SigningKey()
        got = []
        for name in ("alphabravo", "charliedelta", "echofoxtrot"):
            r = w.paid_claim(mallory, name, cs)
            got.append(w.certify(cs, r) is not None)
        self.assertEqual(got, [True, False, False], "the second and third reservation of the same unpaid money get no vote")
        w2 = World(money=2 * fee)                # money for two fees: two reservations
        cs2 = [w2.store() for _ in w2.conf]
        self.assertTrue(w2.certify(cs2, w2.paid_claim(mallory, "alphabravo", cs2)))
        self.assertTrue(w2.certify(cs2, w2.paid_claim(mallory, "charliedelta", cs2)))
        self.assertIsNone(w2.certify(cs2, w2.paid_claim(mallory, "echofoxtrot", cs2)))

    def test_an_honest_reservation_and_its_fee_still_go_through(self):
        from mesh import nameprice
        from tests.test_names_confirm import WAGE, World
        w = World(money=nameprice.of_wage(WAGE, "alphabravo"))
        cs = [w.store() for _ in w.conf]
        alice = SigningKey()
        r = w.paid_claim(alice, "alphabravo", cs)
        b = w.certify(cs, r)
        self.assertIsNotNone(w.fee(alice, r, b, cs))


if __name__ == "__main__":
    unittest.main()
