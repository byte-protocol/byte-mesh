"""Several stakes side by side (owner 16.12.2026 12:16, task b17c; mesh/notary.py lots, mesh/balance.py stake/unstake/collect).

- lock twice -> two lots, weight and locked money = the sum, available shrinks by it;
- unlock ONE lot -> only that lot unlocks (21 days from that statement), the other keeps its weight from the next epoch;
- lock more while a lot is unlocking (before 0.67 this was refused: «it can be locked again after that»);
- after the 21 days the money is spendable by itself, «collect» drops the lot from the list;
- a statement that shortens a lot's date, changes its amount or drops a locked lot is refused by every other ledger;
- an old-style statement (one implicit lot) is still accepted and shown as one lot.

python -I -X utf8 -m unittest discover -s tests -p test_stake_lots.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

E = notary.EPOCH_S
T0 = 10_000 * E
B = UNITS_PER_BYTE


def two(money=1000 * B):
    clk = [T0 + 5]
    me, other = SigningKey(), SigningKey()
    g = create_genesis("lots-test | units:8", [[me.id, money], [other.id, money]])
    a, b = Ledger(g, me), Ledger(g, other)
    for L in (a, b):
        L.clock = lambda: clk[0]
    return clk, me, a, b


class Lots(unittest.TestCase):
    def test_two_lots_add_up(self):
        clk, me, a, b = two()
        s1 = a.stake(100 * B)
        s2 = a.stake(250 * B)
        self.assertEqual([x["amount"] for x in a.my_lots()], [100 * B, 250 * B])
        self.assertEqual(s2["amount"], 350 * B)
        self.assertEqual(a.locked(), 350 * B)
        self.assertEqual(a.available(), 650 * B)
        self.assertTrue(b.take_stake(s1) and b.take_stake(s2))
        clk[0] = T0 + E + 5
        self.assertEqual(b.committee().weights[me.id], 350 * B)
        st = a.stake_state()
        self.assertEqual((st["active"], st["unlocking"], st["free"], len(st["lots"])), (350 * B, 0, 0, 2))
        self.assertEqual(st["available"], 650 * B)
        # exact digits beside every stake number (task 909d, G1: a stake above 2^53 units reached the app as a float)
        self.assertEqual((st["locked_text"], st["amount_text"]), (str(350 * B), str(350 * B)))
        self.assertEqual([x["amount_text"] for x in st["lots"]], [str(100 * B), str(250 * B)])

    def test_unlock_one_lot_keeps_the_other(self):
        clk, me, a, b = two()
        s1 = a.stake(100 * B)
        s2 = a.stake(250 * B)
        lid = a.my_lots()[0]["id"]
        s3 = a.unstake(lid)
        for s in (s1, s2, s3):
            b.take_stake(s)
        lots = a.my_lots()
        self.assertEqual([x["state"] for x in lots], ["unlocking", "active"])
        self.assertEqual(lots[0]["until"], s3["t"] + notary.UNBOND_S)
        self.assertEqual(s3["amount"], 250 * B)           # the weight of what stays locked
        self.assertIsNone(s3["until"])                     # a lot is still active
        self.assertEqual(a.locked(), 350 * B)              # the unlocking money is locked until its date
        clk[0] = T0 + E + 5
        self.assertEqual(b.committee().weights[me.id], 250 * B)
        # more while unlocking: allowed now (owner 16.12.2026)
        s4 = a.stake(50 * B)
        self.assertTrue(b.take_stake(s4))
        self.assertEqual(s4["amount"], 300 * B)
        self.assertEqual(len(a.my_lots()), 3)
        # unlock the rest, one by one
        for x in a.my_lots():
            if x["state"] == "active":
                b.take_stake(a.unstake(x["id"]))
        last = a.stakes[me.id][-1]
        self.assertEqual(last["amount"], 0)
        self.assertEqual(last["until"], max(x["until"] for x in notary.lots_of(last)))   # no weight: like an old unlock
        clk[0] = T0 + 2 * E + 5
        self.assertNotIn(me.id, b.committee().weights)
        self.assertNotIn(me.id, b.reward_stakes())

    def test_after_21_days_free_then_collect(self):
        clk, me, a, b = two()
        a.stake(100 * B)
        a.stake(200 * B)
        lid = a.my_lots()[0]["id"]
        s = a.unstake(lid)
        b.take_stake(a.stakes[me.id][0]); b.take_stake(a.stakes[me.id][1]); b.take_stake(s)
        clk[0] = s["t"] + notary.UNBOND_S - 1
        self.assertEqual(a.locked(), 300 * B)
        with self.assertRaises(Rejected):
            a.collect_stake()
        clk[0] = s["t"] + notary.UNBOND_S + 1
        self.assertEqual(a.locked(), 200 * B)             # free by itself
        self.assertEqual(a.available(), 800 * B)
        self.assertEqual(a.my_lots()[0]["state"], "free")
        c = a.collect_stake()
        self.assertTrue(b.take_stake(c))
        self.assertEqual([x["amount"] for x in a.my_lots()], [200 * B])
        self.assertEqual(c["amount"], 200 * B)
        self.assertEqual(b.locked(me.id), 200 * B)

    def test_other_ledgers_refuse_a_shortened_or_changed_lot(self):
        clk, me, a, b = two()
        s1 = a.stake(100 * B)
        s2 = a.stake(200 * B)
        b.take_stake(s1); b.take_stake(s2)
        lots = notary.lots_of(s2)
        t = s2["t"] + 1
        # shortened date
        bad = [dict(lots[0], until=t + 60), dict(lots[1])]
        self.assertFalse(b.take_stake(notary.sign_lots(me, a.network, t, bad)))
        # unlock, then try to make it active again
        s3 = a.unstake(lots[0]["id"])
        self.assertTrue(b.take_stake(s3))
        back = [dict(x, until=None) for x in notary.lots_of(s3)]
        self.assertFalse(b.take_stake(notary.sign_lots(me, a.network, s3["t"] + 1, back)))
        # changed amount
        more = [dict(x, amount=x["amount"] * 2) for x in notary.lots_of(s3)]
        self.assertFalse(b.take_stake(notary.sign_lots(me, a.network, s3["t"] + 2, more)))
        # a locked lot simply dropped
        self.assertFalse(b.take_stake(notary.sign_lots(me, a.network, s3["t"] + 3, notary.lots_of(s3)[:1])))
        # the honest next statement passes
        self.assertTrue(b.take_stake(a.stake(10 * B)))

    def test_old_style_statement_is_one_lot(self):
        clk, me, a, b = two()
        s = notary.sign_stake(me, a.network, 100 * B, int(clk[0]))
        self.assertTrue(notary.check_stake(s, a.network))
        self.assertTrue(b.take_stake(s))
        self.assertEqual(notary.lots_of(s), [{"id": notary.LOT_LEGACY, "amount": 100 * B, "t": int(clk[0]), "until": None}])
        self.assertEqual(b.locked(me.id), 100 * B)
        u = notary.sign_stake(me, a.network, 100 * B, int(clk[0]) + 1, until=int(clk[0]) + 1 + notary.UNBOND_S)
        self.assertTrue(b.take_stake(u))
        self.assertEqual(notary.lots_of(u)[0]["until"], int(clk[0]) + 1 + notary.UNBOND_S)

    def test_balance_check_counts_every_lot(self):
        clk, me, a, b = two(money=100 * B)
        a.stake(60 * B)
        with self.assertRaises(Rejected):
            a.stake(50 * B)
        a.stake(40 * B)
        self.assertEqual(a.available(), 0)
        self.assertEqual(a.locked(), 100 * B)


if __name__ == "__main__":
    unittest.main()
