"""Day 0 of the name price (owner 1.1.2027 15:49/15:50, task b07f): while the rule receipts of the reference day name
nobody, the EXPECTED wage of one verified relay place stands in, the relay pot of a day divided by the number of verified
relay places the network has, instead of the whole pot (denominator one, the rule until 1.1.2027: at the start of a network
a six-letter name cost 2.2 ZB, the whole relay reward of a day, until the first settled day).

Node._relay_places is the denominator: the distinct accounts the rule paid in the LAST settled round with receipts before
the reference round (the same receipts on every node); before the first settled round the chip places this node saw
revealing in the beacon (rounds.remembered_places), its own place included; nothing known = 0 (the price divides by one).

python -X utf8 -m unittest tests.test_names_day0
"""
import os
import sys
import threading
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names, reward  # noqa: E402
from mesh.node import Node  # noqa: E402


def fake_node(rule_day=None, places=None, own_place=True, rounds_on=True, ledger=True):
    """A node with only what _relay_places reads: ledger.lock + ledger.rule_day, rounds.on / remembered_places / place_of,
    account.id."""
    led = types.SimpleNamespace(lock=threading.RLock(), rule_day=dict(rule_day or {})) if ledger else None
    places = dict(places or {})

    def remembered(r):
        return dict(places)

    def place_of(a):
        return places.get(a) or ("T:own" if own_place and a == "me" else None)
    rd = types.SimpleNamespace(on=rounds_on, remembered_places=remembered, place_of=place_of)
    return types.SimpleNamespace(ledger=led, rounds=rd, account=types.SimpleNamespace(id="me"))


class RelayPlaces(unittest.TestCase):
    def places(self, n, r_now):
        return Node._relay_places(n, r_now)

    def test_before_the_first_settled_round_the_places_seen_in_the_beacon_count(self):
        n = fake_node(places={"a": "L:1", "b": "L:2", "c": "L:3"})
        self.assertEqual(self.places(n, 0), 4, "three places seen revealing plus the own place")
        self.assertEqual(self.places(n, 2), 4)
        n = fake_node(places={"a": "L:1", "me": "T:own"})
        self.assertEqual(self.places(n, 1), 2, "the own place is counted once")
        n = fake_node(places={}, own_place=False)
        self.assertEqual(self.places(n, 1), 0, "nothing known: the caller divides by one")
        n = fake_node(places={"a": "L:1"}, rounds_on=False)
        self.assertEqual(self.places(n, 1), 0, "no rounds in this network: no expected wage either")

    def test_after_the_first_settled_round_the_receipts_of_the_last_paid_round_count(self):
        day = {0: {"a": 10, "b": 10}, 1: {"a": 10, "b": 10, "c": 10}, 2: {"a": 10, "b": 10, "c": 10, "d": 10}}
        n = fake_node(rule_day=day, places={"x": "L:9"} | {f"p{i}": f"L:{i}" for i in range(20)})
        self.assertEqual(self.places(n, 3), 2, "round 0 is the last settled round at r_now 3 (SETTLED_BACK): two accounts paid")
        self.assertEqual(self.places(n, 4), 3)
        self.assertEqual(self.places(n, 5), 4)
        self.assertEqual(self.places(n, 500), 4, "a day the network stood still: the last paid round before it, not the beacon")
        n = fake_node(rule_day={7: {}}, places={"a": "L:1"})
        self.assertEqual(self.places(n, 10), 2, "a round with an empty table is no paid round: back to the beacon")

    def test_the_node_price_on_day_0_is_the_pot_shared_among_the_places(self):
        """The whole chain: Names.price_at -> nameprice.price -> places_fn = Node._relay_places."""
        n = fake_node(places={"a": "L:1", "b": "L:2", "c": "L:3", "d": "L:4", "e": "L:5", "f": "L:6", "g": "L:7"})   # 7 + own = 8
        st = names.Names(None, lambda: "net", None, wage_fn=lambda r0, r1: (0, 0, 0), round_fn=lambda t: 0,
                         places_fn=lambda r: Node._relay_places(n, r))
        q = st.price_at("@owner", 0)
        pot = reward.pots(0)[0] * nameprice.DAY_ROUNDS
        self.assertEqual((q["known"], q["basis"], q["places"], q["wage"]), (False, "places", 8, pot // 8))
        self.assertEqual(q["price"], nameprice.of_wage(pot // 8, "owner"))
        self.assertEqual(q["price"], pot // 8 * 10 ** 5 // 86400, "100,000 s of what one of eight places is expected to earn")
        # the rule until 1.1.2027 (denominator one) asked eight times as much: nobody could pay it at the start
        old = nameprice.price("owner", 0)
        self.assertEqual(old["basis"], "pot")
        self.assertAlmostEqual(old["price"] / q["price"], 8, places=6)
        # the same store, the same receipts on another node -> the same price (the denominator comes from the same beacon)
        st2 = names.Names(None, lambda: "net", None, wage_fn=lambda r0, r1: (0, 0, 0), round_fn=lambda t: 0,
                          places_fn=lambda r: Node._relay_places(n, r))
        self.assertEqual(st2.price_at("@owner", 0)["price"], q["price"])
        # fee_due of a confirmed record uses the same path: the confirmers ask for exactly this price
        rec = {"op": "claim", "name": "@owner", "t": 0, "owner": "x"}
        self.assertEqual(st.fee_due(rec, {"cert": {"epoch": 0}}), q["price"])

    def test_with_receipts_the_measured_wage_wins_whatever_the_beacon_says(self):
        n = fake_node(rule_day={r: {"a": 1000, "b": 1000} for r in range(0, 20)}, places={f"p{i}": f"L:{i}" for i in range(50)})
        st = names.Names(None, lambda: "net", None, wage_fn=lambda r0, r1: Node._relay_wage(n, r0, r1), round_fn=lambda t: 12,
                         places_fn=lambda r: Node._relay_places(n, r))
        q = st.price_at("@owner", 12)
        self.assertEqual((q["known"], q["basis"], q["places"]), (True, "receipts", 2))
        self.assertEqual(q["wage"], 1000 * nameprice.DAY_ROUNDS, "one place: 1,000 units a round for a day")
        self.assertEqual(q["price"], nameprice.of_wage(1000 * nameprice.DAY_ROUNDS, "owner"))


if __name__ == "__main__":
    unittest.main()
