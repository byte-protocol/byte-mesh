"""31.12.2026 (task a256, 0.157): the staking card said «100 % of all stakes» on two phones that stood on their own
islands (their committee held only their own stake while the network's stakers waited in stake_wait for money the phones'
lists never carried), «0 %» on the laptop whose 65 million BYTE against 4.37 ZB are a share of 1.5e-14, and the PC read
«Offline payments · not confirmed yet» while it was online (three relay receipts of a device whose history is missing).
The node now names its stake view: how many stakers it counts, how many other accounts claim a stake it cannot verify
and what they claim, whether it stands alone with its own stake (alone), a share that is never 0 for a weight above 0,
and the neighbours' answer (stake_ack) to a statement they park (not_counted_by), plus a note on every waiting payment.
python -I -X utf8 -m unittest discover -s tests -p test_stake_view_a256.py
"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import node as nodemod  # noqa: E402
from mesh.balance import Ledger  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.units import UNITS_PER_BYTE as B  # noqa: E402
from tests.test_notary import E, T0, setup  # noqa: E402


class StakeViewOfOneDevice(unittest.TestCase):
    def test_a_lone_staker_with_parked_strangers_is_an_island(self):
        """A device whose committee holds only itself while other accounts' statements wait for money it does not list."""
        g, clk, payer, b, c, keys, ledgers = setup(n=1, stake=100 * B)
        me = ledgers[keys[0].id]
        st = me.stake_state()
        self.assertEqual(st["stakers_seen"], 1)
        self.assertEqual(st["parked_foreign"], {"accounts": 0, "amount_text": "0"})
        self.assertFalse(st["alone"], "one staker and nobody else claiming one is a small network, not an island")
        # two strangers with money this device never saw (a fork's genesis) stake on their own ledgers; their statements
        # reach this device, which parks them: valid, but the money is not in its list (take_stake -> _park_stake)
        strangers = [SigningKey(), SigningKey()]
        g2 = create_genesis("notary-test | units:8", [[k.id, 1000 * B] for k in strangers])
        for k in strangers:
            L = Ledger(g2, k)
            L.clock = lambda: clk[0]
            s = L.stake(700 * B)
            me._park_stake(k.id, s)
        st = me.stake_state()
        self.assertEqual(st["parked_foreign"]["accounts"], 2)
        self.assertEqual(st["parked_foreign"]["amount_text"], str(1400 * B))
        self.assertTrue(st["alone"])
        self.assertEqual(st["share"], 1.0)

    def test_a_tiny_share_is_never_rounded_to_zero(self):
        g, clk, payer, b, c, keys, ledgers = setup(n=2, stake=100 * B)
        big = ledgers[keys[0].id]
        # the second staker's 1 BYTE against 10^12 BYTE: a share of 1e-12, rounded to four places that was 0.0
        small = SigningKey()
        g2 = create_genesis("notary-test | units:8", [[keys[0].id, 10 ** 12 * B], [small.id, B]])
        L0, L1 = Ledger(g2, keys[0]), Ledger(g2, small)
        for L in (L0, L1):
            L.clock = lambda: clk[0]
        clk[0] = T0 - E + 5
        s0, s1 = L0.stake(10 ** 12 * B), L1.stake(B)
        clk[0] = T0 + 5
        for L in (L0, L1):
            L.take_stake(s0)
            L.take_stake(s1)
        self.assertEqual(L0.stake_state()["stakers_seen"], 2)
        self.assertGreater(L1.stake_state()["share"], 0.0)
        self.assertLess(L1.stake_state()["share"], 0.0001)
        self.assertAlmostEqual(L0.stake_state()["share"], 1.0, places=3)
        self.assertFalse(L1.stake_state()["alone"])
        del big

    def test_a_waiting_payment_says_what_it_waits_for(self):
        g, clk, payer, b, c, keys, ledgers = setup(n=1)
        L = ledgers[b.id]
        q = {"from": payer.id, "to": b.id, "amount": 1, "n": 1}
        self.assertEqual(L._waiting_note(q), "waiting for the confirmers' certificate")
        L.bound.add(payer.id) if isinstance(L.bound, set) else L.bound.__setitem__(payer.id, {})
        L.complete = lambda qq: False
        self.assertIn("payment history is missing", L._waiting_note(q))
        for x in L.pending_in():
            self.assertIn("note", x)


class StakeAck(unittest.TestCase):
    """The neighbour's answer: Node._stake_ack_msg on a minimal node object."""

    def node_with(self, ledger, account):
        n = types.SimpleNamespace(ledger=ledger, account=account, stake_parked_by={}, _stake_ack_said=set(), links={}, events=[])
        n.event = lambda kind, text, **kw: n.events.append((kind, text))
        return n

    def test_parked_then_taken(self):
        g, clk, payer, b, c, keys, ledgers = setup(n=1, stake=100 * B)
        me = keys[0]
        L = ledgers[me.id]
        cur = L.stakes[me.id][-1]["t"]
        n = self.node_with(L, me)
        link = types.SimpleNamespace(id="peer1", peer={"name": "BYTE-MothF5"})
        n.links[link.id] = link
        nodemod.Node._stake_ack_msg(n, link, {"parked": [[me.id, cur]], "taken": []})
        self.assertIn("peer1", n.stake_parked_by)
        self.assertEqual(n.stake_parked_by["peer1"][0], "BYTE-MothF5")
        self.assertEqual(len(n.events), 1)
        self.assertIn("does not count your stake", n.events[0][1])
        nodemod.Node._stake_ack_msg(n, link, {"parked": [[me.id, cur]], "taken": []})
        self.assertEqual(len(n.events), 1, "said once per link")
        # an older statement of mine parked: not the current one, nothing changes
        nodemod.Node._stake_ack_msg(n, link, {"parked": [[me.id, cur - 1]], "taken": [[me.id, cur]]})
        self.assertNotIn("peer1", n.stake_parked_by)
        self.assertIn("counts your stake now", n.events[-1][1])

    def test_strangers_in_the_answer_are_ignored(self):
        g, clk, payer, b, c, keys, ledgers = setup(n=1, stake=100 * B)
        me = keys[0]
        n = self.node_with(ledgers[me.id], me)
        link = types.SimpleNamespace(id="peer2", peer={"name": "BYTE-Clove01"})
        nodemod.Node._stake_ack_msg(n, link, {"parked": [[payer.id, 5], "junk", [1, 2, 3]], "taken": None})
        self.assertEqual(n.stake_parked_by, {})
        self.assertEqual(n.events, [])

    def test_confirmers_state_names_live_links_only(self):
        g, clk, payer, b, c, keys, ledgers = setup(n=1, stake=100 * B)
        me = keys[0]
        n = self.node_with(ledgers[me.id], me)
        n.stake_parked_by = {"gone": ("BYTE-Old", 0.0), "live": ("BYTE-MothF5", 0.0)}
        n.links = {"live": types.SimpleNamespace(id="live", peer={"name": "BYTE-MothF5"})}
        n.name_of = lambda k: n.links[k].peer["name"]
        st = nodemod.Node.confirmers_state(n)
        self.assertEqual(st["not_counted_by"], ["BYTE-MothF5"])
        self.assertEqual(st["neighbours"], 1)
        self.assertEqual(list(n.stake_parked_by), ["live"])


if __name__ == "__main__":
    unittest.main()
