"""«stake:live» (docs/NOTARY.md «A stake must stay alive», docs/REWARD.md §25, task 4616, owner 24.12.2026 21:51 «Ja»):
in a network whose genesis name carries the tag, a stake statement weighs in the committee and in the staker share only
while it is fresh (notary.LIVE_EPOCHS = 36 epochs); its holder renews it every notary.RENEW_EPOCHS (12). A network
without the tag weighs every statement for ever, exactly as before (generalprobe 7 and older must not change).

python -X utf8 -m unittest discover -s tests -p test_stake_live.py
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, notary  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

E = notary.EPOCH_S
LIVE, RENEW = notary.LIVE_EPOCHS, notary.RENEW_EPOCHS
T0 = 20_000 * E           # a fixed clock: epoch 20_000
B = UNITS_PER_BYTE


def setup(tag, stakes=(100 * B, 100 * B)):
    """Stakers with the given stakes (statements in epoch e0 = 20_000 - 1), a payer, a recipient; one shared clock."""
    clk = [T0 + 5]
    payer, rcpt = SigningKey(), SigningKey()
    keys = [SigningKey() for _ in stakes]
    g = create_genesis("live-test | units:8" + (" | " + tag if tag else ""), [[payer.id, 1000 * B]] + [[k.id, s] for k, s in zip(keys, stakes)])
    L = {}
    for k in [payer, rcpt] + keys:
        led = Ledger(g, k)
        led.clock = lambda: clk[0]
        L[k.id] = led
    sts = []
    for k, s in zip(keys, stakes):
        clk[0] = T0 - E + 5
        sts.append(L[k.id].stake(s))
        clk[0] = T0 + 5
    for led in L.values():
        for s in sts:
            led.take_stake(s)
    return g, clk, payer, rcpt, keys, L


def certify(q, voters, L, com):
    votes = [L[k.id].vote_for(q, k) for k in voters]
    return notary.make_cert(q, "receipt", votes, com)


class StakeLive(unittest.TestCase):
    def test_without_the_tag_a_statement_weighs_for_ever(self):
        g, clk, payer, rcpt, keys, L = setup("")
        led = L[keys[0].id]
        self.assertIsNone(led.live_epochs())
        self.assertFalse(led.stake_state()["live"]["on"])
        clk[0] = T0 + 1000 * E + 5   # a thousand epochs later, nobody renewed anything
        self.assertEqual(set(led.committee().weights), {k.id for k in keys})
        self.assertEqual(set(led.reward_stakes()), {k.id for k in keys})
        self.assertFalse(led.renew_due())
        self.assertFalse(led.stake_state()["live"]["weight_paused"])

    def test_with_the_tag_the_weight_ends_after_live_epochs_and_a_renewal_brings_it_back(self):
        g, clk, payer, rcpt, keys, L = setup(fairnet.LIVE)
        led = L[keys[0].id]
        e0 = notary.epoch_of(T0 - E + 5)   # the epoch of the statements
        self.assertEqual(led.live_epochs(), LIVE)
        for e in (e0 + 1, e0 + RENEW, e0 + LIVE):
            self.assertIn(keys[0].id, led.committee(e).weights, e)
            self.assertIn(keys[0].id, led.reward_stakes(e), e)
        self.assertNotIn(keys[0].id, led.committee(e0 + LIVE + 1).weights)
        self.assertNotIn(keys[0].id, led.reward_stakes(e0 + LIVE + 1))
        # due for renewal after RENEW epochs, not before
        clk[0] = (e0 + RENEW - 1) * E + 5
        self.assertFalse(led.renew_due())
        clk[0] = (e0 + RENEW) * E + 5
        self.assertTrue(led.renew_due())
        self.assertEqual(led.stake_age(), RENEW)
        # stale: the status says so, locked money is still locked
        clk[0] = (e0 + LIVE + 1) * E + 5
        st = led.stake_state()
        self.assertTrue(st["live"]["on"] and st["live"]["weight_paused"])
        self.assertEqual(st["live"]["epochs"], LIVE)
        self.assertEqual(st["live"]["last"], e0)
        self.assertFalse(st["in_committee"])
        self.assertEqual(led.locked(), 100 * B)
        # the renewal: same lots, newer t; counts again from the next epoch on, everywhere
        s = led.renew_stake()
        self.assertEqual(s["amount"], 100 * B)
        for other in L.values():
            if other is not led:
                self.assertTrue(other.take_stake(s), "an ordinary statement for everybody else")
        now = led.now_epoch()
        self.assertNotIn(keys[0].id, led.committee(now).weights, "this epoch: statements of earlier epochs only")
        self.assertIn(keys[0].id, led.committee(now + 1).weights)
        self.assertIn(keys[0].id, L[payer.id].committee(now + 1).weights)
        self.assertFalse(led.renew_due())
        self.assertFalse(led.stake_state()["live"]["weight_paused"], "fresh again: the statement is of this epoch")
        self.assertEqual(led.locked(), 100 * B)

    def test_renewal_is_an_ordinary_statement_with_the_same_lots(self):
        g, clk, payer, rcpt, keys, L = setup(fairnet.LIVE)
        led = L[keys[0].id]
        before = led.stakes[keys[0].id][-1]
        clk[0] = T0 + RENEW * E + 5
        s = led.renew_stake()
        self.assertGreater(s["t"], before["t"])
        self.assertEqual([(x["id"], x["amount"], x["t"], x["until"]) for x in notary.lots_of(s)],
                         [(x["id"], x["amount"], x["t"], x["until"]) for x in notary.lots_of(before)])
        self.assertTrue(notary.check_stake(s, g["network"]) and notary.lots_follow(before, s))
        self.assertTrue(L[rcpt.id].take_stake(s))
        self.assertFalse(L[rcpt.id].take_stake(s), "once")
        # twice in the same second: the time still moves (max rule of _stake_statement), the second one is taken too
        s2 = led.renew_stake()
        self.assertEqual(s2["t"], s["t"] + 1)
        self.assertTrue(L[rcpt.id].take_stake(s2))
        # a slashed account cannot renew, an account without a stake neither
        with self.assertRaises(Rejected):
            L[payer.id].renew_stake()

    def test_big_staker_gone_the_small_one_certifies_alone(self):
        """87 % and 13 %: while both are fresh the small one cannot certify anything; LIVE epochs after the big one went
        quiet it is alone in the committee (the small one renewed itself every RENEW epochs) and certifies a payment."""
        g, clk, payer, rcpt, keys, L = setup(fairnet.LIVE, stakes=(87 * B, 13 * B))
        big, small = keys
        e0 = notary.epoch_of(T0 - E + 5)
        q = L[payer.id].pay(rcpt.id, 10 * B)
        com = L[rcpt.id].committee()
        self.assertEqual(com.total, 100 * B)
        self.assertIsNone(certify(q, [small], L, com), "13 % alone: no certificate while the big one weighs")
        # the small one renews on time, the big one never again
        for n in range(1, 4):
            clk[0] = (e0 + n * RENEW) * E + 5
            self.assertTrue(L[small.id].renew_due())
            s = L[small.id].renew_stake()
            for led in L.values():
                led.take_stake(s)
        clk[0] = (e0 + LIVE + 1) * E + 5
        com = L[rcpt.id].committee()
        self.assertEqual(set(com.weights), {small.id})
        self.assertEqual(com.total, 13 * B)
        self.assertEqual(com.threshold, 13 * B * 2 // 3 + 1)
        self.assertEqual(L[rcpt.id].reward_stakes(), {small.id: 13 * B})
        q2 = L[payer.id].pay(rcpt.id, 20 * B)
        cert = certify(q2, [small], L, com)
        self.assertIsNotNone(cert, "the remaining staker certifies alone")
        self.assertTrue(notary.check_cert(cert, com))
        L[rcpt.id].accept(q2, online=False, cert=cert)
        self.assertEqual(L[rcpt.id].receipt_state(q2), "secure")
        # the big one comes back: one renewal, and it weighs again from the next epoch on
        s = L[big.id].renew_stake()
        for led in L.values():
            led.take_stake(s)
        self.assertEqual(set(L[rcpt.id].committee(L[rcpt.id].now_epoch() + 1).weights), {big.id, small.id})

    def test_node_tick_renews_in_the_first_half_of_an_epoch_and_at_once_when_stale(self):
        """Node._stake_live_tick on a stand-in: due + first half of the epoch = renewed and spread; second half = waits;
        about to go stale = at once; a stale one says so once in the History."""
        from mesh.node import Node

        class Link:
            def __init__(self):
                self.sent = []

            def send(self, m):
                self.sent.append(m)

        class Stub:
            def __init__(self, led):
                self.ledger, self.links, self.events, self.saved = led, {"a": Link()}, [], 0

            def save_ledger_soon(self):
                self.saved += 1

            def event(self, type_, text, **kw):
                self.events.append((type_, text))

        g, clk, payer, rcpt, keys, L = setup(fairnet.LIVE)
        led = L[keys[0].id]
        e0 = notary.epoch_of(T0 - E + 5)
        n = Stub(led)
        tick = lambda: Node._stake_live_tick(n)   # noqa: E731
        n._stake_live_t = 0.0
        clk[0] = (e0 + RENEW - 1) * E + 5
        tick()
        self.assertEqual(n.saved, 0, "not due yet")
        n._stake_live_t = 0.0
        clk[0] = (e0 + RENEW) * E + E * 3 // 4   # due, but second half of the epoch: wait for the next
        tick()
        self.assertEqual(n.saved, 0)
        n._stake_live_t = 0.0
        clk[0] = (e0 + RENEW + 1) * E + 5
        tick()
        self.assertEqual(n.saved, 1)
        self.assertEqual(n.links["a"].sent[-1]["type"], "stake")
        self.assertEqual(n.events, [], "the usual renewal is quiet")
        self.assertFalse(led.renew_due())
        # away for a long time: stale, second half of the epoch, renewed at once and said once
        n._stake_live_t = 0.0
        clk[0] = (e0 + RENEW + 1 + LIVE + 3) * E + E * 3 // 4
        self.assertTrue(led.stake_state()["live"]["weight_paused"])
        tick()
        self.assertEqual(n.saved, 2)
        self.assertEqual(len(n.events), 1)
        self.assertIn("did not count", n.events[0][1])
        self.assertIn(keys[0].id, led.committee(led.now_epoch() + 1).weights)

    def test_genesis_name_carries_the_rule(self):
        g = fairnet.make("x")
        self.assertTrue(g["name"].endswith(" | lot:place | seed:chip | stake:live | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node"))   # «| commit:node» follows since 0.132 (task 3812)
        self.assertTrue(fairnet.stake_live(g))
        fairnet.check(g)
        plain = fairnet.make("x", stake=None)
        self.assertFalse(fairnet.stake_live(plain))
        self.assertNotIn("stake:live", plain["name"])
        self.assertNotEqual(g["network"], plain["network"])
        with self.assertRaises(Rejected):   # the tag cannot be added to a block made without it (the name is in the id)
            fairnet.check(dict(plain, name=plain["name"] + " | stake:live"))
        self.assertTrue(fairnet.stake_live(fairnet.load(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mesh", "mainnet_genesis.json"))),
                        "the bundled block of 0.128 (Vor-Start-Netz 8, task fed9) carries every main-network rule; generalprobe 7 (0.100-0.127) kept its rules without stake:live")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "g.json")
            self.assertEqual(fairnet._main(["new", "Headline", "--out", out]), 0)
            self.assertTrue(fairnet.stake_live(fairnet.load(out)))
            self.assertEqual(fairnet._main(["new", "Headline", "--out", out, "--stake", "forever"]), 0)
            self.assertFalse(fairnet.stake_live(fairnet.load(out)))
            self.assertEqual(fairnet._main(["new", "Headline", "--out", out, "--stake", "maybe"]), 2)
        # a ledger of such a block applies the rule, one of the plain block does not
        k = SigningKey()
        self.assertEqual(Ledger(g, k).live_epochs(), LIVE)
        self.assertIsNone(Ledger(plain, k).live_epochs())


if __name__ == "__main__":
    unittest.main()
