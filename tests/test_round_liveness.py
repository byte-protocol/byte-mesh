"""Task 9c9d (24.12.2026): the round certificate stood still again, this time behind FOUR rounds. The PC at round 234:
settled 232, certified up to 126, rounds 127-232 open (106); its log every quarter round «Round 129: no certificate yet,
1 of 2 places can verify my inputs (lap 97)»; the Phone A phone's log «Round 130: the proposer's inputs do not verify
here (a commitment not heard in time here), no prevote» and, for 194 laps, «Round 38: no certificate yet, 1 of 3
places» for rounds its own checkpoint had covered since the day before. Node._round_round took `sorted(open)[:4]`, the
four OLDEST open rounds: four rounds two places can never agree on (each misses a commitment the other heard in time;
with two places both must sign) blocked every round after them, the network minted nothing for 17 hours (no relay
reward, no stake part: «I don't think staking works»).

Fix (mesh/rounds.py): `to_ask` = the open rounds the node works on now, NEWEST FIRST, at most ASK_MAX, a round open
for STUCK_LAPS laps asked once per round; `drop_dead` = open rounds a checkpoint covers or whose messages are gone
leave `open` (one History line); `settle` never opens a round a checkpoint covers.

python -I -X utf8 -m unittest discover -s tests -p test_round_liveness.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import reward, rounds as roundsmod  # noqa: E402
from tests.test_audit_gaps import ROUND_S, genesis  # noqa: E402
from tests.test_round_island import place_nodes  # noqa: E402

NOW_ROUND = 234


def one_rounds():
    """One place node at round 234 with rounds 127-232 settled and open, a clock just after round 232 is due."""
    g = genesis()
    _nodes, _places, Rs = place_nodes(g, 1, s=232)
    R = Rs[0]
    R.now = lambda t=None: NOW_ROUND
    R.clock = lambda: R.due_at(232) + 10.0
    for s in range(127, 233):
        R.open[s] = {"round": s, "relays": [], "revealers": [], "seed": "00"}
    R.settled = 232
    return R


class ToAsk(unittest.TestCase):
    def test_newest_first_and_bounded(self):
        R = one_rounds()
        got = R.to_ask(t=R.clock())
        self.assertEqual([s for s, _ in got], [232, 231, 230, 229])   # never the four oldest (0.108: 127-130 for ever)
        self.assertEqual(len(got), roundsmod.ASK_MAX)

    def test_quarter_round_between_asks_fresh_rounds(self):
        R = one_rounds()
        t = R.clock()
        for s in R.open:
            R.asked[s] = t - R.round_s / 4 + 1   # asked just under a quarter round ago: nothing is due
        self.assertEqual(R.to_ask(t=t), [])
        R.asked[231] = t - R.round_s / 4 - 1
        self.assertEqual([s for s, _ in R.to_ask(t=t)], [231])

    def test_stuck_round_once_per_round(self):
        R = one_rounds()
        t = R.clock()
        self.assertGreaterEqual(R.lap(127), roundsmod.STUCK_LAPS)   # 105 laps behind: stuck
        self.assertLess(R.lap(232), roundsmod.STUCK_LAPS)
        for s in R.open:
            R.asked[s] = t - R.round_s / 2   # half a round ago: fresh rounds due again, stuck ones not yet
        self.assertEqual([s for s, _ in R.to_ask(t=t)], [232, 231, 230, 229])
        R.asked = {s: t - 1 for s in R.open}   # everything just asked
        R.asked[127] = t - R.round_s - 1       # the stuck round a whole round ago: its turn
        self.assertEqual([s for s, _ in R.to_ask(t=t)], [127])

    def test_my_slot_acts_at_once_and_once_per_slot(self):
        R = one_rounds()
        t = R.clock()
        R.my_slot = lambda s, t=None: "3.00ab" if s == 128 else None   # my proposer slot of round 128 has begun
        R.asked = {s: t - 1 for s in R.open}
        R.asked_slot[128] = "2.ff00"                                   # last asked in an earlier slot
        self.assertEqual(R.to_ask(t=t), [(128, "3.00ab")])
        R.asked_slot[128] = "3.00ab"                                   # asked in this slot already: the quarter-round rhythm
        self.assertEqual(R.to_ask(t=t), [])


class DropDead(unittest.TestCase):
    def test_rounds_a_checkpoint_covers_leave_open(self):
        R = one_rounds()
        led = R.k.ledger
        for s in (37, 38, 40):
            R.open[s] = {"round": s}
            R.asked[s] = 1.0
            R.asked_slot[s] = "0.aa"
        led.base[reward.RULE_ACCOUNT] = [0, 0, 127 << reward.COUNTER_SHIFT]   # rounds up to 126 are inside the checkpoint
        self.assertEqual(led.rule_pruned_round(), 126)
        self.assertEqual(R.drop_dead(), [37, 38, 40])
        self.assertEqual(min(R.open), 127)
        self.assertEqual(len(R.open), 106)
        self.assertNotIn(37, R.asked)
        self.assertNotIn(37, R.asked_slot)
        ev = [e for e in R.k.events if e[0] == "round" and e[2].get("how") == "dead"]
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0][2]["first"], ev[0][2]["round"], ev[0][2]["rounds"]), (37, 40, 3))
        self.assertIn("checkpoint", ev[0][1])
        self.assertEqual(R.drop_dead(), [])   # nothing twice

    def test_rounds_whose_messages_are_gone_leave_open(self):
        R = one_rounds()
        R.open = {5: {"round": 5}, 232: {"round": 232}}
        R.now = lambda t=None: 5 + roundsmod.KEEP_ROUNDS + 1
        self.assertEqual(R.drop_dead(), [5])
        self.assertEqual(sorted(R.open), [232])
        ev = [e for e in R.k.events if e[2].get("how") == "dead"]
        self.assertIn("messages are gone", ev[0][1])

    def test_settle_never_opens_a_covered_round(self):
        R = one_rounds()
        R.open.clear()
        R.settled = 100
        R.k.ledger.base[reward.RULE_ACCOUNT] = [0, 0, 127 << reward.COUNTER_SHIFT]
        self.assertEqual(R.settle(101), [])
        self.assertNotIn(101, R.open)
        self.assertEqual(R.settled, 101)

    def test_survives_a_reload(self):
        R = one_rounds()
        R.k.ledger.base[reward.RULE_ACCOUNT] = [0, 0, 127 << reward.COUNTER_SHIFT]
        R.open[40] = {"round": 40}
        R.save()
        R2 = roundsmod.Rounds(R.k)
        self.assertIn(40, R2.open)
        R2.now = lambda t=None: NOW_ROUND
        self.assertEqual(R2.drop_dead(), [40])


if __name__ == "__main__":
    unittest.main()
