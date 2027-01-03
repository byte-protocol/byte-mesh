"""A version mix must not leave a node with a «double claim» (task 7f64, owner 1.1.2027 01:40: «that must never happen again»).

Phone B (0.182) stood beside computers on 0.183 (the rule fix «a late round certificate still mints»): its list fell behind,
the stake statements of two other stakers waited there for money its list did not hold (the app: «2 other stakers claim …
this device cannot verify»), and no round certified there. Now the node resyncs itself from the network when it sees the
money of FOREIGN_STAKERS_MIN stakers missing, no certificate of its own for ISLAND_ACK_STUCK rounds and a linked neighbour
with a newer node (node.island_by_foreign, the third trigger of node._resync_check), bounded by RESYNC_MIX_MIN_S and never
at boot. The status names the newer neighbours (node.behind_neighbours) so the app can say «update this device».

python -I -X utf8 -m unittest discover -s tests -t . -p test_versionmix_7f64.py
"""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod, update  # noqa: E402

MINE = update.version_code(update.APP_VERSION_NAME)


class L:
    def __init__(self, name, app, open_=True):
        self.peer, self.version, self.open, self.id = {"name": name}, {"app": app}, open_, name


class Ledger:
    def __init__(self, accounts):
        self.lock = threading.RLock()
        self.accounts = accounts

    def parked_foreign(self):
        return {"accounts": self.accounts, "amount_text": "1000"}


class Rounds:
    on = True

    def __init__(self, now, certs, open_):
        self._now, self.certs, self.open = now, certs, open_

    def now(self):
        return self._now

    def minority_view(self):
        return None


class Fake:
    """Only what island_by_foreign / _resync_check touch."""
    cfg = {}

    def __init__(self, links, ledger, rounds, last_resync=0.0):
        self.links = {l.id: l for l in links}
        self.ledger, self.rounds, self._last = ledger, rounds, last_resync
        self.resynced = []
        self.__dict__["_resync_first_tick"] = time.time() - nodemod.RESYNC_BOOT_S - 1

    def resync_state(self):
        return {"last": {"t": self._last} if self._last else None}

    def island_by_acks(self):
        return None

    def resync(self, why):
        self.resynced.append(why)
        return {"ok": True, "why": why}

    behind_neighbours = nodemod.Node.behind_neighbours
    island_by_foreign = nodemod.Node.island_by_foreign
    _resync_check = nodemod.Node._resync_check


def mixed(accounts=2, stuck_rounds=3, newer=True, last_resync=0.0):
    links = [L("A", MINE + 1 if newer else MINE), L("B", MINE)]
    certs = {5: "c"}   # the last certificate here: round 5; now = 5 + stuck_rounds + 1 -> `stuck_rounds` rounds without one
    return Fake(links, Ledger(accounts), Rounds(5 + stuck_rounds + 1, certs, [6, 7, 8]), last_resync)


class Behind(unittest.TestCase):
    def test_newer_neighbours_are_named_newest_first(self):
        n = Fake([L("A", MINE + 2), L("B", MINE + 5), L("C", MINE), L("D", MINE + 9, open_=False), L("E", MINE - 1)], None, None)
        self.assertEqual(n.behind_neighbours(), [("B", MINE + 5), ("A", MINE + 2)])

    def test_nonsense_versions_do_not_count(self):
        a = L("A", MINE + 1)
        a.version = {"app": "x"}
        b = L("B", MINE + 1)
        b.version = None
        self.assertEqual(Fake([a, b], None, None).behind_neighbours(), [])


class VersionMix(unittest.TestCase):
    def test_the_case_of_phone_b_resyncs(self):
        n = mixed()
        mix = n.island_by_foreign()
        self.assertEqual((mix["accounts"], mix["stuck"], mix["behind"]), (2, 3, [("A", MINE + 1)]))
        n._resync_check()
        self.assertEqual(len(n.resynced), 1)
        self.assertIn("2 other staker(s) claim money my list does not hold", n.resynced[0])
        self.assertIn("a version mix", n.resynced[0])

    def test_no_newer_neighbour_no_resync(self):
        n = mixed(newer=False)
        self.assertIsNone(n.island_by_foreign())
        n._resync_check()
        self.assertEqual(n.resynced, [])

    def test_one_foreign_staker_is_not_enough(self):
        self.assertIsNone(mixed(accounts=1).island_by_foreign())

    def test_rounds_still_certifying_no_resync(self):
        self.assertIsNone(mixed(stuck_rounds=2).island_by_foreign())

    def test_bounded_by_its_own_shorter_cooldown(self):
        recent = mixed(last_resync=time.time() - nodemod.RESYNC_MIX_MIN_S + 60)
        self.assertIsNone(recent.island_by_foreign())
        recent._resync_check()
        self.assertEqual(recent.resynced, [])
        old = mixed(last_resync=time.time() - nodemod.RESYNC_MIX_MIN_S - 60)   # past the mix bound, still inside RESYNC_MIN_S (4 h)
        self.assertLess(nodemod.RESYNC_MIX_MIN_S, nodemod.RESYNC_MIN_S)
        old._resync_check()
        self.assertEqual(len(old.resynced), 1, "the first two triggers wait 4 h, the version-mix trigger one hour")

    def test_never_at_boot(self):
        n = mixed()
        n.__dict__["_resync_first_tick"] = time.time()
        n._resync_check()
        self.assertEqual(n.resynced, [])

    def test_ledger_without_the_method_is_no_crash(self):
        n = mixed()
        n.ledger = object()
        self.assertIsNone(n.island_by_foreign())


if __name__ == "__main__":
    unittest.main()
