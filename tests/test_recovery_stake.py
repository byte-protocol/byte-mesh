"""Recovery with the 12 words of a STAKED account (release checklist R25 and R26, run 16 of the release watch).

tests/test_recovery_words.py brings balance and name back on a fresh device. This test takes the same path for an
account that holds a stake: two lots, one of them unlocking, a payment made with the free rest. The device is lost; the
fresh node starts from the words, holds nothing but the genesis, and hears from one neighbour exactly what a real node
sends over a new link (mesh/node.py `_on_link`): the stake records first, then the pages of the list. Then:

- the stake records arrive BEFORE the money (the real order): a statement whose money is not here yet is parked
  (`stake_wait`) and taken when the list covers it (`retry_stakes`, as the node calls it when the list grows);
- after the sync the fresh device locks what every other node locks for this account, shows the same available
  balance and the same lots (active / unlocking), and derives the same committee as the neighbour;
- the unbonding clock of the unlocking lot starts again at the first sight on the fresh device (security audit 6373,
  C4: a back-dated unlock must not free a double voter's stake early; the fresh device cannot know when the unlock was
  really made): the lot is free there at most UNBOND_S after the recovery, never earlier than on the neighbour; a
  restart of the fresh device from its saved state keeps that date (unlock_seen); collecting, renewing and paying the
  freed money work from the fresh device and are taken by the neighbour;
- a statement that reaches the fresh device inside a checkpoint body dates from that checkpoint's epoch: an unlock the
  network vouched for before the loss is free on the fresh device as early as everywhere else;
- the control: a fresh device that pays BEFORE the stake records arrived sees its staked money as available and signs a
  payment nobody covers: the neighbour refuses it (not a double spend, no block), the number is burned, and after the
  records arrive the next payment within the free rest is covered (the app must sync before the first payment after a
  restore: START-HERE.md).

python -I -X utf8 -m unittest discover -s tests -t . -p test_recovery_stake.py
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import keystore, notary, units, words  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, receipt_id  # noqa: E402
from mesh.crypto import Sealer, SigningKey  # noqa: E402

B = units.UNITS_PER_BYTE
DAY = 86400
T0 = 1_780_000_000   # May 2026: in the past of the real clock (the Ledger constructor replays the saved state with time.time)


def restore_on_fresh_device(folder: str, text: str, cfg: dict) -> SigningKey:
    """What mesh/words.restore does on a clean install (as tests/test_recovery_words.py)."""
    os.makedirs(folder)
    path = os.path.join(folder, "keys.json")
    account = SigningKey(words.account_seed(words.split(text)))
    keystore.write(path, {"node": SigningKey(), "x": Sealer(), "account": account}, keystore.choose_scheme(cfg), cfg)
    keys, _scheme = keystore.load_or_create(path, cfg)
    assert keys["account"].id == account.id
    return keys["account"]


def lots_by_state(ledger: Ledger) -> dict:
    return {x["id"]: (x["state"], x["amount"], x["free_at"]) for x in ledger.my_lots()}


class RecoveryOfAStakedAccount(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="byte-recovery-stake-")
        self.clock = [float(T0)]
        self.cfg = {"keys_at_rest": "plain"}
        self.text = " ".join(words.generate())
        self.A = SigningKey(words.account_seed(words.split(self.text)))
        self.P, self.C = SigningKey(), SigningKey()
        # A's money is mostly a payment, not genesis: so the stake of the fresh device is NOT covered before the pages
        self.g = create_genesis("recovery-stake-test | units:8", [[self.A.id, 30 * B], [self.P.id, 1000 * B]])
        self.LA, self.LP, self.LC = (self.node(k) for k in (self.A, self.P, self.C))
        q0 = self.LP.pay(self.A.id, 70 * B)
        self.LA.accept(q0, online=True)
        self.LC.absorb_list([q0])
        self.assertEqual(self.LA.available(), 100 * B)
        # life on the old device: two lots, the second unlocked a day later, then a payment with the free rest
        s1 = self.LA.stake(60 * B)
        s2 = self.LA.stake(20 * B)
        for s in (s1, s2):
            self.assertTrue(self.LP.take_stake(s), "the neighbour covers the stake: genesis and its own payment")
        self.lot1, self.lot2 = (x["id"] for x in notary.lots_of(s2))
        self.assertEqual((self.LA.locked(), self.LA.available()), (80 * B, 20 * B))
        self.clock[0] = T0 + DAY
        self.u = self.LA.unstake(self.lot2)
        self.assertTrue(self.LP.take_stake(self.u))
        self.until = self.u["t"] + notary.UNBOND_S          # the lot's own date: free on the old device and on P then
        self.q1 = self.LA.pay(self.C.id, 10 * B)
        self.LC.accept(self.q1, online=True)
        self.assertEqual(self.LP.absorb_list([self.q1]), {"new": 1, "conflicts": 0})
        self.assertEqual((self.LA.locked(), self.LA.available(), self.LA.counter), (80 * B, 10 * B, 1))
        self.assertEqual(self.LP.locked(self.A.id), 80 * B)
        # the device is lost three days later
        self.clock[0] = T0 + 4 * DAY
        self.loss = int(self.clock[0])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def node(self, k: SigningKey, state=None) -> Ledger:
        """A ledger on the test clock, also while the constructor replays a saved state (it reads time.time there: with
        the real clock a sight whose 21 days are over from the real clock's point of view is forgotten on purpose)."""
        with mock.patch.object(time, "time", lambda: self.clock[0]):
            L = Ledger(self.g, k, state, bindings={})
        L.clock = lambda: self.clock[0]
        return L

    def fresh_device(self) -> Ledger:
        account = restore_on_fresh_device(os.path.join(self.tmp, "fresh"), self.text, self.cfg)
        self.assertEqual(account.id, self.A.id)
        fresh = self.node(account)
        self.assertEqual((fresh.balance(), fresh.locked(), fresh.available()), (30 * B, 0, 30 * B), "a clean install: the genesis only")
        return fresh

    def certified_body(self, e: int) -> dict:
        """The body the confirmers of this network would have certified at epoch e: every account's incoming, outgoing
        and next number as the neighbour's list holds them (this test network has no confirmers, so checkpoint_body
        alone carries the genesis only), with the unlock statement as the staker's record."""
        body = self.LP.checkpoint_body(e)
        accs = set(self.LP.incoming) | set(self.LP.outgoing) | set(body["accounts"])
        nxt = {}
        for q in self.LP.redeemed.values():
            nxt[q["from"]] = max(nxt.get(q["from"], 0), q["counter"] + 1)
        body["accounts"] = {a: [self.LP.incoming.get(a, 0), self.LP.outgoing.get(a, 0), nxt.get(a, 0)] for a in accs}
        body["stakes"] = [self.u]
        return body

    def sync_like_a_link(self, fresh: Ledger) -> list:
        """What one neighbour sends over a new link (node._on_link): the stake records first, then the pages. Returns the
        stake statements the fresh node took (parked ones included, after the list covered them)."""
        took = []
        for s in sorted(self.LP.stake_records(), key=lambda x: x["t"]):
            if fresh.take_stake(s):
                took.append(s)
        for page in self.LP.pages(3):
            fresh.absorb_list(page)
        fresh.check_waiting(online=True)        # the online check of the heard receipts (no confirmers in this network)
        took.extend(fresh.retry_stakes())       # the node retries the parked statements when the list grows
        return took

    def test_1_stake_records_before_the_money_are_parked_then_taken_and_everything_matches_the_neighbour(self):
        fresh = self.fresh_device()
        recs = sorted(self.LP.stake_records(), key=lambda x: x["t"])
        self.assertEqual(len(recs), 3, "lock, lock, unlock")
        # the real order: the records come first, the list after. 80 BYTE of stake against 30 BYTE of genesis: parked
        for s in recs:
            self.assertFalse(fresh.take_stake(s), "not covered yet: parked, not dropped")
        self.assertEqual(sorted(k[1] for k in fresh.stake_wait), [s["t"] for s in recs], "all three wait (STAKE_WAIT_PER_ACCOUNT)")
        self.assertEqual(fresh.locked(), 0, "nothing is locked while the statements wait")
        for page in self.LP.pages(3):
            fresh.absorb_list(page)
        self.assertEqual(fresh.balance(), self.LA.balance(), "the listed balance is back")
        self.assertEqual(fresh.digest(), self.LA.digest(), "the same list as the old device")
        fresh.check_waiting(online=True)
        took = fresh.retry_stakes()
        self.assertEqual([s["sig"] for s in took], [s["sig"] for s in recs], "taken in their order once the list covers them")
        self.assertEqual(fresh.stake_wait, {}, "nothing left waiting")
        # the same money picture as everywhere else
        self.assertEqual(fresh.locked(), 80 * B)
        self.assertEqual(fresh.locked(), self.LP.locked(self.A.id))
        self.assertEqual(fresh.available(), 10 * B)
        self.assertEqual(fresh.available(), self.LP.available(self.A.id))
        self.assertEqual(fresh.available(), self.LA.available(), "the old device showed the same")
        self.assertEqual(fresh.stakes[self.A.id][-1]["sig"], self.u["sig"], "the newest statement is the unlock")
        lots = lots_by_state(fresh)
        self.assertEqual(lots[self.lot1], ("active", 60 * B, None))
        self.assertEqual(lots[self.lot2][:2], ("unlocking", 20 * B))
        # the unbonding clock on the fresh device: first sight = the recovery, never earlier than on the neighbour
        self.assertEqual(lots[self.lot2][2], self.loss + notary.UNBOND_S, "free UNBOND_S after the first sight here")
        self.assertEqual(lots_by_state(self.LA)[self.lot2][2], self.until, "the old device: the lot's own date")
        self.assertGreater(lots[self.lot2][2], self.until, "later than the holder's own date: the fresh device cannot know when it was signed")
        self.assertLessEqual(lots[self.lot2][2] - self.loss, notary.UNBOND_S, "but at most 21 days after the recovery")
        # the committee: the fresh device derives the same confirmers from the same records
        e = fresh.now_epoch() + 1
        self.assertEqual(fresh.committee(e).weights, self.LP.committee(e).weights)
        self.assertEqual(fresh.committee(e).weights.get(self.A.id), 60 * B, "the unlocking lot weighs nothing, the active one counts")
        self.assertEqual(fresh.reward_stakes(e), self.LP.reward_stakes(e))
        # the first payment after the recovery: the free rest only, the next free number
        q = fresh.pay(self.C.id, 10 * B)
        self.assertEqual(q["counter"], self.LA.counter, "continues where the old device stopped")
        self.assertEqual(self.LP.absorb_list([q]), {"new": 1, "conflicts": 0})
        self.LC.accept(q, online=True)
        self.assertEqual(fresh.available(), 0)
        with self.assertRaises(Rejected) as cm:
            fresh.pay(self.C.id, 1 * B)
        self.assertEqual(cm.exception.reason, "coverage", "the staked money is not spendable on the fresh device either")

    def test_2_unbonding_timeline_on_the_fresh_device_with_a_restart(self):
        fresh = self.fresh_device()
        self.sync_like_a_link(fresh)
        self.assertEqual(fresh.locked(), 80 * B)
        # a restart of the fresh device from its saved state: the first sight survives (unlock_seen)
        fresh2 = self.node(fresh.k, fresh.state())
        self.assertEqual(lots_by_state(fresh2), lots_by_state(fresh), "same lots, same dates after the restart")
        self.assertEqual(fresh2.unlock_seen[self.A.id][self.lot2][0], self.loss)
        # the lot's own date passes: free on the old device and on the neighbour, still locked on the fresh device
        self.clock[0] = self.until + 1
        self.assertEqual(self.LP.locked(self.A.id), 60 * B, "the neighbour saw the unlock when it was signed")
        self.assertEqual(self.LA.locked(), 60 * B, "the old device too (it signed it)")
        self.assertEqual(fresh2.locked(), 80 * B, "the fresh device: 21 days from ITS first sight")
        self.assertEqual(lots_by_state(fresh2)[self.lot2][0], "unlocking")
        with self.assertRaises(Rejected) as cm:
            fresh2.collect_stake()
        self.assertEqual(cm.exception.reason, "format")
        self.assertEqual(fresh2.available(), 10 * B, "the lot's money is not available before the local date")
        # 21 days after the recovery: free, collected, the statement travels, the money pays
        self.clock[0] = self.loss + notary.UNBOND_S + 1
        self.assertEqual(fresh2.locked(), 60 * B)
        self.assertEqual(lots_by_state(fresh2)[self.lot2][0], "free")
        self.assertEqual(fresh2.available(), 30 * B)
        c = fresh2.collect_stake()
        self.assertEqual([x["id"] for x in notary.lots_of(c)], [self.lot1], "the free lot is dropped, the active one stays")
        self.assertTrue(self.LP.take_stake(c), "the neighbour takes the collected statement")
        self.assertEqual((fresh2.locked(), self.LP.locked(self.A.id)), (60 * B, 60 * B))
        self.assertNotIn(self.A.id, fresh2.unlock_seen, "the sight is forgotten once the lot is free and dropped")
        q = fresh2.pay(self.C.id, 25 * B)
        self.assertEqual(q["counter"], 1, "the next free number after the old device's payment")
        self.assertEqual(self.LP.absorb_list([q]), {"new": 1, "conflicts": 0})
        self.LC.accept(q, online=True)
        self.assertFalse(self.LP.is_blocked(self.A.id))
        self.assertEqual(fresh2.available(), 5 * B)
        # renewing («stake:live» would ask for it every 2 h): the same lot signed again, taken everywhere
        r = fresh2.renew_stake()
        self.assertEqual(notary.lots_of(r), notary.lots_of(c))
        self.assertTrue(self.LP.take_stake(r))
        self.assertEqual(fresh2.stake_age(), 0)
        # unlocking the last lot from the fresh device: exactly 21 days here (the fresh device signed it itself)
        u = fresh2.unstake(self.lot1)
        self.assertTrue(self.LP.take_stake(u))
        self.assertEqual(lots_by_state(fresh2)[self.lot1], ("unlocking", 60 * B, u["t"] + notary.UNBOND_S))
        self.assertEqual(lots_by_state(fresh2)[self.lot1][2], notary.free_at(notary.lots_of(u)[0], self.LP.unlock_seen[self.A.id][self.lot1][0]),
                         "the same date on the neighbour")
        self.clock[0] = u["t"] + notary.UNBOND_S + 1
        self.assertEqual((fresh2.locked(), self.LP.locked(self.A.id)), (0, 0))
        self.assertEqual(fresh2.available(), 65 * B)
        self.assertEqual(fresh2.available(), self.LP.available(self.A.id))

    def test_3_a_statement_inside_a_checkpoint_dates_from_that_epoch(self):
        """The network vouched for the unlock before the loss: the fresh device adopts the checkpoint and dates the lot
        from the checkpoint's epoch, so the money is free there as early as on every other node (no 21 extra days)."""
        fresh = self.fresh_device()
        e = notary.epoch_of(T0 + 2 * DAY)                       # a checkpoint a day after the unlock, two days before the loss
        body = self.certified_body(e)
        self.assertTrue(fresh.adopt_checkpoint({"checkpoint": body}, trusted=True))
        self.assertEqual(fresh.unlock_seen[self.A.id][self.lot2][0], e * notary.EPOCH_S)
        free = lots_by_state(fresh)[self.lot2][2]
        self.assertEqual(free, max(self.until, e * notary.EPOCH_S + notary.UNBOND_S))
        self.assertLess(free, self.loss + notary.UNBOND_S, "earlier than a first sight at the recovery")
        self.assertLessEqual(free - self.until, DAY, "at most the checkpoint's delay after the holder's own date")
        self.assertEqual(fresh.locked(), 80 * B, "the body carries the statement, the base covers it")

    def test_4_control_paying_before_the_records_arrived_burns_a_number_and_leaves_the_device_without_its_stake(self):
        """MEASURED, not a rule (release watch run 16): a fresh device that pays before the stake records arrived signs
        a receipt nobody covers. Its own receipt counts as spent on the device, so its own stake statement is never
        covered there again (100 - 10 - 50 = 40 < 80): parked for good, the device shows more available money than the
        network grants, leaves itself out of the committee, and a checkpoint of the network does not heal it (the dead
        receipt has a number above the certified next one and is re-recorded). The network itself stays consistent:
        the receipt is refused, no block, payments within the real cover are still taken. The app must sync before the
        first payment after a restore (docs/START-HERE.md); the gate for that is the next idea of this angle."""
        fresh = self.fresh_device()
        fresh.log = []                                          # a real node keeps the journal: adopt_checkpoint rechecks the stakes then
        for page in self.LP.pages(3):                           # the list without the stake records: a sync cut short
            fresh.absorb_list(page)
        fresh.check_waiting(online=True)
        self.assertEqual(fresh.locked(), 0)
        self.assertEqual(fresh.available(), 90 * B, "MEASURED: without the records the staked money looks available")
        bad = fresh.pay(self.C.id, 50 * B)                      # 50 of which 80 are locked everywhere else
        self.assertEqual(bad["counter"], 1)
        self.assertEqual(self.LP.absorb_list([bad])["new"], 0, "the neighbour does not take it: not covered (stake locked)")
        self.assertNotIn(receipt_id(bad), self.LP.redeemed)
        self.assertFalse(self.LP.is_blocked(self.A.id), "not a double spend: the number is new, only the cover is missing")
        self.assertEqual(self.LP.balance(self.C.id), 10 * B, "C got nothing")
        self.assertEqual(self.LP.available(self.A.id), 10 * B)
        # the records arrive: parked, because the device's own dead receipt counts as spent here
        for s in sorted(self.LP.stake_records(), key=lambda x: x["t"]):
            self.assertFalse(fresh.take_stake(s))
        self.assertEqual(fresh.retry_stakes(), [])
        self.assertEqual(fresh.locked(), 0, "MEASURED: the own stake is not admitted on the own device")
        self.assertEqual(len([k for k in fresh.stake_wait if k[0] == self.A.id]), 3, "all three statements wait")
        self.assertEqual(fresh.available(), 40 * B, "MEASURED: the device says 40 (100 - 10 - 50), the network grants 10")
        e = fresh.now_epoch() + 1
        self.assertNotIn(self.A.id, fresh.committee(e).weights, "MEASURED: the device leaves itself out of the committee")
        self.assertIn(self.A.id, self.LP.committee(e).weights, "the network keeps it in")
        # a checkpoint of the network does not heal it: A is certified with 10 out and next number 1, the dead receipt
        # (number 1) is kept and spent again, the statement is rechecked and parked again; only the SIGHT of the
        # unlocking lot (the checkpoint's statement, seen at the checkpoint) locks its 20 here, the active 60 do not
        self.assertTrue(fresh.adopt_checkpoint({"checkpoint": self.certified_body(e)}, trusted=True))
        self.assertIn(receipt_id(bad), fresh.redeemed, "the dead receipt survives the checkpoint on the device")
        self.assertEqual(fresh.stakes, {}, "MEASURED: parked again by the recheck")
        self.assertEqual(fresh.locked(), 20 * B, "the sight of the unlocking lot alone")
        self.assertEqual(fresh.available(), 20 * B, "MEASURED: 100 - 10 - 50 - 20; the network grants 10")
        # what still works: a payment within the network's cover is taken (the burned number leaves a gap)
        q = fresh.pay(self.C.id, 10 * B)
        self.assertEqual(q["counter"], 2)
        self.assertEqual(self.LP.absorb_list([q]), {"new": 1, "conflicts": 0})
        self.LC.accept(q, online=True)
        self.assertEqual(self.LP.available(self.A.id), 0)
        self.assertEqual(fresh.available(), 10 * B, "MEASURED: the device still believes in 10 more")
        # 21 days after the unlock the network frees the lot; the device frees its sight 21 days after the checkpoint
        # and never gets its own stake back while the dead receipt is in its list
        self.clock[0] = self.until + 1
        self.assertEqual((self.LP.available(self.A.id), fresh.locked(), fresh.available()), (20 * B, 20 * B, 10 * B))
        self.assertEqual(self.LP.absorb_list([bad])["new"], 0, "the dead receipt never gets in: 50 against 20")
        self.clock[0] = self.loss + notary.UNBOND_S + 1
        self.assertEqual((fresh.locked(), fresh.available(), fresh.retry_stakes()), (0, 30 * B, []))
        self.assertEqual(self.LP.available(self.A.id), 20 * B, "the network: 100 - 10 - 10 - 60 active")
