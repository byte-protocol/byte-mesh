"""Replay agreement (release checklist R09): two independent nodes replay one journal and reach the same ledger hash.

The «journal» here is the stream every node hears over the control channel: stake statements, plain receipts (gossip
pages), receipt certificates of the confirmers and the round's rule receipts, which every node derives from the same
inputs. Two fresh nodes with their own keys that never talked to each other consume that stream and must end with the
same list head (`Ledger.digest`), the same balance of every account and the same circulation.

- the same stream in the same order: same digest, balances, circulation;
- the same stream in another order (seeded shuffle, delivered twice so chains cover in any order): same digest;
- one node restarts in the middle: snapshot + journal lines (`Ledger.replay`, the on-disk form of mesh/node.py
  save_ledger) rebuilt into a new ledger, the rest of the stream on top: same digest as the node that never stopped;
- the control: a node that missed one receipt, or heard a different version of one, has another digest (the check
  cannot pass by accident).

python -I -X utf8 -m unittest discover -s tests -p test_replay_agreement.py
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import lottery, reward, units  # noqa: E402
from mesh.balance import Ledger, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_notary import certify, setup  # noqa: E402

SEED = "cd" * 32
B = units.UNITS_PER_BYTE


def picture(L: Ledger) -> dict:
    """Everything two nodes must agree on: list head, balance of every account the list names, circulation."""
    accounts = set(L.incoming) | set(L.outgoing)
    return {"digest": L.digest(), "supply": L.total_supply(),
            "balances": {a: L.balance(a) for a in sorted(accounts)},
            "ids": sorted(L.redeemed)}


def feed(L: Ledger, events: list) -> int:
    """Deliver one stream to a node the way the node hears it: stakes, certificates, pages of receipts, rule receipts.
    Returns how many events the node took as new."""
    new = 0
    for kind, body in events:
        if kind == "stake":
            new += bool(L.take_stake(body))
        elif kind == "cert":
            new += bool(L.take_cert(body))
        elif kind == "page":
            new += L.absorb_list(body)["new"]
        elif kind == "rule":
            new += len(L.record_rule(body))
        else:
            raise ValueError(kind)
    return new


class ReplayAgreement(unittest.TestCase):
    def setUp(self):
        # four confirmers with equal stakes, a payer with money, two recipients; `L` holds the ledgers of the actors
        self.g, self.clk, self.payer, self.b, self.c, self.keys, self.L = setup()
        self.events = self.make_stream()

    def observer(self) -> Ledger:
        """A fresh, independent node: own key, nothing but the genesis, the shared test clock."""
        n = Ledger(self.g, SigningKey(), bindings={})
        n.clock = lambda: self.clk[0]
        return n

    def make_stream(self) -> list:
        """One journal of the network: 4 stake statements, 6 certified payments, 4 plain receipts in a chain
        (payer -> b -> c), the rule receipts of round 1 (place lot: two places named, derived from the same seed)."""
        P, Bl = self.L[self.payer.id], self.L[self.b.id]
        com = Bl.committee()
        ev = [("stake", s) for acc in self.keys for s in self.L[acc.id].stakes[acc.id]]
        for i in range(6):                                       # certified payments payer -> b / c
            q = P.pay((self.b, self.c)[i % 2].id, (5 + i) * B)
            ev.append(("cert", certify(q, self.keys, self.L, com)))
            for x in self.L.values():
                x.take_cert(ev[-1][1])
        chain = []                                               # plain receipts: payer -> b, b -> c (covered by the first)
        for i in range(2):
            q = P.pay(self.b.id, 3 * B)
            chain.append(q)
            for x in self.L.values():
                x.absorb_list([q])
            q2 = Bl.pay(self.c.id, 1 * B)
            chain.append(q2)
            for x in self.L.values():
                x.absorb_list([q2])
        ev.append(("page", chain))
        places = {self.keys[0].id: 1, self.keys[1].id: 1}
        ev.append(("rule", reward.rule_receipts(self.g["network"], 1, places, SEED)))
        return ev

    def test_same_stream_same_digest(self):
        a, b = self.observer(), self.observer()
        na, nb = feed(a, self.events), feed(b, self.events)
        self.assertGreater(na, 10, "the stream must carry real content")
        self.assertEqual(na, nb)
        self.assertEqual(picture(a), picture(b))
        self.assertEqual(a.digest(), b.digest())
        self.assertGreater(a.total_supply(), 0, "round 1 minted into the circulation on both nodes")
        self.assertEqual(a.balance(self.c.id), (6 + 8 + 10) * B + 2 * B, "c's money derived by an outsider")

    def test_another_order_same_digest(self):
        a = self.observer()
        feed(a, self.events)
        for seed in range(5):
            b = self.observer()
            mixed = list(self.events)
            random.Random(seed).shuffle(mixed)
            # a chain receipt may arrive before the money that covers it: a second delivery of the same journal
            # (gossip repeats every page from every neighbour) completes it; stakes and certificates are idempotent
            feed(b, mixed)
            feed(b, mixed)
            self.assertEqual(picture(a), picture(b), f"order seed {seed}")

    def test_restart_from_snapshot_and_journal_same_digest(self):
        a, b = self.observer(), self.observer()
        feed(a, self.events)
        half = len(self.events) // 2
        snap = b.state()                       # the snapshot on disk ...
        b.take_log()
        feed(b, self.events[:half])
        ops, _full = b.take_log()              # ... and the journal lines appended after it (node.save_ledger)
        self.assertGreater(len(ops), 0)
        restarted = Ledger(self.g, b.k, state=Ledger.replay(snap, ops), bindings={})
        restarted.clock = lambda: self.clk[0]
        self.assertEqual(picture(restarted), picture(b), "the rebuilt node equals the one before the restart")
        feed(restarted, self.events[half:])
        feed(b, self.events[half:])
        self.assertEqual(picture(restarted), picture(a))
        self.assertEqual(picture(b), picture(a))

    def test_a_missed_receipt_or_another_version_changes_the_digest(self):
        a = self.observer()
        feed(a, self.events)
        short = self.observer()                 # missed the last chain receipt
        events = list(self.events)
        kind, page = events[-2]
        self.assertEqual(kind, "page")
        events[-2] = ("page", page[:-1])
        feed(short, events)
        self.assertNotEqual(a.digest(), short.digest())
        self.assertEqual(len(a.redeemed) - len(short.redeemed), 1)
        other = self.observer()                 # heard another version of one plain receipt (same number, other amount)
        q = page[0]
        forged = sign_receipt(self.payer, self.g["network"], self.b.id, q["amount"] + 1, q["counter"])
        self.assertEqual(receipt_id(forged), receipt_id(q))
        events[-2] = ("page", [forged] + page[1:])
        feed(other, events)
        self.assertNotEqual(a.digest(), other.digest())
        self.assertEqual(sorted(a.redeemed), sorted(other.redeemed), "same ids, other content: the digest sees it")

    def test_rule_receipts_need_no_messenger(self):
        """Round rewards never travel (balance.absorb_list drops them): both nodes derive them; a node that only HEARS
        them from a neighbour records nothing."""
        a = self.observer()
        rule = [body for kind, body in self.events if kind == "rule"][0]
        supply0 = a.total_supply()              # the test genesis allocates money (the main network allocates nothing)
        self.assertEqual(a.absorb_list(rule)["new"], 0)
        self.assertEqual(a.total_supply(), supply0, "heard rule receipts mint nothing")
        self.assertEqual(len(a.record_rule(rule)), len(rule))
        self.assertEqual(a.total_supply() - supply0, sum(q["amount"] for q in rule if reward.is_mint(q)))
        _ = lottery   # the seed of a real round comes from mesh/lottery; here a fixed seed stands in


if __name__ == "__main__":
    unittest.main()
