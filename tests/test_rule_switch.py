"""A ledger rule switched on later by a tag (release checklist R15): a lab network of four confirmers, three of them on a
version that carries a rule, one on the old version.

The rule here is a lab rule that exists only in this test («lab-reference»: a receipt must name a reference). It is put
into the two places a real later rule would live in (balance.LATER_RULES with its check, versions.KNOWN_RULES with its
name) for the new nodes only. The signal, the counting and the switch run through the real code of the node
(mesh/node.py Node._take_signal / rules_active, mesh/versions.py active_rules) and of the ledger (balance._later_rules
inside _check_format, used by gossip, votes and certificates).

- 3 of 4 equal stakes signal in epoch e (75 % > 2/3): the new nodes switch the rule on from epoch e + 1, the old node
  never does; in epoch e the rule does not apply yet anywhere;
- from e + 1 a receipt that breaks the rule finds no vote of a new confirmer, so no certificate forms; the old node takes
  it from gossip and stays on its chain: its list head differs from the new nodes', which agree among themselves;
- a receipt certified in epoch e stays valid on a new node that hears it in e + 1 (the certificate's epoch counts, the
  same for everyone, history is never re-judged);
- 2 of 4 signals (50 %) switch nothing on (no minority forces a rule, no veto either: the threshold is the certificate's);
- a restarted node reads its switched rules back (rules.json) and a rule its version does not carry is dropped there;
- the names of the checks and of the carried rules are the same list (none in this version).

python -X utf8 -m unittest discover -s tests -t . -p test_rule_switch.py
"""
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, notary, versions  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_notary import certify, setup  # noqa: E402

RULE = "lab-reference"
B = 10 ** 8


def lab_rule(ledger, q):
    return None if q.get("reference") else "a receipt must name a reference"


def node_shell(ledger, data_dir):
    """The parts of a node the rule switch uses, with the real methods of mesh/node.py bound to it."""
    n = types.SimpleNamespace(ledger=ledger, data_dir=data_dir, links={}, events=[])
    n.event = lambda kind, text, **kw: n.events.append((kind, text))
    n._rules_path = lambda: Node._rules_path(n)
    n.rules_active = lambda: Node.rules_active(n)
    n.take = lambda sig: Node._take_signal(n, sig)
    return n


class RuleSwitchLab(unittest.TestCase):
    def setUp(self):
        self.g, self.clk, self.payer, self.b, self.c, self.keys, self.L = setup()
        self.tmp = tempfile.mkdtemp(prefix="byte-rule-switch-")
        self.e = self.L[self.keys[0].id].now_epoch()
        self.new = self.keys[:3]          # the version that carries the rule
        self.old = self.keys[3]           # the old version
        self.nodes = {k.id: node_shell(self.L[k.id], os.path.join(self.tmp, k.id[:8])) for k in self.keys}
        for n in self.nodes.values():
            os.makedirs(n.data_dir)
        p = mock.patch.dict(balance.LATER_RULES, {RULE: lab_rule})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def as_version(self, k):
        """versions.KNOWN_RULES as the version of confirmer k sees it."""
        return mock.patch.object(versions, "KNOWN_RULES", (RULE,) if k in self.new else ())

    def signal(self, signers):
        """Every confirmer in `signers` signals the rule in epoch e; every node hears every signal (gossip)."""
        sigs = [versions.sign_signal(k, self.g["network"], self.e, [RULE]) for k in signers]
        for k in self.keys:
            with self.as_version(k):
                for s in sigs:
                    self.nodes[k.id].take(s)

    def test_three_of_four_switch_on_from_next_epoch_old_node_stays(self):
        self.signal(self.new)
        for k in self.new:
            self.assertEqual(self.L[k.id].rules_on, {RULE: self.e + 1}, "a new node switched the rule on")
            self.assertTrue(any(kind == "rules" for kind, _ in self.nodes[k.id].events))
        self.assertEqual(self.L[self.old.id].rules_on, {}, "the old node never switches a rule it does not carry")

        P = self.L[self.payer.id]
        early = P.pay(self.b.id, 2 * B)                       # epoch e: no reference, the rule is not in force yet
        for k in self.keys:
            self.assertEqual(self.L[k.id].absorb_list([early])["new"], 1, "epoch e: the old rules still hold everywhere")
        cert_e = certify(P.pay(self.c.id, 3 * B), self.keys, self.L, self.L[self.keys[0].id].committee())
        self.assertIsNotNone(cert_e, "a receipt without a reference is certified in epoch e")

        self.clk[0] += notary.EPOCH_S                         # epoch e + 1: the rule is in force on the new nodes
        for k in self.new:                                    # the certificate of epoch e is heard only now
            self.assertTrue(self.L[k.id].take_cert(cert_e), "a certificate of epoch e stays valid in e + 1")
        self.assertTrue(self.L[self.old.id].take_cert(cert_e))

        bad = P.pay(self.b.id, 4 * B)                         # breaks the rule
        good = P.pay(self.c.id, 5 * B, reference="lab")       # keeps it
        com = self.L[self.keys[0].id].committee()
        self.assertEqual(com.epoch, self.e + 1)
        votes = {k.id: self.L[k.id].vote_for(bad, k) for k in self.keys}
        self.assertEqual([k for k in self.keys if votes[k.id] is not None], [self.old],
                         "only the old confirmer votes for the receipt that breaks the rule")
        self.assertIsNone(notary.make_cert(bad, "receipt", list(votes.values()), com),
                          "1/4 of the stake: no certificate can form for it")
        cert_good = certify(good, self.keys, self.L, com)
        self.assertIsNotNone(cert_good, "a receipt that keeps the rule is certified by everyone")
        for k in self.keys:
            self.assertTrue(self.L[k.id].take_cert(cert_good) or balance.receipt_id(good) in self.L[k.id].certs)

        for k in self.new:
            self.assertEqual(self.L[k.id].absorb_list([bad])["new"], 0, "a new node refuses it from gossip")
            with self.assertRaises(balance.Rejected) as cm:
                self.L[k.id]._check_format(bad)
            self.assertEqual(cm.exception.reason, "rule")
        self.L[self.old.id].absorb_list([bad])   # the old node already holds it: its own vote recorded the version
        self.assertIn(balance.receipt_id(bad), self.L[self.old.id].redeemed, "the old node takes it: its own chain")
        P2 = balance.Ledger(self.g, SigningKey(), bindings={})   # an outsider on the old version hears it first
        P2.clock = lambda: self.clk[0]
        self.assertEqual(P2.absorb_list([bad])["new"], 1, "an old node that only hears gossip takes it too")

        heads = {k.id: self.L[k.id].digest() for k in self.keys}
        self.assertEqual(len({heads[k.id] for k in self.new}), 1, "the new nodes agree among themselves")
        self.assertNotEqual(heads[self.old.id], heads[self.new[0].id], "the split is visible in the list head")
        self.assertNotIn(balance.receipt_id(bad), self.L[self.new[0].id].redeemed)
        self.assertIn(balance.receipt_id(bad), self.L[self.old.id].redeemed)

    def test_rule_does_not_apply_in_the_signal_epoch(self):
        self.signal(self.new)
        q = self.L[self.payer.id].pay(self.b.id, 2 * B)
        for k in self.new:
            self.assertIsNotNone(self.L[k.id].vote_for(q, k), "epoch e: a new confirmer still votes on the old rules")

    def test_half_the_stake_switches_nothing_on(self):
        self.signal(self.keys[:2])
        for k in self.keys:
            self.assertEqual(self.L[k.id].rules_on, {}, "50 % of the stake is not more than 2/3")
        self.clk[0] += notary.EPOCH_S
        q = self.L[self.payer.id].pay(self.b.id, 2 * B)
        self.assertIsNotNone(certify(q, self.keys, self.L, self.L[self.keys[0].id].committee()),
                             "the old rules stay for everyone")

    def test_restart_reads_the_switched_rules_back(self):
        self.signal(self.new)
        k = self.new[0]
        with self.as_version(k):
            again = node_shell(None, self.nodes[k.id].data_dir)
            self.assertEqual(again.rules_active(), {RULE: self.e + 1}, "rules.json survives a restart")
        with self.as_version(self.old):   # the same file under a version without the rule: dropped
            again = node_shell(None, self.nodes[k.id].data_dir)
            self.assertEqual(again.rules_active(), {})

    def test_load_ledger_hands_the_rules_to_a_new_ledger(self):
        """Node._load_ledger sets Ledger.rules_on after the replay of the saved state (the real method)."""
        self.signal(self.new)
        k = self.new[0]
        n = self.nodes[k.id]
        n.genesis, n.account, n.counters = self.g, k, {}
        n._restore_gate_apply = types.MethodType(Node._restore_gate_apply, n)   # 0.189: the restore gate (no marker here)
        with self.as_version(k), mock.patch.object(balance, "load_state", return_value=None):
            del n.__dict__["_rules_on"]   # a fresh process: read from rules.json
            Node._load_ledger(n)
        self.assertIsNot(n.ledger, self.L[k.id])
        self.assertEqual(n.ledger.rules_on, {RULE: self.e + 1})

    def test_checks_and_carried_rules_are_one_list(self):
        real = {k: v for k, v in balance.LATER_RULES.items() if k != RULE}
        self.assertEqual(sorted(real), sorted(versions.KNOWN_RULES),
                         "every carried rule has its check in balance.LATER_RULES and the other way round")


if __name__ == "__main__":
    unittest.main()
