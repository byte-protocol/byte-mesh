"""A STRANGER joins the main network after its first checkpoint (task 909d, 23.12.2026; the Notebook on 22.12. 12:00 was
the first real case, assistant memory byte-surface.md «ledger trap on late joining»).

On the main network every BYTE is minted by the round reward and rule receipts never travel (balance.absorb_list drops
them): a node derives them from the round CERTIFICATES. The confirmers of the checkpoint are the stakers, and a stake
is covered only by money the node itself has derived. Up to 0.104 a neighbour handed a new link only the certificates
AFTER its own checkpoint (rounds.on_link: `since = _pruned()`; the archive rounds_certs.jsonl holds them all but was
never read for a peer), and a node that is nobody's own device and nobody's contact never takes a checkpoint on trust
(node._first_checkpoint_trusted, docs/NOTARY.md «weak subjectivity»). So a stranger that joined after the first
checkpoint (10 minutes after the start) could never cover the stakers' stakes, never derived their committee, refused
every checkpoint and every payment certificate for good, and its view of every old account stayed empty. Worse for the
rounds: its body of a round names other stakes than everybody else's, so with several strangers holding chip places the
places' committee (at least two thirds, docs/REWARD.md §19) could not form any more.

Since task 909d a node WITHOUT a checkpoint asks its neighbours for the whole certified history from round 0
(`checkpoint_ask` with `since`/`have`, answered from the archive, oldest first, in pages): it mints every round like
Bitcoin's initial block download verifies every block, the stakes become covered, the committee matches, and the next
checkpoint passes the committee check: no trust in anybody, only the places' certificates (at least two thirds of the
chips of every round).

python -X utf8 -m unittest tests.test_late_stranger
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, node as nodemod, notary, reward  # noqa: E402
from mesh.node import Node  # noqa: E402

ROUND_S = 5


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.2):
    t = time.time() + secs
    while time.time() < t:
        if cond():
            return True
        time.sleep(step)
    return False


class LateStranger(unittest.TestCase):
    """A and B hold lab chip places and mint from round 0; A stakes its round rewards and certifies the checkpoint of the
    next epoch; then S, a stranger (no own device, no contact, `contacts_only` on), links to A."""

    @classmethod
    def setUpClass(cls):
        cls.saved = (nodemod.CP_GRACE_S, nodemod.CP_ASK_S)
        nodemod.CP_GRACE_S = 10 ** 9      # no checkpoint round until the test asks for one
        nodemod.CP_ASK_S = 1              # a node without a checkpoint asks every second (the real node: 120 s)
        cls.folder = tempfile.mkdtemp(prefix="byte-stranger-")
        cls.g = fairnet.make("lab stranger", int(time.time()) + 4, round_s=ROUND_S, dev=True, payout="whole", seed=None)
        cls.clk = [time.time()]
        cls.port = free_port()
        cls.nodes = {}
        for name in ("A", "B", "S"):
            cls.nodes[name] = cls.make(name)
        a, b = cls.nodes["A"], cls.nodes["B"]
        cls.places = {a.account.id: "L:lab-A", b.account.id: "L:lab-B"}
        for n in cls.nodes.values():
            n.cfg["lab_places"] = dict(cls.places)
            n.ledger.clock = lambda: cls.clk[0]
        for n in (a, b):
            n.start()
        assert wait(lambda: len(a.links) == 1, 20), "B did not link to A"

    @classmethod
    def make(cls, name):
        d = os.path.join(cls.folder, name)
        os.makedirs(d)
        with open(os.path.join(d, "hotspot.json"), "w") as f:   # never a hotspot from a test node (assistant memory)
            json.dump({"enabled": False, "share": False, "offers": []}, f)
        with open(os.path.join(d, "genesis.json"), "w") as f:
            json.dump(cls.g, f)
        c = {"name": name, "data_dir": d, "join_key": "5b" * 32, "privacy": {"relays": 0}, "token": "t",
             "pause_relay": False, "price": 0, "app_port": 0, "listen": [], "connect": [],
             "nearby": {"interval": 1, "allowed": [], "on": False}, "lab_loopback": True, "witnesses": 3,
             "keys_at_rest": "plain", "exit": {"active": False, "free": False, "markup": 1}, "crawler": {"first_s": 3600},
             "contacts_only": True}
        if name == "A":
            c["listen"] = [{"host": "127.0.0.1", "port": cls.port, "kind": "wifi"}]
        else:
            c["connect"] = [{"host": "127.0.0.1", "port": cls.port, "kind": "wifi"}]
        p = os.path.join(cls.folder, name + ".json")
        with open(p, "w") as f:
            json.dump(c, f)
        return Node(p)

    @classmethod
    def tearDownClass(cls):
        nodemod.CP_GRACE_S, nodemod.CP_ASK_S = cls.saved
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_stranger_mints_the_whole_history_and_takes_the_checkpoint_without_trust(self):
        a, b, s = self.nodes["A"], self.nodes["B"], self.nodes["S"]
        # 1. rounds mint on A and B (50 EB each, shared by the two places)
        self.assertTrue(wait(lambda: min(a.rounds.done(), b.rounds.done()) >= 2, 10 + 6 * ROUND_S),
                        (a.rounds.status(), b.rounds.status()))
        self.assertGreater(a.ledger.available(), 0)
        self.assertEqual(a.ledger.total_supply(), b.ledger.total_supply())
        # 2. A stakes (nearly) everything it has: covered only by the round rewards it derived
        a.stake_set(a.ledger.available() - reward.UNITS_PER_BYTE)
        self.assertTrue(wait(lambda: a.account.id in b.ledger.stakes, 10))
        e = notary.epoch_of(self.clk[0]) + 1
        self.clk[0] = e * notary.EPOCH_S + 100           # the next epoch: A is the committee (one staker)
        self.assertTrue(a.ledger.committee(e).active and a.account.id in a.ledger.committee(e).weights)
        self.assertTrue(b.ledger.committee(e).active, "B covers A's stake from the rewards it derived itself")
        nodemod.CP_GRACE_S = 90
        a._checkpoint_round()
        self.assertIsNotNone(a.ledger.checkpoint, [x for x in a.events if x["type"] == "checkpoint"])
        self.assertTrue(wait(lambda: b.ledger.checkpoint is not None, 10), "B checks A's checkpoint against its committee")
        self.assertEqual(a.ledger.checkpoint["checkpoint"]["epoch"], e)
        pruned = a.ledger.rule_pruned_round()
        self.assertGreaterEqual(pruned, 0, "the checkpoint covers the first rounds")
        # 3. the stranger links to A now: nobody's own device, nobody's contact
        self.assertFalse(s._first_checkpoint_trusted(a.signing_key.id))
        s.start()
        self.assertTrue(wait(lambda: len(s.links) == 1, 20))
        # it gets every certificate from round 0 out of A's archive, mints them, covers A's stake, derives the same
        # committee and takes the checkpoint after the committee check: the same base as A, no trust involved
        ok = wait(lambda: s.ledger.checkpoint is not None and s.ledger.checkpoint["checkpoint"]["epoch"] == e, 25 + 4 * ROUND_S)
        self.assertTrue(ok, {"S": s.rounds.status(), "certs": sorted(s.rounds.certs), "pruned": pruned,
                             "stake_wait": list(getattr(s.ledger, "stake_wait", {})),
                             "events": [x["text"] for x in s.events[-12:]]})
        self.assertEqual(s.ledger.base, a.ledger.base)
        self.assertEqual(s.ledger.checkpoint["checkpoint"]["accounts"], a.ledger.checkpoint["checkpoint"]["accounts"])
        self.assertTrue(a.account.id in s.ledger.committee(e).weights, "A is a confirmer in the stranger's eyes too")
        self.assertFalse(any("taken on trust" in x["text"] for x in s.events if x["type"] == "checkpoint"))
        # and from here on it follows the rounds like everybody: the same circulation once both settled the same round
        upto = min(a.rounds.done(), s.rounds.done())
        self.assertTrue(wait(lambda: s.rounds.done() >= upto and a.rounds.done() >= upto, 4 * ROUND_S))
        mint = lambda n, r: sorted((q["to"], q["amount"], q["counter"]) for q in n.ledger.entries()   # noqa: E731
                                   if reward.is_rule(q) and q["chip"]["round"] <= r)
        self.assertEqual(mint(s, upto), mint(a, upto))

    def test_z_totals_since_round_0_survive_the_checkpoint(self):
        """The app's «where your BYTE come from» and «paid to me» count since round 0, not since the last checkpoint
        (which deleted A's receipts of rounds 0-2: «0 receipts kept»); a rounds.json of 0.104 rebuilds them from the
        archive once."""
        a = self.nodes["A"]
        R = a.rounds
        self.assertIsNotNone(a.ledger.checkpoint)
        # the nodes keep running: take_round_cert archives a certificate under the round lock and adds its money to
        # the totals right after, in _mint (release watch run 14: one suite run read in between, 1.6e27 vs 3.2e27);
        # so compare the archive and the totals once both describe the same rounds
        seen = {}

        def same():
            certs = R.archived(-1, [], limit=10 ** 9)
            roles, total = {}, 0
            for c in certs:
                for q in R._derive(c["round"]):
                    if q["to"] == a.account.id:
                        roles[q["chip"]["role"]] = roles.get(q["chip"]["role"], 0) + q["amount"]
                        total += q["amount"]
            seen.update(certs=len(certs), roles=roles, total=total, paid=R.paid_by_role(), st=R.status())
            return (seen["paid"] == {k: str(v) for k, v in roles.items()} and seen["st"]["paid_to_me"] == total)

        self.assertTrue(wait(same, 15), seen)
        self.assertGreaterEqual(seen["certs"], 3)
        want_roles, want_total = seen["roles"], seen["total"]
        self.assertGreater(want_total, a.ledger.balance() - a.ledger.balance() // 2, "most of A's money is round reward")
        st = seen["st"]
        self.assertEqual(st["paid_to_me"], want_total)
        self.assertEqual(st["paid_to_me_text"], str(want_total))
        # the list alone would show less: the checkpoint deleted the early rounds
        in_list = sum(q["amount"] for q in a.ledger.entries() if reward.is_rule(q) and q["to"] == a.account.id)
        self.assertLess(in_list, want_total)
        # a node of 0.104 (no totals in rounds.json) rebuilds them from its archive once
        # (under the round lock, which is re-entrant: no certificate enters the archive while the totals are rebuilt and
        # compared; a round certified after same() above counts on both sides)
        with R.lock:
            R.paid_roles, R.paid_total, R.paid_known = {}, 0, False
            R.paid_out = {}
            got = R.rebuild_paid()
            self.assertTrue(same(), seen)
            self.assertEqual(got, seen["total"])
            self.assertGreaterEqual(got, want_total)
            self.assertTrue(R.paid_known)
            self.assertEqual(sum(R.paid_out.values()), got, "paid_out per round is back too")

    def test_history_pages_name_only_what_the_asker_lacks(self):
        a = self.nodes["A"]
        R = a.rounds
        self.assertTrue(wait(lambda: len(R.archived(-1, [])) >= 3, 10 + 6 * ROUND_S), a.rounds.status())
        # under the round lock (re-entrant): the nodes keep certifying, and a round archived between two reads made the
        # second page longer than the first (release watch run 14, one suite run)
        with R.lock:
            allc = R.archived(-1, [])
            self.assertTrue(allc and [int(c["round"]["round"]) for c in allc] == sorted(int(c["round"]["round"]) for c in allc))
            rounds_ = [int(c["round"]["round"]) for c in allc]
            self.assertEqual(rounds_[0], 0, "the archive starts at round 0, also when a checkpoint covers it")
            have = rounds_[1:3]
            got = [int(c["round"]["round"]) for c in R.archived(-1, have)]
            self.assertEqual(got, [r for r in rounds_ if r not in have])
            self.assertEqual([int(c["round"]["round"]) for c in R.archived(rounds_[-1], [])], [])
            self.assertEqual(len(R.archived(-1, [], limit=2)), 2)


if __name__ == "__main__":
    unittest.main()
