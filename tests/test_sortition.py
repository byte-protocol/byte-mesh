"""Drawn confirmer groups (mesh/sortition.py, task 62b3, prototype, not wired into the node).

- One group (few or concentrated confirmers) is exactly today's committee: everybody, exact stake.
- Many equal confirmers: 2^b groups of GROUP_TICKETS tickets, every account in one fixed group.
- Same payer -> same group and same committee for every slot of an epoch; another payer's group cannot certify it.
- Double spend over two groups: both versions go to the payer's group; with an honest 2/3 there, one certificate at most.
- Sybil-neutral: one stake split over 50 keys draws as many tickets as the same stake on one key.
- Seed: the winner of the exponential race is drawn by stake.
- Handover: an honest member refuses a handover that drops its vote.

python -I -X utf8 -m unittest discover -s tests -p test_sortition.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, sortition  # noqa: E402
from mesh.crypto import SigningKey, sha  # noqa: E402

NET, EP, SEED = "testnet-62b3", 7, sha(b"seed")


def equal(n, w=100):
    keys = [SigningKey() for _ in range(n)]
    return keys, {k.id: w for k in keys}


class GroupCountTest(unittest.TestCase):
    def test_few_or_concentrated_is_today(self):
        _, ws = equal(10)
        self.assertEqual(sortition.group_count(ws), 1)
        c = sortition.committee_for("p" * 64, NET, EP, SEED, ws)
        self.assertEqual(c.weights, ws)                                   # exact stake, nobody left out
        big = {"a" * 64: 998_000, **{f"{i:064x}": 1 for i in range(2000)}}    # today: the PC holds 99.8 %
        self.assertLess(sortition.effective_count(big), 2)
        self.assertEqual(sortition.group_count(big), 1)

    def test_many_equal(self):
        ws = {f"{i:064x}": 100 for i in range(4000)}
        self.assertEqual(sortition.group_count(ws, 400), 10)              # 4000/400
        self.assertEqual(sortition.group_count(ws, 1000), 4)
        self.assertEqual(sortition.group_count(ws, 4001), 1)                # fewer than one full group: everybody


class GroupTest(unittest.TestCase):
    def setUp(self):
        self.ws = {f"{i:064x}": 100 + i % 7 for i in range(3200)}
        self.g = sortition.group_count(self.ws, 400)

    def test_same_payer_same_committee(self):
        a = sortition.committee_for("ab" * 32, NET, EP, SEED, self.ws, 400)
        b = sortition.committee_for("ab" * 32, NET, EP, SEED, self.ws, 400)
        self.assertEqual(a.weights, b.weights)
        self.assertEqual(sum(a.weights.values()), 400)
        self.assertLess(len(a.weights), 400 + 1)

    def test_groups_split_the_accounts(self):
        seen = {sortition.group_of(f"{i:064x}", self.g) for i in range(2000)}
        self.assertEqual(seen, set(range(self.g)))
        self.assertEqual(sortition.group_of("ab" * 32, self.g), sortition.group_of("ab" * 32, self.g))  # no seed, no epoch

    def test_other_group_cannot_certify(self):
        keys = [SigningKey() for _ in range(1600)]
        ws = {k.id: 100 for k in keys}
        by_id = {k.id: k for k in keys}
        g = sortition.group_count(ws, 400)
        payer = next(f"{i:064x}" for i in range(999) if sortition.group_of(f"{i:064x}", g) == 0)
        other = next(f"{i:064x}" for i in range(999) if sortition.group_of(f"{i:064x}", g) == 1)
        mine = sortition.committee_for(payer, NET, EP, SEED, ws, 400)
        foreign = sortition.committee_for(other, NET, EP, SEED, ws, 400)
        body = {"checkpoint": {"epoch": EP, "x": 1}}
        rid, com = notary.subject(body)
        votes = [notary.sign_vote(by_id[a], NET, EP, rid, com) for a in foreign.weights]
        cert = notary.make_cert(body["checkpoint"], "checkpoint", votes, foreign)
        self.assertIsNotNone(cert)                                        # valid in the foreign group
        only_foreign = set(foreign.weights) - set(mine.weights)
        cert["votes"] = [v for v in cert["votes"] if v["notary"] in only_foreign]
        self.assertFalse(notary.check_cert(cert, mine))                   # worthless in the payer's group

    def test_double_spend_inside_the_payer_group(self):
        """Both versions meet the same group. Honest members vote the first version they see, the attacker (< 1/3 of the
        group's weight here) votes both: for every split of the honest members at most one version is certified."""
        keys = [SigningKey() for _ in range(1600)]
        ws = {k.id: 100 for k in keys}
        by_id = {k.id: k for k in keys}
        payer = "cd" * 32
        com = sortition.committee_for(payer, NET, EP, SEED, ws, 400)
        members = sorted(com.weights)
        bad, acc = set(), 0
        for m in members:                                                 # attacker = members up to 30 % of tickets
            if acc + com.weights[m] > 0.30 * com.total:
                break
            bad.add(m)
            acc += com.weights[m]
        honest = [m for m in members if m not in bad]
        A = {"checkpoint": {"epoch": EP, "v": "A"}}
        B = {"checkpoint": {"epoch": EP, "v": "B"}}
        # the subject of a checkpoint is its epoch: two bodies of one epoch = two versions of one slot
        (ra, ca), (rb, cb) = notary.subject(A), notary.subject(B)
        self.assertEqual(ra, rb)
        for cut in range(0, len(honest) + 1, max(1, len(honest) // 12)):
            va = [notary.sign_vote(by_id[m], NET, EP, ra, ca) for m in list(bad) + honest[:cut]]
            vb = [notary.sign_vote(by_id[m], NET, EP, rb, cb) for m in list(bad) + honest[cut:]]
            ok = (notary.make_cert(A["checkpoint"], "checkpoint", va, com) is not None,
                  notary.make_cert(B["checkpoint"], "checkpoint", vb, com) is not None)
            self.assertFalse(all(ok), cut)


class SybilAndSeedTest(unittest.TestCase):
    def test_split_stake_same_tickets(self):
        base = {f"{i:064x}": 100 for i in range(1000)}
        one = dict(base, **{"f" * 64: 5000})
        split = dict(base, **{f"e{i:063x}": 100 for i in range(50)})
        t_one = t_split = 0
        for e in range(40):
            t_one += sortition.draw_group(NET, e, SEED, 0, one, 400).get("f" * 64, 0)
            d = sortition.draw_group(NET, e, SEED, 0, split, 400)
            t_split += sum(v for a, v in d.items() if a.startswith("e"))
        # expected 400 * 5000/105000 = 19.05 per epoch either way
        self.assertAlmostEqual(t_one / 40, 19.05, delta=2.5)
        self.assertAlmostEqual(t_split / 40, 19.05, delta=2.5)

    def test_seed_race_by_stake(self):
        ws = {"a" * 64: 3, "b" * 64: 1}
        wins = {"a" * 64: 0, "b" * 64: 0}
        for e in range(2000):
            prev = sha(b"s", str(e).encode())
            vals = {a: sha(a.encode(), str(e).encode()) for a in ws}
            best = min(vals, key=lambda a: sortition.priority(prev, vals[a], ws[a]))
            wins[best] += 1
        self.assertAlmostEqual(wins["a" * 64] / 2000, 0.75, delta=0.04)
        s1 = sortition.next_seed(SEED, {"a" * 64: b"x"}, ws)
        self.assertNotEqual(s1, sortition.next_seed(SEED, {}, ws))
        self.assertEqual(sortition.next_seed(SEED, {"z" * 64: b"x"}, ws), sortition.next_seed(SEED, {}, ws))  # no stake

    def test_reveal_value_stand_in(self):
        k = SigningKey()
        self.assertEqual(len(sortition.reveal_value(k, NET, 3)), 32)


class HandoverTest(unittest.TestCase):
    def test_member_refuses_a_dropped_vote(self):
        mine = {"p:1": "aa", "p:2": "bb"}
        self.assertTrue(sortition.handover_ok({"slots": {"p:1": "aa", "p:2": "bb", "q:1": "cc"}}, mine))
        self.assertTrue(sortition.handover_ok({"slots": {"p:1": "aa", "p:2": "conflict"}}, mine))
        self.assertFalse(sortition.handover_ok({"slots": {"p:1": "aa"}}, mine))
        self.assertFalse(sortition.handover_ok({"slots": {"p:1": "aa", "p:2": "zz"}}, mine))


if __name__ == "__main__":
    unittest.main()
