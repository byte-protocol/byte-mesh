"""Generalprobe 4 (16.12.2026, 0.74, network 772c7f5a) split the ledger for good: PC 190 EB, Phone B 200 EB, Laptop 60 EB,
Phone C 0 after round 4 (assistant reports/byte-luecken-e6fa/protokoll-e6fa-geraete.md). Three causes:

1. without stake every node minted a round from its OWN view (timing rule): different reveals = different mints;
2. rule receipts never travel (balance.absorb_list), so a different mint stays different for ever;
3. the stake committee followed the mints: a node of another view could not check a certificate and did not pass it on
   (a black hole for everybody behind it).

Task da90: a round is certified by its CHIP PLACES (one chip = one vote) from round 0 on, nothing is minted from an own
view, certificates carry their evidence (reveals, attestations) and every node passes every well-formed certificate on
once, also one it cannot check yet; stake statements that come before their money wait instead of being dropped.
Every test here was RED on main 7a8a9f1 (0.74) where it touches the old behaviour (see the task report).

python -I -X utf8 -m unittest discover -s tests -p test_round_places.py
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import balance, notary, reward, rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, ROUND_S, beacon_pairs, feed, fund, genesis, lap_end, two_phase  # noqa: E402

S = 5


class Link:
    def __init__(self):
        self.out = []

    def send(self, m):
        self.out.append(m)


def net_of(views, placed, n=None):
    """Nodes of one network: the accounts in `placed` (indexes) hold a chip place; views(pairs) says which beacon pairs
    of round S+1 each node saw (the generalprobe: the Phone B and the Laptop missed some)."""
    g = genesis()
    n = n or len(views(list(range(99))))
    nodes = [FakeNode(g) for _ in range(n)]
    places = {nodes[i].account.id: f"L:chip-{i}" for i in placed}
    relays = [nodes[i].account for i in placed]
    pairs = beacon_pairs(g["network"], relays, S + 1)
    Rs = []
    for x, seen in zip(nodes, views(pairs)):
        R = roundsmod.Rounds(x)
        R.place_of = places.get
        feed(R, seen)
        R.now = lambda t=None: S + 2
        R.clock = lap_end(R, S)   # every proposer time of the lap passed: any place may propose (order: K4)
        Rs.append(R)
    return g, nodes, Rs, places


def old_lone_cert(R, s, key=None):
    """The certificate a node of 0.178 or older made of its own round ALONE (one place, threshold «1 of 1»), built with
    the committee of that version over R's own open body of round s (the one-step form without a slot, still readable).
    A node of 0.179 never makes one (task 0242: its committee is `lone`, threshold two places) and takes none; the
    fork-choice tests feed it as the forgery an old or dishonest node could still send."""
    key = key or R.k.account
    body = R.open[s]
    com = notary.Committee(R.network, R.epoch(s), {key.id: 1})
    votes = [notary.sign_vote(key, R.network, R.epoch(s), roundsmod.round_rid(s), R.digest(body))]
    cert = notary.make_cert(body, "round", votes, com)
    assert cert is not None
    return cert


def collect(Rs, proposer):
    """The proposer's round in the two steps (prevotes, polka, votes; task gp7): the sealed certificate."""
    P = Rs[proposer]
    return two_phase(P, [R for R in Rs if R is not P], S)


def minted(node):
    return sorted((q["to"], q["amount"], q["counter"]) for q in node.ledger.entries() if reward.is_rule(q))


def holds(R, cert, s=S):
    """R holds a certificate of round s for `cert`'s body: taken now, or assembled from its own vote already (since task
    dc24 a place whose vote reaches the threshold certifies at once, so the proposer's copy is «held already»)."""
    R.take_round_cert(cert)
    return s in R.certs and R.digest(R.certs[s]["round"]) == R.digest(cert["round"])


class Generalprobe4(unittest.TestCase):
    def test_different_views_mint_nothing_until_the_places_certify_then_all_the_same(self):
        # PC, Phone A and Phone F hold chips (0, 1, 2); the Phone B (3) saw only two reveals, the Laptop (4) one, the
        # ByteSearch node (5) none at all (it linked late)
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p[:2], p[2:], []], placed=[0, 1, 2])
        views = {R.digest(R.body(S)) for R in Rs}
        self.assertGreaterEqual(len(views), 4, "four different views of round S (that is the generalprobe)")
        for R in Rs:
            self.assertEqual(R.settle(S), [], "nobody mints its own view (before: the timing rule did)")
        self.assertEqual([minted(x) for x in nodes], [[]] * 6)
        cert = collect(Rs, 0)
        self.assertIsNotNone(cert, "the three chips agree on the PC's body")
        self.assertEqual(len(cert["votes"]), 3)
        for R in Rs[1:]:
            self.assertTrue(holds(R, cert), R.k.events[-1:])   # the voters certified with their own vote already (task dc24)
        self.assertTrue(holds(Rs[0], cert))
        self.assertTrue(minted(nodes[0]))
        for x in nodes[1:]:
            self.assertEqual(minted(x), minted(nodes[0]), "every node mints the certified round, also one that saw nothing")
        supply = {x.ledger.total_supply() for x in nodes}
        self.assertEqual(len(supply), 1, "one circulation everywhere (generalprobe 4: 190/200/60/0 EB)")

    def test_a_node_without_a_chip_never_votes_and_cannot_certify_alone(self):
        # the Laptop of the generalprobe certified round 4 alone as a stake committee of one; now it has no chip: no vote
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        R = Rs[3]
        R.settle(S)
        self.assertNotIn(nodes[3].account.id, R.round_committee(S, R.open[S]).weights)
        self.assertIsNone(R.propose(S))

    def test_a_body_that_leaves_the_honest_places_out_does_not_count(self):
        # the attacker (place 0) presents a body with only its own reveal and signs it alone: 1 of 1 in its own list,
        # but every node that saw the other places' reveals counts them too (1 of 4); the three honest places (more than
        # 2/3 of four: one faulty chip of four is what the rule tolerates) still certify the round
        g, nodes, Rs, places = net_of(lambda p: [p[:1], p, p, p], placed=[0, 1, 2, 3])
        A = Rs[0]
        A.settle(S)
        body = A.open[S]
        self.assertEqual(len(body["relays"]), 1)
        self.assertIsNone(two_phase(A, [], S), "in its own view it is alone: since task 0242 that certifies nothing")
        own = old_lone_cert(A, S)   # what a node of 0.178 made of it
        self.assertFalse(A.take_round_cert(own), "not even the attacker's own node takes it")
        for R in Rs[1:]:
            self.assertFalse(R.take_round_cert(own))
            self.assertEqual(minted(R.k), [])
        # the honest certificate still comes and mints
        for R in Rs[1:]:
            R.settle(S)
        cert = collect(Rs, 1)
        self.assertIsNotNone(cert)
        for R in Rs[1:]:
            self.assertTrue(R.take_round_cert(cert))

    def test_a_node_that_cannot_check_passes_it_on_and_mints_later(self):
        # the Phone B knows none of the phone places yet (their attestation records have not arrived): it cannot count a
        # single vote. The certificate is passed on all the same (before: dropped, a black hole) and waits; once the
        # places are known it is minted
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        for R in Rs:
            R.settle(S)
        cert = collect(Rs, 0)
        self.assertTrue(Rs[0].take_round_cert(cert))
        W = Rs[3]
        W.place_of = lambda a: None
        self.assertFalse(W.take_round_cert(cert))
        self.assertIn(S, W.pending)
        self.assertTrue(W.first_sight(cert), "passed on the first time, checked or not")
        self.assertFalse(W.first_sight(cert), "and only once")
        self.assertEqual(W.retry_pending(force=True), 0)
        W.place_of = places.get   # the attestation records came
        self.assertEqual(W.retry_pending(force=True), 1)
        self.assertNotIn(S, W.pending)
        self.assertEqual(minted(nodes[3]), minted(nodes[0]))

    def test_a_body_naming_a_place_differently_is_refused(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        for R in Rs:
            R.settle(S)
        cert = collect(Rs, 0)
        W = Rs[3]
        W.place_of = lambda a: "L:other" if a == nodes[1].account.id else places.get(a)
        self.assertFalse(W.take_round_cert(cert))
        self.assertNotIn(S, W.pending, "a contradiction does not wait, it is wrong")
        self.assertEqual(minted(nodes[3]), [])

    def test_certificates_are_kept_and_handed_to_a_late_link(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        for R in Rs:
            R.settle(S)
        cert = collect(Rs, 0)
        R = Rs[3]
        self.assertTrue(R.take_round_cert(cert))
        R.now = lambda t=None: S + roundsmod.KEEP_ROUNDS + 50   # two days later
        R.save()
        R2 = roundsmod.Rounds(nodes[3])
        self.assertIn(S, R2.certs, "a certificate is kept until a checkpoint covers its round")
        R2.now = R.now
        link = Link()
        R2.on_link(link)
        self.assertIn({"type": "round", "cert": R2.certs[S]}, link.out)
        self.assertTrue(os.path.exists(R.cert_path), "kept in the archive (rounds.json keeps only the last two days)")
        # a link that comes back (same peer) gets only certificates it has not got from me yet
        peer = Link()
        peer.peer = {"id": "ab" * 32}
        R2.on_link(peer)
        self.assertEqual(sum(1 for m in peer.out if m.get("type") == "round"), 1)
        again = Link()
        again.peer = peer.peer
        R2.on_link(again)
        self.assertEqual(sum(1 for m in again.out if m.get("type") == "round"), 0)
        from mesh import network
        self.assertIn("rounds_certs.jsonl", network.BOUND, "moved away with the other files of a network")
        # a node that comes now mints round S from it
        late = roundsmod.Rounds(FakeNode(g))
        late.place_of = places.get
        late.now = R.now
        self.assertTrue(late.take_round_cert(R2.certs[S]))
        self.assertEqual(minted(late.k), minted(nodes[3]))


class ForkChoice(unittest.TestCase):
    """Review of task da90: a node with NO view of the round (it linked late) had only the certificate's own closing
    list to count: a one-chip forgery fed to it first was 1 of 1 and the real certificate was refused afterwards."""

    def _forgery_and_truth(self):
        g, nodes, Rs, places = net_of(lambda p: [p[:1], p, p, p, []], placed=[0, 1, 2, 3])
        A = Rs[0]
        A.settle(S)
        self.assertIsNone(two_phase(A, [], S), "alone it certifies nothing since task 0242 (0.178: its own round, 1 of 1)")
        forged = old_lone_cert(A, S)   # the one-chip forgery an old or dishonest node sends
        self.assertFalse(A.take_round_cert(forged), "its own node takes no lone certificate either")
        self.assertIn(S, A.open)
        for R in Rs[1:4]:
            R.settle(S)
        truth = collect(Rs[:4], 1)   # the late node (4) takes no part: it has no view of the round
        self.assertIsNotNone(truth)
        self.assertTrue(Rs[1].take_round_cert(truth))
        return nodes, Rs, forged, truth

    def test_a_late_node_fed_a_forgery_first_takes_the_real_certificate(self):
        nodes, Rs, forged, truth = self._forgery_and_truth()
        late = Rs[4]
        self.assertFalse(late.take_round_cert(forged), "one chip never passes, not even a node without a view (0.178: it took it)")
        self.assertEqual(minted(nodes[4]), [])
        self.assertTrue(late.take_round_cert(truth), "the real certificate is taken")
        self.assertEqual(minted(nodes[4]), minted(nodes[1]))
        self.assertEqual(nodes[4].ledger.total_supply(), nodes[1].ledger.total_supply())
        self.assertFalse(late.take_round_cert(forged), "and the forgery never comes back")
        self.assertEqual(minted(nodes[4]), minted(nodes[1]))

    def test_an_honest_node_never_replaces_the_real_certificate(self):
        nodes, Rs, forged, truth = self._forgery_and_truth()
        self.assertFalse(Rs[1].take_round_cert(forged))
        self.assertEqual(Rs[1].certs[S], truth)

    def test_a_node_that_certified_alone_heals_when_it_links_again(self):
        # the attacker's node is just a node cut off from the others: it certified its own view alone
        nodes, Rs, forged, truth = self._forgery_and_truth()
        A = Rs[0]
        self.assertNotIn(S, A.certs, "it holds nothing of its own: the round waited open")
        self.assertNotEqual(minted(nodes[0]), minted(nodes[1]))
        self.assertTrue(A.take_round_cert(truth))
        self.assertNotIn(S, A.open)
        self.assertEqual(minted(nodes[0]), minted(nodes[1]))
        self.assertEqual(nodes[0].ledger.total_supply(), nodes[1].ledger.total_supply())

    def test_malformed_certificates_are_refused_without_a_crash(self):
        nodes, Rs, forged, truth = self._forgery_and_truth()
        R = Rs[4]
        for bad in (None, [], {"round": []}, dict(truth, votes=None), dict(truth, round=dict(truth["round"], places=[1])),
                    dict(truth, round=dict(truth["round"], relays=[1, 2])), dict(truth, round=dict(truth["round"], round="x")),
                    dict(truth, round=dict(truth["round"], round=10 ** 9)), dict(truth, ev=[{"round": "x"}, 5], attest=[7])):
            self.assertFalse(R.take_round_cert(bad) if bad is not None and "ev" not in bad else False)
        self.assertTrue(R.take_round_cert(dict(truth, ev=[{"round": "x"}, 5], attest=[7])), "junk evidence is skipped")


class StakeBeforeItsMoney(unittest.TestCase):
    def test_a_stake_statement_waits_for_its_money(self):
        g = genesis()
        n = FakeNode(g)
        k = SigningKey()
        t = int(time.time()) - 10
        st = notary.sign_stake(k, g["network"], 1000 * reward.UNITS_PER_BYTE, t)
        self.assertFalse(n.ledger.take_stake(st), "its money is not here yet")
        self.assertIn((k.id, t), n.ledger.stake_wait, "kept (before: dropped for good)")
        self.assertEqual(n.ledger.retry_stakes(), [])
        fund(n.ledger, k.id, 1000 * reward.UNITS_PER_BYTE)
        took = n.ledger.retry_stakes()
        self.assertEqual([x["account"] for x in took], [k.id])
        self.assertNotIn((k.id, t), n.ledger.stake_wait)
        self.assertEqual(n.ledger.stakes[k.id][-1]["t"], t)

    def test_few_waiting_statements_per_account(self):
        g = genesis()
        n = FakeNode(g)
        k = SigningKey()
        t = int(time.time()) - 100
        for i in range(50):   # an account that floods statements it cannot cover holds a few slots (the newest), not fifty
            n.ledger.take_stake(notary.sign_stake(k, g["network"], 1000 * reward.UNITS_PER_BYTE, t + i))
        keep = balance.STAKE_WAIT_PER_ACCOUNT   # task c95d: the history of an account, not only its newest statement
        self.assertEqual(sorted(x for x in n.ledger.stake_wait if x[0] == k.id), [(k.id, t + i) for i in range(50 - keep, 50)])

    def test_the_tick_takes_and_spreads_it(self):
        g = genesis()
        n = FakeNode(g)
        R = roundsmod.Rounds(n)
        k = SigningKey()
        st = notary.sign_stake(k, g["network"], 1000 * reward.UNITS_PER_BYTE, int(time.time()) - 10)
        n.ledger.take_stake(st)
        fund(n.ledger, k.id, 1000 * reward.UNITS_PER_BYTE)
        R.tick()
        self.assertIn({"type": "stake", "recs": [st]}, n.sent)


if __name__ == "__main__":
    unittest.main()
