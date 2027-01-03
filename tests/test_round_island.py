"""Generalprobe 6 (21./22.12.2026, 0.99, network 73403ab1): the round settlement stood still for a day. Status of the PC
at round 152: settled 150, 134 rounds «open» (11, 13, 17, 20-151). Its log: «Round 11: no certificate yet, 1 of 2
places on my inputs (2 proposer(s) so far)» every quarter round for a day (the PC and the Phone F phone, the only two
places of that round, had each voted for its OWN body first and never signed another digest), and from round 23 «the
proposer's inputs do not verify here (a ticket unknown here), no vote» (the Phone A phone, back from a day alone behind
CGNAT where it had derived its own rounds, staked the money it minted alone and paid wage tickets from it, proposed
bodies with those tickets; it refused the others' bodies in turn, and three of three places were needed).

Task gp7 (mesh/rounds.py, module text «TWO STEPS» and «AT LEAST TWO THIRDS»):
1. a binding vote is given only after a POLKA (prevotes of at least two thirds of the places for the body), so no
   place is ever stuck on a body nobody else can verify; a place that voted is locked, and the lock moves only on a
   polka for another body from a later slot (Tendermint's rule);
2. the chip places' threshold is ceil(2n/3) (2 of 3) instead of floor(2n/3)+1 (3 of 3): as safe against fewer than a
   third faulty places, and one phone of another view no longer blocks a network of three;
3. so the majority's certificate replaces an island's own (fork choice), and an island that voted nothing takes it.
Every test here was RED on 0.99 (01d9390) where it touches the old behaviour.

python -I -X utf8 -m unittest discover -s tests -p test_round_island.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import lottery, notary, reward, rounds as roundsmod, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_audit_gaps import FakeNode, ROUND_S, beacon_pairs, feed, fund, genesis, lap_end, steps, ticket, two_phase  # noqa: E402

S = 5


def place_nodes(g, n, s=S):
    """n nodes with a chip place each (lab places), rounds of the network, clocks late in a lap of round s."""
    nodes = [FakeNode(g) for _ in range(n)]
    places = {x.account.id: f"L:chip-{i}" for i, x in enumerate(nodes)}
    Rs = []
    for x in nodes:
        R = roundsmod.Rounds(x)
        R.place_of = places.get
        R.now = lambda t=None: s + 2
        R.clock = lap_end(R, s)
        Rs.append(R)
    return nodes, places, Rs


def minted(node):
    return sorted((q["to"], q["amount"], q["counter"]) for q in node.ledger.entries() if reward.is_rule(q))


def by_draw(Rs, s):
    """The Rounds in the order of their proposer times in the lap of their clocks (the order the slots take; since 0.101
    every lap after the first draws anew, task 1999)."""
    return sorted(Rs, key=lambda R: roundsmod.slot_order(R.slot_key(s, R.k.account.id, R.lap(s))))


def holds(R, cert, s=S):
    """R holds a certificate of round s for `cert`'s body: taken now, or assembled from its own vote already (since task
    dc24 a place whose vote reaches the threshold certifies at once, so the proposer's copy is «held already»)."""
    R.take_round_cert(cert)
    return s in R.certs and R.digest(R.certs[s]["round"]) == R.digest(cert["round"])


def heard_ticket(R, q, r):
    """Round r is when this node heard the wage ticket q (audit K1): absorbed and noted."""
    R.k.ledger.absorb_list([q])
    R.heard[f"{q['from']}:{q['counter']}"] = r


class Threshold(unittest.TestCase):
    def test_at_least_two_thirds_of_the_places(self):
        # one place: threshold MIN_PLACES = 2, unreachable alone (task 0242: «1 of 1» let an island certify and checkpoint)
        for n, want in ((1, 2), (2, 2), (3, 2), (4, 3), (5, 4), (6, 4), (7, 5), (9, 6), (10, 7)):
            com = roundsmod.PlaceCommittee("net", 1, {f"a{i}": f"L:{i}" for i in range(n)})
            self.assertEqual((com.total, com.threshold), (n, want), f"{n} places")
            self.assertEqual(com.lone, n < roundsmod.MIN_PLACES)
            # two certificates of one round would need two sets of `want` places: they share at least n/3 of them, one
            # of them honest while fewer than a third are faulty, and an honest place never signs two digests in a slot
            self.assertGreater(2 * want - n, (n - 1) // 3, f"{n} places: quorums intersect in more than a third")

    def test_the_stake_committee_keeps_more_than_two_thirds(self):
        com = notary.Committee("net", 1, {"a": 1, "b": 1, "c": 1})
        self.assertEqual(com.threshold, 3, "payments: more than 2/3 of the stake (owner 14.12.2026 21:21), unchanged")


class TwoPlacesRound11(unittest.TestCase):
    """Round 11 of generalprobe 6: two places, each voted for its own body first («1 of 2 places on my inputs»), the
    round stayed open for a day. Here the first proposer's body holds a ticket the other place heard late."""

    def _two(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        first, second = by_draw(Rs, S)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
        heard_ticket(first, q, S)        # in time here
        heard_ticket(second, q, S + 1)   # late there (a parked ticket, a dropped forward): its body has no ticket
        for R in Rs:
            R.settle(S)
        self.assertEqual(len(first.open[S]["tickets"]), 1)
        self.assertEqual(second.open[S]["tickets"], [])
        self.assertNotEqual(first.digest(first.open[S]), second.digest(second.open[S]), "two views (that is the point)")
        return nodes, first, second, q

    def test_the_first_proposer_locks_nobody_and_the_second_body_certifies(self):
        nodes, first, second, q = self._two()
        prop, pres, votes, cert = steps(first, [second], S, tickets=[q])
        self.assertIsNotNone(prop)
        self.assertEqual(len(pres), 1, "the other place cannot verify the body (its ticket was late there)")
        self.assertEqual(votes, [], "no polka, no binding vote: the proposer is NOT stuck on its own body (0.99: it was)")
        self.assertIsNone(cert)
        self.assertIsNone(first.lock_of(S))
        self.assertIn("not heard in time", second.k.events[-1][1])
        # the second place's slot: its body (without the ticket) verifies at the first place, which prevotes and votes
        prop, pres, votes, cert = steps(second, [first], S)
        self.assertEqual(len(pres), 2)
        self.assertEqual(len(votes), 2)
        self.assertIsNotNone(cert, "two of two places certify the second body")
        self.assertEqual(cert["slot"], prop["slot"])
        for R in (first, second):
            self.assertTrue(holds(R, cert))
            self.assertNotIn(S, R.open)
        self.assertEqual(minted(nodes[0]), minted(nodes[1]))
        self.assertEqual(first.lock_of(S)["digest"], second.digest(cert["round"]))

    def test_an_ask_of_the_one_step_form_gets_no_vote(self):
        nodes, first, second, q = self._two()
        body = second.open[S]
        old = notary.sign_vote(second.k.account, second.network, second.epoch(S), roundsmod.round_rid(S), second.digest(body))
        self.assertIsNone(first.vote_for(S, body, old), "a 0.99 ask: no slot, no polka, no binding vote")
        self.assertIsNone(first.answer(S, {"body": body, "pv": old, "reveals": second.evidence(S, body)}))
        self.assertIsNone(first.lock_of(S))


class ThreePlacesOneAway(unittest.TestCase):
    """Rounds 23-151 of generalprobe 6: three places, one (the Phone A) of another view for good; the other two agreed
    and still nothing was certified (3 of 3 were needed). Now 2 of 3 certify and the third mints the certified body."""

    def _three(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        A, B, C = Rs
        for R in (A, B):   # C's commitment reached A and B late (as history, in round S+2): C is no revealer of their
            feed(R, pairs[:2])   # bodies, but a place of the round's committee (`seen`)
            R._take(pairs[2][0], None, history=True)
            R._take(pairs[2][1], None, history=True)
        feed(C, pairs)     # C heard everything in time: its body holds its own reveal
        for R in Rs:
            R.settle(S)
        self.assertEqual(len(A.open[S]["relays"]), 2)
        self.assertEqual(len(C.open[S]["relays"]), 3)
        self.assertEqual(A.round_committee(S, A.open[S]).total, 3, "C revealed, it counts for the committee everywhere")
        return nodes, A, B, C

    def test_two_of_three_certify_and_the_third_takes_the_certificate(self):
        nodes, A, B, C = self._three()
        # C refuses the others' body (G1: its own timely reveal is left out) and they refuse C's (a commitment not
        # heard in time): with 3 of 3 (0.99) this round stayed open for ever
        self.assertEqual(C.incompatible(S, A.open[S]), "my own reveal is left out")
        C.catch_up(S, A.open[S], A.evidence(S, A.open[S]), [])
        self.assertEqual(A.incompatible(S, C.open[S]), "a commitment not heard in time here")
        order = by_draw([A, B, C], S)
        certs = [two_phase(R, [x for x in (A, B, C) if x is not R], S) for R in order]
        good = [c for c in certs if c]
        self.assertTrue(good)
        self.assertEqual(len({A.digest(c["round"]) for c in good}), 1, "one body certifies: the one two places could verify "
                         "(a locked proposer proposes that body again in its own slot: the same body, never another)")
        self.assertIsNone(certs[order.index(C)], "C's body (its own reveal in it) gets no certificate")
        cert = good[0]
        self.assertEqual(len(cert["votes"]), 2)
        self.assertEqual(sorted(cert["round"]["relays"]), sorted(x.account.id for x in nodes[:2]))
        for R in (A, B, C):
            self.assertTrue(holds(R, cert), (R.k.events[-1][1], S in R.pending))
            self.assertNotIn(S, R.open)
        self.assertEqual(minted(nodes[2]), minted(nodes[0]), "the third mints the certified body, not its own view")
        self.assertEqual(len({x.ledger.total_supply() for x in nodes}), 1)
        self.assertEqual(C.inputs[S]["how"], "certified")

    def test_the_lone_view_never_certifies_alone(self):
        nodes, A, B, C = self._three()
        cert = two_phase(C, [A, B], S)
        self.assertIsNone(cert, "1 of 3 is no polka")
        self.assertIsNone(C.lock_of(S))
        self.assertEqual(minted(nodes[2]), [])


class IslandComesBack(unittest.TestCase):
    """The phone A phone: a day alone behind CGNAT, it derived its own rounds (1 of 1 in its view), staked the money and
    paid tickets from it. Since task 0242 (0.179) an island of one place certifies NOTHING (its committee is `lone`, the
    threshold stays at two places): its rounds wait open, no money is minted alone. When it is linked again, the
    majority's certificates (2 of 3) are taken, nothing stays open, and the next round certifies with all three."""

    def _run_round(self, s, group, R_all):
        """Round s on the Rounds of `group` (they see each other's beacons only): settle, certify in the two steps."""
        net = group[0].network
        pairs = beacon_pairs(net, [R.k.account for R in group], s + 1)
        for R in group:
            feed(R, pairs)
        for R in R_all:
            R.now = lambda t=None, s=s: s + 2
            R.clock = lap_end(R, s)
        for R in group:
            R.settle(s)
        for P in by_draw(group, s):
            cert = two_phase(P, [R for R in group if R is not P], s)
            if cert:
                for R in group:
                    R.take_round_cert(cert)
                return cert
        return None

    def test_the_island_certifies_nothing_alone_and_takes_the_majority(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        A, B, C = Rs
        alone, together = [], []
        for s in (S, S + 1, S + 2):   # C is cut off: it sees only itself, A and B see each other
            together.append(self._run_round(s, [A, B], Rs))
            alone.append(self._run_round(s, [C], Rs))
        self.assertTrue(all(together))
        self.assertEqual([len(c["votes"]) for c in together], [2, 2, 2])
        self.assertEqual(alone, [None, None, None], "alone, the island certifies nothing (0.178: its own rounds, 1 of 1)")
        self.assertEqual(sorted(C.open), [S, S + 1, S + 2], "its rounds wait open")
        self.assertEqual(minted(nodes[0]), minted(nodes[1]))
        self.assertEqual(minted(nodes[2]), [], "the island minted nothing to itself")
        self.assertEqual(nodes[2].ledger.available(), 0, "no island money to stake or to pay with")
        # linked again: the certificates travel (new link: every certificate, mesh/rounds.on_link)
        for s, cert in zip((S, S + 1, S + 2), together):
            self.assertTrue(C.take_round_cert(cert), "the majority's certificate (2 of 3) is taken")
            self.assertEqual(C.k.events[-1][2].get("how"), "certified", C.k.events[-1][1])
        for R in Rs:
            self.assertEqual(R.open, {}, "nothing stays open")
            self.assertEqual(R.pending, {})
        self.assertEqual(minted(nodes[2]), minted(nodes[0]), "the island holds the majority's rounds now")
        self.assertEqual(len({x.ledger.total_supply() for x in nodes}), 1, "one circulation")
        # the next round, all three together: 3 of 3
        cert = self._run_round(S + 3, [A, B, C], Rs)
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 3)
        for R in Rs:
            self.assertEqual(R.open, {})
        self.assertEqual(minted(nodes[2]), minted(nodes[0]))
        self.assertEqual(minted(nodes[1]), minted(nodes[0]))

    def test_an_island_that_voted_nothing_takes_the_majority_certificate(self):
        # the Phone A's rounds 23-151: it saw the others' beacons (3 places in its view) but voted for nothing (no polka
        # for anybody); the majority's 2 of 3 is enough here now (0.99: 2 of 3 waited in `pending` for ever)
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        A, B, C = Rs
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        P = by_draw([A, B], S)[0]
        cert = two_phase(P, [R for R in (A, B) if R is not P], S)   # C is not reached by the ask
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert["votes"]), 2)
        for R in (A, B):
            self.assertTrue(holds(R, cert))
        self.assertEqual(C.round_committee(S, C.open[S]).total, 3)
        self.assertTrue(C.take_round_cert(cert))
        self.assertEqual(C.open, {})
        self.assertEqual(minted(nodes[2]), minted(nodes[0]))


class LockRule(unittest.TestCase):
    """Tendermint's lock: a place that voted stays on its body until a polka for another one from a later slot shows
    that two thirds can verify that one; it never acts in a slot below the last one it acted in."""

    def _three_views(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        P1, P2, P3 = by_draw(Rs, S)
        h = SigningKey()
        for x in nodes:
            fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
        heard_ticket(P1, q, S)
        heard_ticket(P2, q, S)
        heard_ticket(P3, q, S + 1)   # the last proposer heard the ticket late: its body has none
        for R in Rs:
            R.settle(S)
        return nodes, P1, P2, P3, q

    def test_a_vote_locks_and_only_a_later_polka_unlocks(self):
        nodes, P1, P2, P3, q = self._three_views()
        # step 1 of P1: P1 and P2 can verify X (the body with the ticket), P3 not
        prop = P1.propose(S)
        X, slot1 = prop["body"], prop["slot"]
        P2.catch_up(S, X, P1.evidence(S, X), [q])
        P3.catch_up(S, X, P1.evidence(S, X), [q])
        pre2 = P2.prevote_for(S, X, prop["pv"], slot1)
        self.assertIsNotNone(pre2)
        self.assertIsNone(P3.prevote_for(S, X, prop["pv"], slot1))
        polka_x = P1.polka(S, slot1, X, [prop["pv"], pre2])
        self.assertIsNotNone(polka_x, "2 of 3 can verify X")
        # step 2 reaches only P1 itself (the ask to P2 is lost): P1 is locked on X, P2 is not
        v1 = P1.commit(S, slot1, X, polka_x)
        self.assertIsNotNone(v1)
        self.assertEqual(P1.lock_of(S)["slot"], slot1)
        self.assertIsNone(P2.lock_of(S))
        self.assertIsNone(P1.certificate(S, slot1, X, [v1]), "1 of 3 is no certificate")
        # P3's slot (later in the lap): its body Y has no ticket, so P2 can verify it and prevotes; P1, locked on X,
        # does not (the ask carries no polka for Y)
        prop3 = P3.propose(S)
        Y, slot3 = prop3["body"], prop3["slot"]
        self.assertNotEqual(P3.digest(Y), P1.digest(X))
        self.assertGreater(roundsmod.slot_order(slot3), roundsmod.slot_order(slot1))
        self.assertIsNone(P1.prevote_for(S, Y, prop3["pv"], slot3), "locked on X: no prevote for Y without a polka")
        self.assertIn("locked", P1.k.events[-1][1])
        pre2y = P2.prevote_for(S, Y, prop3["pv"], slot3)
        self.assertIsNotNone(pre2y)
        polka_y = P3.polka(S, slot3, Y, [prop3["pv"], pre2y])
        self.assertIsNotNone(polka_y, "2 of 3 can verify Y")
        # with the polka for Y from a later slot P1's lock moves: it prevotes and votes Y
        self.assertIsNone(P1.prevote_for(S, Y, prop3["pv"], slot3, unlock=polka_x), "a polka for another body unlocks nothing")
        self.assertIsNotNone(P1.prevote_for(S, Y, prop3["pv"], slot3, unlock=polka_y))
        v3 = P3.commit(S, slot3, Y, polka_y)
        v2 = P2.vote_for(S, Y, v3, slot3, polka_y)
        v1y = P1.vote_for(S, Y, v3, slot3, polka_y)
        self.assertTrue(v3 and v2 and v1y)
        self.assertEqual(P1.lock_of(S)["slot"], slot3)
        cert = P3.certificate(S, slot3, Y, [v3, v2, v1y])
        self.assertEqual(len(cert["votes"]), 3)
        # safety: X can never be certified now (P2 and P3 never voted for it, and P1 cannot go back to slot 1)
        self.assertIsNone(P2.vote_for(S, X, v1, slot1, polka_x), "a slot below the last one acted in")
        self.assertIsNone(P1.propose(S), "P1's own slot of this lap lies behind: nothing until the next lap")
        for R in (P1, P2, P3):
            self.assertTrue(holds(R, P3.seal(cert)))   # P1 and P2 certified Y with their own vote already (task dc24)
        self.assertEqual(len({str(minted(x)) for x in nodes}), 1)

    def test_a_locked_proposer_proposes_its_lock_and_the_next_lap_brings_a_new_slot(self):
        nodes, P1, P2, P3, q = self._three_views()
        P2._certify_now = lambda *a, **k: None   # since task dc24 two of three votes certify at once; the lock alone is looked at here
        prop = P1.propose(S)
        X, slot1 = prop["body"], prop["slot"]
        P2.catch_up(S, X, P1.evidence(S, X), [q])
        polka_x = P1.polka(S, slot1, X, [prop["pv"], P2.prevote_for(S, X, prop["pv"], slot1)])
        P2.vote_for(S, X, P1.commit(S, slot1, X, polka_x), slot1, polka_x)
        self.assertEqual(P2.lock_of(S)["digest"], P1.digest(X))
        # P2 later proposes: not its own view but the body of its lock, with the polka that justified it
        prop2 = P2.propose(S)
        self.assertEqual(P2.digest(prop2["body"]), P1.digest(X))
        self.assertEqual(prop2["unlock"], polka_x)
        # the clock moves one lap on: P1 gets a new slot, ordered after every slot of the lap before
        later = P1.clock() + ROUND_S
        for R in (P1, P2, P3):
            R.clock = lambda later=later: later
        prop_again = P1.propose(S)
        self.assertIsNotNone(prop_again)
        self.assertGreater(roundsmod.slot_order(prop_again["slot"]), roundsmod.slot_order(P3.slot_key(S, P3.k.account.id, P1.lap(S) - 1)))
        self.assertEqual(P1.digest(prop_again["body"]), P1.digest(X), "locked: the same body again")
        # a slot of a lap that has not begun is refused
        ahead = P1.slot_key(S, P1.k.account.id, P1.lap(S) + 1)
        self.assertFalse(P1.may_propose(S, P1.k.account.id, slot=ahead))

    def test_the_state_survives_a_restart(self):
        nodes, P1, P2, P3, q = self._three_views()
        prop = P1.propose(S)
        X, slot1 = prop["body"], prop["slot"]
        P2.catch_up(S, X, P1.evidence(S, X), [q])
        polka_x = P1.polka(S, slot1, X, [prop["pv"], P2.prevote_for(S, X, prop["pv"], slot1)])
        v1 = P1.commit(S, slot1, X, polka_x)
        P1.save()
        R = roundsmod.Rounds(P1.k)
        R.place_of = P1.place_of
        R.now, R.clock = P1.now, P1.clock
        self.assertEqual(R.lock_of(S)["digest"], P1.digest(X), "the lock survives a restart")
        self.assertEqual(R.votes[S]["vote"][slot1], v1, "the vote too (never two digests in one slot)")


if __name__ == "__main__":
    unittest.main()
