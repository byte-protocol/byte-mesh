"""«committee:body» (task 0d72, 31.12.2026, docs/REWARD.md §40): the committee of a round certificate is the set of chip
places the BODY names, the same on every node.

Found live on 31.12.2026 (release watch run 20/21, network 09261068…): from round 361 on no round was certified for hours.
Five chip places, and every node counted the places IT had seen revealing in rounds s-1..s+1 (rounds.round_committee):
a certificate with three votes was final at a node that knew four places (3 of 4) and «pending» for ever at a node that
knew five (needs 4 of 5). The PC held 45 pending certificates, derived less reward, covered fewer stake statements,
hence another stake view, hence no quorum for the next round either. With the tag the body names every place of its
committee (`places`: the closing list and every chip place the proposer saw revealing in the window); a voter refuses a
body that leaves out a place IT saw or names a place it cannot check, but a certificate is checked against the body's
places only, so it counts everywhere or nowhere. A certificate whose body leaves out a place this node saw waits
DOUBT_ROUNDS for a stronger one (more places) and is taken all the same after that; two full certificates of one round
are ranked by distinct signing places as before (task dc24/4ce2).

python -X utf8 -m unittest tests.test_committee_body
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, reward, rounds as roundsmod  # noqa: E402
from tests.test_audit_gaps import FakeNode, ROUND_S, beacon_pairs, feed, lap_end, two_phase  # noqa: E402
import time  # noqa: E402

S = 5


def genesis(committee="body"):
    return fairnet.make("committee body", start=int(time.time()) - 100 * ROUND_S, round_s=ROUND_S, dev=True,
                        seed=None, commit=None, committee=committee)


def net_of(views, placed, committee="body", knows=None):
    """Nodes of one network, the accounts in `placed` hold a chip place; views(pairs) = the beacon pairs of round S+1 each
    node saw; knows = {node index: set of indexes whose place binding it holds} (default: everybody knows every place)."""
    g = genesis(committee)
    n = len(views(list(range(99))))
    nodes = [FakeNode(g) for _ in range(n)]
    places = {nodes[i].account.id: f"L:chip-{i}" for i in placed}
    relays = [nodes[i].account for i in placed]
    pairs = beacon_pairs(g["network"], relays, S + 1)
    Rs = []
    for i, (x, seen) in enumerate(zip(nodes, views(pairs))):
        R = roundsmod.Rounds(x)
        if knows and i in knows:
            sub = {nodes[j].account.id: places[nodes[j].account.id] for j in knows[i]}
            R.place_of = sub.get
        else:
            R.place_of = places.get
        feed(R, seen)
        R.now = lambda t=None: S + 2
        R.clock = lap_end(R, S)
        Rs.append(R)
    for R in Rs:
        assert R.settle(S) == [], "nobody mints its own view"
    return g, nodes, Rs, places


def collect(Rs, proposer, voters):
    return two_phase(Rs[proposer], [Rs[i] for i in voters], S)


def minted(node):
    return sorted((q["to"], q["amount"], q["counter"]) for q in node.ledger.entries() if reward.is_rule(q))


def later(R, rounds):
    R.now = lambda t=None, _r=S + 2 + rounds: _r


class TheTag(unittest.TestCase):
    def test_the_tag_sits_in_the_name_and_the_block_passes_every_check(self):
        g = genesis("body")
        self.assertIn(" | committee:body", g["name"])   # since 0.197 «price:fee» follows it (task 0d96)
        self.assertTrue(fairnet.committee_body(g))
        fairnet.check(g)
        self.assertFalse(fairnet.committee_body(genesis(None)))
        self.assertNotEqual(g["network"], genesis(None)["network"], "the tag is part of the network id")

    def test_the_command_line_cuts_the_tag_by_default(self):
        import tempfile
        from mesh import fairnet as fn
        out = os.path.join(tempfile.mkdtemp(prefix="cb-"), "g.json")
        self.assertEqual(fn._main(["new", "tag test", "--out", out, "--dev", "--round-s", "20"]), 0)
        self.assertTrue(fn.committee_body(fn.load(out)))
        out2 = os.path.join(os.path.dirname(out), "g2.json")
        self.assertEqual(fn._main(["new", "tag test", "--out", out2, "--dev", "--round-s", "20", "--committee", "seen"]), 0)
        self.assertFalse(fn.committee_body(fn.load(out2)))


class TheBodyNamesTheCommittee(unittest.TestCase):
    # five places; nodes 0 and 4 saw every reveal of round S+1, nodes 1-3 missed the fifth place's reveal
    VIEWS = staticmethod(lambda p: [p, p[:4], p[:4], p[:4], p])

    def test_without_the_tag_the_same_certificate_is_final_here_and_pending_there(self):
        g, nodes, Rs, places = net_of(self.VIEWS, placed=[0, 1, 2, 3, 4], committee=None)
        cert = collect(Rs, 1, [2, 3])
        self.assertIsNotNone(cert, "three of the four places the proposer saw sign")
        self.assertEqual(len(cert["votes"]), 3)
        self.assertEqual(len(cert["round"]["places"]), 4)
        self.assertTrue(Rs[2].take_round_cert(cert) or S in Rs[2].certs, "a node that saw four places: 3 of 4 is final")
        self.assertFalse(Rs[0].take_round_cert(cert), "a node that saw five places needs 4 of 5")
        later(Rs[0], 10)
        self.assertEqual(Rs[0].retry_pending(force=True), 0)
        self.assertIn(S, Rs[0].pending, "pending for ever: this is the stall of 31.12.2026")
        self.assertNotIn(S, Rs[0].certs)

    def test_with_the_tag_the_body_names_every_place_the_proposer_saw(self):
        g, nodes, Rs, places = net_of(self.VIEWS, placed=[0, 1, 2, 3, 4])
        self.assertEqual(sorted(Rs[1].body(S)["places"].values()), [f"L:chip-{i}" for i in range(4)])
        self.assertEqual(sorted(Rs[0].body(S)["places"].values()), [f"L:chip-{i}" for i in range(5)])
        com = Rs[0].round_committee(S, Rs[1].body(S))
        self.assertEqual((com.total, com.threshold), (4, 3), "the committee comes from the body, not from what I saw")
        com = Rs[1].round_committee(S, Rs[0].body(S))
        self.assertEqual((com.total, com.threshold), (5, 4))

    def test_with_the_tag_the_certificate_counts_the_same_everywhere(self):
        g, nodes, Rs, places = net_of(self.VIEWS, placed=[0, 1, 2, 3, 4])
        cert = collect(Rs, 1, [0, 2, 3, 4])
        self.assertIsNotNone(cert)
        self.assertEqual({v["notary"] for v in cert["votes"]}, {nodes[i].account.id for i in (1, 2, 3)},
                         "the two nodes that saw a fifth place give no vote to a body that leaves it out")
        texts = [t for k, t, kw in nodes[0].events if "a chip place seen here is left out" in t]
        self.assertTrue(texts, nodes[0].events)
        self.assertTrue(Rs[2].take_round_cert(cert) or S in Rs[2].certs, "a voter of the body takes it: 3 of 4")
        # node 0: the body leaves out a place it saw: doubt first (DOUBT_ROUNDS), then taken all the same
        self.assertFalse(Rs[0].take_round_cert(cert))
        self.assertIn(S, Rs[0].pending)
        later(Rs[0], roundsmod.DOUBT_ROUNDS)
        self.assertEqual(Rs[0].retry_pending(force=True), 1, "after the doubt the certificate is final here too")
        self.assertIn(S, Rs[0].certs)
        self.assertNotIn(S, Rs[0].pending)
        self.assertEqual(minted(nodes[0]), minted(nodes[2]))
        self.assertTrue(minted(nodes[0]))
        # node 4 the same; and nobody minted anything from an own view
        self.assertFalse(Rs[4].take_round_cert(cert))
        later(Rs[4], roundsmod.DOUBT_ROUNDS)
        self.assertEqual(Rs[4].retry_pending(force=True), 1)
        self.assertEqual(minted(nodes[4]), minted(nodes[2]))

    def test_a_place_this_node_cannot_check_gets_no_vote_and_the_certificate_waits_for_the_record(self):
        # node 2 does not hold the binding of place 3 (its attestation record never reached it)
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2, 3], knows={2: {0, 1, 2}})
        cert = collect(Rs, 0, [1, 2, 3])
        self.assertIsNotNone(cert)
        self.assertNotIn(nodes[2].account.id, {v["notary"] for v in cert["votes"]})
        self.assertTrue([t for k, t, kw in nodes[2].events if "a place unknown here" in t], nodes[2].events)
        self.assertFalse(Rs[2].take_round_cert(cert))
        later(Rs[2], 10)
        self.assertEqual(Rs[2].retry_pending(force=True), 0, "without the binding the certificate never counts")
        self.assertIn(S, Rs[2].pending)
        Rs[2].place_of = places.get   # the record arrives (a certificate carries the attestation records of its places)
        self.assertEqual(Rs[2].retry_pending(force=True), 1)
        self.assertTrue(Rs[1].take_round_cert(cert) or S in Rs[1].certs)
        self.assertEqual(minted(nodes[2]), minted(nodes[1]))
        self.assertTrue(minted(nodes[2]))

    def test_a_body_that_names_a_place_differently_is_refused_not_held(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p], placed=[0, 1, 2])
        cert = collect(Rs, 0, [1])
        self.assertIsNotNone(cert)
        wrong = dict(cert, round=dict(cert["round"], places=dict(cert["round"]["places"], **{nodes[2].account.id: "L:chip-9"})))
        self.assertFalse(Rs[2].take_round_cert(wrong))
        self.assertNotIn(S, Rs[2].pending)

    def test_an_island_certificate_yields_to_the_one_with_more_places_on_every_node(self):
        # the mainland (0, 1, 2) and the island (3, 4) saw only their own reveals; node 5 is a mainland node without a chip
        g, nodes, Rs, places = net_of(lambda p: [p[:3], p[:3], p[:3], p[3:], p[3:], p[:3]], placed=[0, 1, 2, 3, 4])
        island = collect(Rs, 3, [4])
        # a mainland node that hears the island first: doubt (it saw places the body leaves out), nothing is minted
        self.assertFalse(Rs[5].take_round_cert(island))
        self.assertIn(S, Rs[5].pending)
        self.assertEqual(minted(nodes[5]), [])
        main = collect(Rs, 0, [1, 2])
        self.assertIsNotNone(island)
        self.assertIsNotNone(main)
        self.assertEqual(len(island["round"]["places"]), 2)
        self.assertEqual(len(main["round"]["places"]), 3)
        # the island's certificate carried its reveals, so node 5 now knows five places and doubts the mainland's too;
        # after DOUBT_ROUNDS both are tried: the one with more signing places stays, on every node alike
        self.assertFalse(Rs[5].take_round_cert(main))
        self.assertEqual(len(Rs[5].pending[S]), 2)
        later(Rs[5], roundsmod.DOUBT_ROUNDS)
        Rs[5].retry_pending(force=True)
        self.assertNotIn(S, Rs[5].pending)
        self.assertEqual(Rs[5].cert_digest(Rs[5].certs[S]), Rs[5].cert_digest(main), "the island's stays out: fewer places")
        self.assertTrue(Rs[2].take_round_cert(main) or S in Rs[2].certs)
        self.assertFalse(Rs[2].take_round_cert(island))
        self.assertEqual(Rs[2].digest(Rs[2].certs[S]["round"]), Rs[2].digest(main["round"]), "the same body (its own copy has two votes)")
        self.assertEqual(minted(nodes[5]), minted(nodes[2]))
        # the island node holds its own and takes the one with more places when it hears it
        self.assertIn(S, Rs[4].certs)
        self.assertTrue(Rs[4].take_round_cert(main))
        self.assertEqual(Rs[4].cert_digest(Rs[4].certs[S]), Rs[4].cert_digest(main))
        self.assertEqual(minted(nodes[4]), minted(nodes[2]))
        # and a node of the island that hears the mainland LATE (after the doubt window) takes it too, never the other way
        self.assertTrue(Rs[3].take_round_cert(island) or S in Rs[3].certs, "the island's proposer takes its own")
        later(Rs[3], 10)
        self.assertTrue(Rs[3].take_round_cert(main))
        self.assertFalse(Rs[3].take_round_cert(island))
        self.assertEqual(minted(nodes[3]), minted(nodes[2]))


if __name__ == "__main__":
    unittest.main()
