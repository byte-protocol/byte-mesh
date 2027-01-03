"""Audit dc24 of the round consensus (25.12.2026, docs/REWARD.md §28): correctness, liveness and determinism fixes of
mesh/rounds.py, no money rule touched.

A. Binding votes of the threshold are a certificate whoever holds them (`Rounds._certify_now`, the lock keeps the
   proposer's vote `pv`, a locked place asks again in its lock slot: Node._round_round); a second DIFFERENT commitment of
   one account is kept as evidence (`lottery.Beacon.double_commits`, `Rounds.equivocations`).
B. Two FULL certificates of one round: every node ranks them alike (more distinct places, then the smaller digest of
   the body, `Rounds._rank`); the places that signed both are evidence (`double_votes`).
C. The vote request carries the records a place may lack by gossip (`Rounds.ask_records`: attestations, TPM bindings,
   fee bundles), `catch_up` takes them before `incompatible` judges.
D. The certificate archive is loaded whatever happened to rounds.json (`Rounds._load`).
E. A certificate over a ledger that holds another body's receipts without a certificate replaces them (`_holds_other_body`).
F. The resend of the reveals of r-1 goes as history (`_resend`): as live messages they were refused everywhere.
G. The chip-signature cache forgets an account whose attestation record changed (`forget_chip`).
H. A live commitment arriving in the first COMMIT_GRACE_S of its own round counts as heard in the round before (local
   tolerance), and the own reveal waits twice that long (`_publish`).

python -I -X utf8 -m unittest discover -s tests -t . -p test_audit_dc24_rounds.py
"""
import base64
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from mesh import attest, lottery, notary, rounds as roundsmod, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attest import b64, make_chain  # noqa: E402
from tests.test_audit_gaps import FakeNode, ROUND_S, beacon_pairs, feed, fund, genesis, ticket, two_phase  # noqa: E402
from tests.test_round_island import S, by_draw, heard_ticket, minted, place_nodes  # noqa: E402


class FakeLink:
    def __init__(self, lid="l1"):
        self.id = lid
        self.out = []

    def send(self, m):
        self.out.append(m)


def sign_for(R, s, slot, body, binding):
    """A vote the Rounds object itself would never sign (a dishonest proposer's second digest in one slot)."""
    rid = roundsmod.round_rid(s, slot) if binding else notary.round_pre_rid(s, slot)
    return notary.sign_vote(R.k.account, R.network, R.epoch(s), rid, R.digest(body))


def split_views(n=3):
    """n places; the ticket of a stranger is in time at every place but the last (its body has no ticket)."""
    g = genesis()
    nodes, places, Rs = place_nodes(g, n)
    pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
    for R in Rs:
        feed(R, pairs)
    h = SigningKey()
    for x in nodes:
        fund(x.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
    q = ticket(h, g["network"], S, 1, lottery.MIN_LOT)
    order = by_draw(Rs, S)
    for R in order[:-1]:
        heard_ticket(R, q, S)
    heard_ticket(order[-1], q, S + 1)
    for R in Rs:
        R.settle(S)
    return g, nodes, places, order, q


def two_certs_of_one_slot():
    """The §24 attack: M (first by draw) shows body X (with the ticket) to A and body Y (B's own view, no ticket) to B
    in ONE slot, collects {M, A} and {M, B} and withholds both. Returns (nodes, places, M, A, B, cert_X, cert_Y)."""
    g, nodes, places, order, q = split_views(3)
    M, A, B = order
    prop = M.propose(S)
    X, slot = prop["body"], prop["slot"]
    A.catch_up(S, X, M.evidence(S, X), [q])
    polka_x = M.polka(S, slot, X, [prop["pv"], A.prevote_for(S, X, prop["pv"], slot)])
    assert polka_x is not None
    pv_x = M.commit(S, slot, X, polka_x)
    assert A.vote_for(S, X, pv_x, slot, polka_x) is not None
    Y = B.open[S]
    assert B.digest(Y) != M.digest(X)
    pre_my = sign_for(M, S, slot, Y, binding=False)
    polka_y = B.polka(S, slot, Y, [pre_my, B.prevote_for(S, Y, pre_my, slot)])
    assert polka_y is not None
    pv_y = sign_for(M, S, slot, Y, binding=True)
    assert B.vote_for(S, Y, pv_y, slot, polka_y) is not None
    return nodes, places, M, A, B, A.certs.get(S), B.certs.get(S)


class ASelfAssembledCertificate(unittest.TestCase):
    def test_one_withholding_proposer_cannot_stall_the_round_when_two_of_three_voted(self):
        nodes, places, M, A, B, cert_x, cert_y = two_certs_of_one_slot()
        # before task dc24: A and B locked, each with 1 of 3 own votes, M holds both certificates and says nothing: open for good
        self.assertIsNotNone(cert_x, "A holds a certificate: the proposer's vote and its own are two of three")
        self.assertIsNotNone(cert_y, "B too")
        self.assertEqual(A.k.events[-1][2].get("how"), "self_certified", A.k.events[-1][1])
        self.assertEqual(A.lock_of(S)["pv"]["notary"], M.k.account.id, "the lock keeps the proposer's binding vote")
        self.assertEqual(A.drain_certs(), [cert_x], "the node drains and spreads it")
        self.assertEqual(A.drain_certs(), [])
        self.assertFalse(A.first_sight(cert_x), "spread once by the drain, not again when it comes back")
        self.assertNotIn(S, A.open)
        self.assertNotIn(S, B.open)
        # the two honest places meet: both end with the same certificate and the same money (B)
        A.take_round_cert(cert_y)
        B.take_round_cert(cert_x)
        self.assertEqual(A.digest(A.certs[S]["round"]), B.digest(B.certs[S]["round"]))
        self.assertEqual(minted(A.k), minted(B.k))

    def test_a_locked_place_asks_again_in_its_lock_slot_and_assembles_the_certificate(self):
        # four places, threshold three: no single voter completes the certificate with the proposer's vote alone
        g = genesis()
        nodes, places, Rs = place_nodes(g, 4)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        M, A, B, C = by_draw(Rs, S)
        prop = M.propose(S)
        X, slot = prop["body"], prop["slot"]
        pres = [prop["pv"]] + [R.prevote_for(S, X, prop["pv"], slot) for R in (A, B, C)]
        polka = M.polka(S, slot, X, pres)
        pv = M.commit(S, slot, X, polka)
        vA = A.vote_for(S, X, pv, slot, polka)
        vB = B.vote_for(S, X, pv, slot, polka)   # C never gets step 2; M collects A and B and withholds the certificate
        self.assertTrue(vA and vB)
        self.assertEqual(A.certs, {})
        self.assertEqual(B.certs, {})
        lock = A.lock_of(S)
        self.assertEqual(lock["pv"], pv)
        # what Node._round_round sends for a lock with `pv`: the ask in the LOCK slot with the proposer's vote and polka
        ask = {"rc": S, "body": lock["body"], "slot": lock["slot"], "pv": lock["pv"], "polka": lock["polka"],
               "reveals": A.evidence(S, lock["body"])}
        got = [B.answer(S, ask), C.answer(S, ask)]
        self.assertEqual(got[0], vB, "the locked place returns its stored vote")
        self.assertIsNotNone(got[1], "a place that never saw step 2 votes now")
        cert = A._certify_now(S, lock["slot"], lock["body"], [pv, vA] + got)
        self.assertIsNotNone(cert)
        self.assertGreaterEqual(len(cert["votes"]), 3)
        self.assertIn(S, A.certs)
        for R in (B, C, M):
            R.take_round_cert(cert)
            self.assertEqual(R.digest(R.certs[S]["round"]), A.digest(X))
        self.assertEqual(len({str(minted(x)) for x in nodes}), 1)

    def test_a_second_different_commitment_is_recorded_as_evidence(self):
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        k = SigningKey()
        r = S + 1
        c1 = lottery.commit(k, g["network"], r, secrets.token_bytes(32))
        c2 = lottery.commit(k, g["network"], r, secrets.token_bytes(32))
        self.assertTrue(R._take(c1, r - 1))
        self.assertFalse(R._take(c2, r - 1), "the second one is no new message here")
        self.assertEqual(R.beacon.commits[r][k.id]["c"], c1["c"], "which commitment counts is unchanged: the first")
        self.assertEqual(R.beacon.double_commits[(r, k.id)], [c1, c2])
        eq = R.equivocations()
        self.assertEqual([(x["kind"], x["round"], x["account"]) for x in eq], [("commit", r, k.id)])
        st = R.status()
        self.assertEqual(st["equivocations"], 1)
        self.assertEqual(st["equivocation_list"][0]["c"], [c1["c"], c2["c"]])
        self.assertFalse(R._take(c1, r - 1))
        self.assertEqual(len(R.beacon.double_commits), 1, "the same commitment again is no equivocation")


class BDeterministicChoice(unittest.TestCase):
    def test_two_full_certificates_in_opposite_order_end_the_same(self):
        nodes, places, M, A, B, cert_x, cert_y = two_certs_of_one_slot()
        pairs = []
        for r in range(S - 1, S + 2):
            for R in (M, A, B):
                m = R.msgs.get(r, {}).get(R.k.account.id, {})
                pairs += [x for x in (m.get("c"), m.get("v")) if x]
        watchers = []
        for _ in range(2):   # two nodes of the full view, no place (a laptop): they only mint what is certified
            x = FakeNode(M.k.ledger.g)
            R = roundsmod.Rounds(x)
            R.place_of = places.get
            R.now = lambda t=None: S + 2
            for m in sorted(pairs, key=lambda m: (m["round"], 0 if "c" in m else 1)):
                R._take(m, m["round"] - 1 if "c" in m else m["round"])
            watchers.append(R)
        D, E = watchers
        self.assertTrue(D.take_round_cert(cert_x))
        first_x = D.take_round_cert(cert_y)
        self.assertTrue(E.take_round_cert(cert_y))
        first_y = E.take_round_cert(cert_x)
        self.assertNotEqual(first_x, first_y, "exactly one of them replaced what it held")
        self.assertEqual(D.digest(D.certs[S]["round"]), E.digest(E.certs[S]["round"]), "the same certificate everywhere")
        self.assertEqual(minted(D.k), minted(E.k), "the same rule receipts")
        self.assertEqual(D.k.ledger.total_supply(), E.k.ledger.total_supply())
        # the choice: both have two places, so the smaller digest of the round body wins
        want = min((D.digest(c["round"]) for c in (cert_x, cert_y)))
        self.assertEqual(D.digest(D.certs[S]["round"]), want)
        for R in (D, E):
            eq = [x for x in R.equivocations() if x["kind"] == "vote"]
            self.assertEqual(len(eq), 1, "the place that signed both bodies in one slot is evidence")
            self.assertEqual(eq[0]["place"], places[M.k.account.id])
            self.assertEqual(eq[0]["round"], S)
            self.assertEqual(R.status()["equivocations"], 1)
        self.assertFalse(D.take_round_cert(cert_x if D.certs[S] is not cert_x else cert_y), "the loser never comes back")

    def test_more_places_win_before_the_digest(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        P = by_draw(Rs, S)[0]
        full = two_phase(P, [R for R in Rs if R is not P], S)
        self.assertEqual(len(full["votes"]), 3)
        com = P.round_committee(S, full["round"])
        two = dict(full, votes=full["votes"][:2])
        self.assertTrue(notary.check_cert(two, com), "two of three is full as well")
        self.assertGreater(P._rank(full, com), P._rank(two, com))
        self.assertEqual(P._rank(full, com)[0], 3)


class CRecordsTravelWithTheAsk(unittest.TestCase):
    def test_a_place_known_only_to_the_proposer_is_verified_from_the_ask(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        P, V, W = Rs
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
        known_at_v = {a: p for a, p in places.items() if a != W.k.account.id}   # W's attestation record never reached V
        V.place_of = known_at_v.get
        taken = []

        def take_attest(recs):
            n = 0
            for r in recs:
                if r.get("account") in places and r["account"] not in known_at_v:
                    known_at_v[r["account"]] = r["place"]
                    taken.append(r["account"])
                    n += 1
            return n
        V.take_attest = take_attest
        P.attest_records = lambda accounts: [{"account": a, "place": places[a]} for a in accounts if a in places]
        for R in Rs:
            R.settle(S)
        body = P.open[S]
        self.assertEqual(V.incompatible(S, body), "places", "before: refused for good while the proposer held the record")
        self.assertEqual(V.round_committee(S, body).total, 2)
        recs = P.ask_records(S, body)
        self.assertEqual([r["account"] for r in recs["attest"]], sorted(places))
        self.assertNotIn("tpm", recs)
        self.assertNotIn("fees", recs)
        prop = P.propose(S)
        ask = dict(prop, rc=S, reveals=P.evidence(S, body), **recs)
        v = V.answer(S, ask)
        self.assertIsNotNone(v, "verified from the ask and prevoted")
        self.assertEqual(taken, [W.k.account.id])
        self.assertEqual(V.incompatible(S, body), "")
        self.assertEqual(V.round_committee(S, body).total, 3)

    def test_records_of_the_ask_are_taken_once_and_junk_is_skipped(self):
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        got = []
        R.take_attest = lambda recs: got.extend(recs) or len(recs)
        self.assertTrue(R._take_records(attest=[{"account": "a" * 64}, 5, None], tpm=[7], fees=["x"]))
        self.assertEqual(got, [{"account": "a" * 64}])
        self.assertFalse(R._take_records())


class DArchiveAlwaysLoaded(unittest.TestCase):
    def _certified(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        P = by_draw(Rs, S)[0]
        cert = two_phase(P, [R for R in Rs if R is not P], S)
        for R in Rs:
            R.take_round_cert(cert)
            self.assertIn(S, R.certs)
            R.save()
        return nodes, places, Rs, cert

    def _reload(self, node, places):
        R = roundsmod.Rounds(node)
        R.place_of = places.get
        R.now = lambda t=None: S + 2
        return R

    def test_the_archive_is_loaded_when_rounds_json_is_missing_corrupt_or_foreign(self):
        nodes, places, Rs, cert = self._certified()
        R0 = Rs[0]
        self.assertTrue(os.path.exists(R0.cert_path))
        os.remove(R0.path)
        R = self._reload(nodes[0], places)
        self.assertIn(S, R.certs, "missing rounds.json: before, the archive was skipped too")
        self.assertEqual(R.cert_digest(R.certs[S]), R.cert_digest(cert))
        with open(R0.path, "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertIn(S, self._reload(nodes[0], places).certs, "corrupt rounds.json")
        with open(R0.path, "w", encoding="utf-8") as f:
            f.write('{"network": "another"}')
        self.assertIn(S, self._reload(nodes[0], places).certs, "rounds.json of another network")

    def test_heal_and_settle_see_the_archive_without_rounds_json(self):
        nodes, places, Rs, cert = self._certified()
        os.remove(Rs[1].path)
        R = self._reload(nodes[1], places)
        self.assertEqual(R.settle(S), [])
        self.assertNotIn(S, R.open, "a certified round is not opened again")
        self.assertEqual(R.heal_minted(), 0, "the ledger is complete; before, nothing was known to heal")


class ELedgerHoldsAnotherBody(unittest.TestCase):
    def test_a_certificate_replaces_uncertified_receipts_of_another_body(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 3)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        A, B, C = by_draw(Rs, S)
        cert = two_phase(A, [B], S)
        self.assertIsNotNone(cert)
        A.take_round_cert(cert)
        # C's ledger holds the receipts of ANOTHER body of round S with no certificate (a lost archive after a wrong mint):
        # one relay fewer, so the same receipt numbers carry other amounts (with equal place lots the seed alone changes nothing)
        relays = cert["round"]["relays"][:2]
        other = dict(cert["round"], relays=relays, places={a: p for a, p in cert["round"]["places"].items() if a in relays})
        C.k.ledger.record_rule(C._derive(other))
        wrong = minted(C.k)
        self.assertTrue(wrong)
        self.assertNotEqual(wrong, minted(A.k))
        self.assertTrue(C.take_round_cert(cert))
        self.assertEqual(minted(C.k), minted(A.k), "before: record_rule skipped the held ids, C showed the certified body with the other body's money")
        self.assertEqual(C.k.ledger.total_supply(), A.k.ledger.total_supply())
        self.assertEqual(C.certs[S], cert)
        self.assertEqual([e[2].get("how") for e in C.k.events if e[2].get("how") in ("replaced", "certified")], ["replaced", "certified"])
        self.assertFalse(C.take_round_cert(cert), "held now")

    def test_a_complete_or_partial_mint_of_the_same_body_is_no_replacement(self):
        g = genesis()
        nodes, places, Rs = place_nodes(g, 2)
        pairs = beacon_pairs(g["network"], [x.account for x in nodes], S + 1)
        for R in Rs:
            feed(R, pairs)
            R.settle(S)
        A, B = by_draw(Rs, S)
        B._certify_now = lambda *a, **k: None   # B keeps no certificate here: the crash case below is built by hand
        cert = two_phase(A, [B], S)
        self.assertTrue(A.take_round_cert(cert))
        want = B._derive(cert["round"])
        B.k.ledger.record_rule(want[:1])   # half of the same body (a crash in the middle), no certificate
        self.assertEqual(B.certs, {})
        self.assertEqual(B._holds_other_body(S, cert["round"]), 0)
        self.assertTrue(B.take_round_cert(cert))
        self.assertEqual(minted(B.k), minted(A.k), "the missing half is minted, nothing taken back")
        self.assertNotIn("replaced", [e[2].get("how") for e in B.k.events])


class FResendAsHistory(unittest.TestCase):
    def test_the_receiver_takes_a_resent_reveal_of_the_round_before(self):
        g = genesis()
        R1, R2 = roundsmod.Rounds(FakeNode(g)), roundsmod.Rounds(FakeNode(g))
        k = SigningKey()
        r = S + 2
        (c, v), = beacon_pairs(g["network"], [k], r - 1)
        R1._take(c, r - 2)
        R1._take(v, r - 1)
        R2._take(c, r - 2)              # R2 missed the reveal (a dropped forward)
        self.assertFalse(R2._take(v, r), "as a live message in round r it is refused: that was the resend before")
        R1.now = R2.now = (lambda t=None: r)
        R2.settled = r - 3
        R1._resent = 0
        R1._resend(r)
        hist = [m for m in R1.k.sent if m.get("hist")]
        self.assertEqual(len(hist), 1)
        self.assertEqual([m["round"] for m in hist[0]["list"]], [r - 1])
        self.assertTrue(all(not m.get("hist") for m in R1.k.sent if m is not hist[0]))
        R2.on_message(FakeLink(), hist[0])
        self.assertEqual(R2.beacon.revealed(r - 1), [k.id], "taken by the history path")
        self.assertEqual(R2.k.sent[-1].get("hist"), True, "and passed on as history")


class GChipCacheFollowsTheRecord(unittest.TestCase):
    def test_the_cache_forgets_an_account_whose_record_changed(self):
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        phone = SigningKey()
        net = g["network"]
        chain1, roots, leaf1, root = make_chain(attest.challenge(net, phone.id))
        chip = make_chain.last_mid
        chain2, _, leaf2, _ = make_chain(attest.challenge(net, phone.id), root=root, mid=chip)
        book = attest.Book(net, None, roots)
        self.assertTrue(book.take(attest.sign_record(phone, net, b64(chain1), 1000)))
        R.place_of, R.chip_key_of = book.place_of, book.chip_key
        R.take_attest = lambda recs: sum(1 for x in recs if book.take(x))
        r = S + 1
        nonce = secrets.token_bytes(32)
        c, v = lottery.commit(phone, net, r, nonce), lottery.reveal(phone, net, r, nonce)
        for m, text in ((c, lottery.commit_text(c)), (v, lottery.reveal_text(v))):   # signed by the NEW leaf (after a re-install)
            m["chip"] = base64.b64encode(leaf2.sign(text, ec.ECDSA(hashes.SHA256()))).decode()
        R._take(c, r - 1)
        R._take(v, r)
        self.assertFalse(R._chip_signed(r, phone.id), "the old leaf did not sign these")
        self.assertIn((r, phone.id), R.chip_ok)
        rec2 = attest.sign_record(phone, net, b64(chain2), 2000)
        self.assertTrue(book.take(rec2))
        self.assertFalse(R._chip_signed(r, phone.id), "before: the cache answered for the old key")
        self.assertEqual(R.forget_chip([phone.id]), 1)
        self.assertTrue(R._chip_signed(r, phone.id))
        self.assertEqual(R.closing(r), [phone.id])
        # through the records of an ask or a certificate the cache is dropped by itself
        R.chip_ok[(r, phone.id)] = False
        R._take_records(attest=[rec2])
        self.assertTrue(R._chip_signed(r, phone.id))
        self.assertEqual(R.forget_chip([]), 0)


class HGraceAtTheRoundBoundary(unittest.TestCase):
    def test_a_commitment_in_the_first_seconds_of_its_round_counts_as_heard_before(self):
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        self.assertEqual(R.grace, min(roundsmod.COMMIT_GRACE_S, ROUND_S / 20))
        r = S + 2
        R.now = lambda t=None: r
        k1, k2, k3 = SigningKey(), SigningKey(), SigningKey()
        c1 = lottery.commit(k1, g["network"], r, secrets.token_bytes(32))
        c2 = lottery.commit(k2, g["network"], r, secrets.token_bytes(32))
        c3 = lottery.commit(k3, g["network"], r, secrets.token_bytes(32))
        R.wall = lambda: R.round_start(r) + R.grace * 0.5
        self.assertTrue(R._take(c1, r), "live, for the round that just began, inside the grace")
        self.assertTrue(R.beacon.in_time(r, k1.id))
        self.assertEqual(R.beacon.heard[(r, k1.id)], r - 1)
        R.wall = lambda: R.round_start(r) + R.grace * 1.5
        self.assertFalse(R._take(c2, r), "after the grace: late, as before")
        self.assertFalse(R.in_grace(r))
        self.assertTrue(R._take(c3, None, history=True), "history is kept as a message")
        self.assertFalse(R.beacon.in_time(r, k3.id), "but never in time: the grace is for LIVE messages only")

    def test_the_own_reveal_waits_twice_the_grace(self):
        g = genesis()
        n = FakeNode(g)
        R = roundsmod.Rounds(n)
        r = S + 2
        R.now = lambda t=None: r
        R.wall = lambda: R.round_start(r - 1) + 10 * R.grace
        out = R._publish(r - 1)   # the commitment for r, deep in round r-1
        self.assertEqual([m["round"] for m in out if "c" in m], [r])
        R.wall = lambda: R.round_start(r) + R.grace
        out = R._publish(r)
        self.assertEqual([m["round"] for m in out if "nonce" in m], [], "the reveal for r waits")
        R.wall = lambda: R.round_start(r) + 2 * R.grace
        out = R._publish(r)
        self.assertEqual([m["round"] for m in out if "nonce" in m], [r], "and goes out after 2 x the grace")


if __name__ == "__main__":
    unittest.main()
