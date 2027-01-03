"""The four critical gaps of the audit of 16.12.2026 (assistant reports/byte-audit-20261216, task c0eb), closed by task e6fa.
Every test here was RED on main 2892f1d (0.73) and is green with the fix; the attack numbers before/after are in
tests/sim_audit_gaps.py.

K1  wage tickets counted without a time check: a ticket paid AFTER the closing seed was public (round r+1) counted for
    round r, so whoever held three chip places ground a fresh account whose draw hit only his own places and paid a
    ticket of any size that came back to him in full (100 % of the relay pot). Now a ticket counts only when this node
    heard it in its own round (Rounds.heard, in_time), i.e. before seed_{r+1} can exist.
K2  the start share (everybody 0) went to chip places AND every account with a 0-stake statement: 999 free keys took
    99.9 % of the round. Now the start share goes to the chip places of the closing list only (owner 16.12. 13:52:
    no chip, no place, no start share); stakers with 0 take part in nothing.
K3  an Android place was a KEY, not a phone: any app on a locked phone could make any number of attested keys, and a key
    made once could be used from anywhere for ever. Now (a) only keys made by the app whose signing digest the genesis
    names give a place, and (b) the chip key must sign the beacon messages (commit and reveal) of every round it takes
    part in: the place lives only while that app runs with that key.
K4  every node minted from its own view of a round (reveals, tickets): two nodes that saw different reveals minted
    different receipts, for ever. Now, with confirmers, a round is minted only from the inputs the confirmers certified
    (round certificate, > 2/3 of the stake, like the checkpoint); a node whose own view differs mints the certified one.
    Since task da90 (generalprobe 4 split the ledger in the bootstrap) the voters are the round's CHIP PLACES, one chip
    = one vote, from round 0 on: there is no timing rule any more (tests/test_round_places.py, docs/REWARD.md §13).

python -I -X utf8 -m unittest discover -s tests -p test_audit_gaps.py
"""
import base64
import os
import secrets
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from mesh import attest, balance, fairnet, lottery, notary, reward, rounds as roundsmod, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attest import b64, make_chain  # noqa: E402

ROUND_S = 20


class FakeNode:
    """What mesh/rounds.Rounds needs from a node."""

    def __init__(self, g, key=None):
        self.account = key or SigningKey()
        self.data_dir = tempfile.mkdtemp(prefix="gaps-")
        self.cfg = {}
        self.ledger = balance.Ledger(g, self.account, bindings={})
        self.running = True
        self.events, self.sent = [], []

    def save_ledger(self):
        pass

    def event(self, kind, text, **kw):
        self.events.append((kind, text, kw))

    def _gossip(self, header, skip=None):
        self.sent.append(header)

    def _spread(self, receipts, except_id=None):
        pass


def genesis():
    # seed=None, commit=None: the lab beacons of these tests are made raw (beacon_pairs: lottery.commit without `bind`), so
    # the network keeps the plain commitment form; «commit:node» (task 3812) is tested in tests/test_security_3812_rounds.py
    return fairnet.make("audit gaps", start=int(time.time()) - 100 * ROUND_S, round_s=ROUND_S, dev=True, seed=None, commit=None)


def fund(led, account, units):
    """The account has money here (as if earlier receipts had paid it)."""
    with led.lock:
        led.incoming[account] = led.incoming.get(account, 0) + units
        led.final_in[account] = led.final_in.get(account, 0) + units


def ticket(key, net, r, counter, amount):
    return balance.sign_receipt(key, net, reward.RULE_ACCOUNT, amount, counter, lottery.route_reference(r))


def beacons(R, keys, r, chip_sign=None):
    """Commit (during r-1) and reveal (during r) of every key for round r; chip_sign(account, text) -> signature b64."""
    net = R.network
    for k in keys:
        nonce = secrets.token_bytes(32)
        c = lottery.commit(k, net, r, nonce)
        v = lottery.reveal(k, net, r, nonce)
        if chip_sign:
            for m, text in ((c, lottery.commit_text(c)), (v, lottery.reveal_text(v))):
                s = chip_sign(k.id, text)
                if s:
                    m["chip"] = s
        R._take(c, r - 1)
        R._take(v, r)


def beacon_pairs(net, keys, r):
    """One commitment and reveal per key for round r, made ONCE (a relay publishes one pair; nodes may see subsets)."""
    out = []
    for k in keys:
        nonce = secrets.token_bytes(32)
        out.append((lottery.commit(k, net, r, nonce), lottery.reveal(k, net, r, nonce)))
    return out


def feed(R, pairs):
    for c, v in pairs:
        R._take(c, c["round"] - 1)
        R._take(v, v["round"])


def lap_end(R, s):
    """A clock late in a lap of round s, far in the future: every place's proposer time of that lap has passed, so any
    place may propose (task gp7: a new lap every round after the round is due, slots ordered by lap, then draw)."""
    return lambda: R.due_at(s) + ROUND_S * 10 ** 6 - 1e-3


def steps(P, others, s, tickets=(), body=None):
    """The two steps of a round certificate among Rounds objects in memory (what node._round_round does over the
    links, task gp7): the proposer P's proposal (its open body, or `body`), the others' PREVOTES after the catch-up, the
    polka, the binding VOTES, the sealed certificate. Returns (proposal, prevotes, votes, certificate or None); nobody
    takes the certificate here (the tests do)."""
    prop = P.propose(s, body=body)
    if prop is None:
        return None, [], [], None
    body, slot = prop["body"], prop["slot"]
    pres = [prop["pv"]]
    for R in others:
        R.catch_up(s, body, P.evidence(s, body), list(tickets))
        v = R.prevote_for(s, body, prop["pv"], slot, prop["unlock"])
        if v:
            pres.append(v)
    polka = P.polka(s, slot, body, pres)
    if polka is None:
        return prop, pres, [], None
    mine = P.commit(s, slot, body, polka)
    votes = [mine] if mine else []
    for R in others:
        v = R.vote_for(s, body, mine, slot, polka)
        if v:
            votes.append(v)
    cert = P.certificate(s, slot, body, votes)
    return prop, pres, votes, (P.seal(cert) if cert else None)


def two_phase(P, others, s, tickets=(), body=None):
    """The sealed certificate of round s proposed by P to `others` (steps), or None."""
    return steps(P, others, s, tickets, body)[3]


def certify(R, s, keys):
    """Round s settled on R and certified by the chip places among `keys` signing R's body (task da90: nothing is minted
    from an own view any more). Signed in the one-step form of 0.99 (no slot): such certificates still count. Returns
    the rule receipts of round s now in R's ledger."""
    R.settle(s)
    body = R.open[s]
    com = R.round_committee(s, body)
    votes = [notary.sign_vote(k, R.network, R.epoch(s), roundsmod.round_rid(s), R.digest(body)) for k in keys if k.id in com.weights]
    cert = notary.make_cert(body, "round", votes, com)
    assert cert is not None, "the places did not reach 2/3"
    assert R.take_round_cert(cert)
    return [q for q in R.k.ledger.entries() if reward.is_mint(q) and q["chip"]["round"] == s]


class K1LateTickets(unittest.TestCase):
    def test_ticket_paid_after_the_seed_does_not_count(self):
        g = genesis()
        net = g["network"]
        n = FakeNode(g)
        R = roundsmod.Rounds(n)
        relays = [SigningKey() for _ in range(10)]
        places = {k.id: f"L:dev-{i}" for i, k in enumerate(relays)}
        R.place_of = places.get
        s = 5
        beacons(R, relays, s + 1)                     # the closing list of round s reveals during round s+1
        seed_close = R.seed(s + 1)
        own = {k.id for k in relays[:3]}              # the attacker holds three chip places
        # an honest ticket, paid and heard during round s
        h = SigningKey()
        fund(n.ledger, h.id, 10 ** 6 * units.UNITS_PER_BYTE)
        R.now = lambda t=None: s
        qh = ticket(h, net, s, 1, lottery.MIN_LOT)
        n.ledger.absorb_list([qh])
        R.park([qh])
        # the attacker waits for the seed (public in round s+1), grinds a fresh account whose three drawn relays are all
        # his own, and only then pays a huge ticket for round s
        while True:
            a = SigningKey()
            drawn = lottery.route(seed_close, f"{a.id}:1", [k.id for k in relays], lottery.HOPS, places.get, True)
            if all(x in own for x in drawn):
                break
        big = 10 ** 12 * units.UNITS_PER_BYTE
        fund(n.ledger, a.id, big)
        R.now = lambda t=None: s + 1
        qa = ticket(a, net, s, 1, big)
        n.ledger.absorb_list([qa])
        R.park([qa])
        self.assertIn(f"{a.id}:1", n.ledger.redeemed, "the late ticket is in the list (it is a valid payment)")
        R.now = lambda t=None: s + 2
        certify(R, s, relays)
        route = [q for q in n.ledger.entries() if reward.is_rule(q) and (q.get("chip") or {}).get("role") == "route"]
        self.assertEqual([q["amount"] for q in route if q["amount"] >= big // 3], [], "the late ticket came back to the attacker")
        self.assertEqual(sum(q["amount"] for q in route), 3 * (lottery.MIN_LOT // 3), "only the honest ticket is paid out")
        weights = lottery.wage_weights([(q["to"], q["amount"], 1) for q in route])
        self.assertLess(sum(weights.get(x, 0) for x in own), lottery.MIN_LOT, "the attacker's relay weight comes from the honest ticket's draw alone")
        self.assertEqual(R.heard.get(f"{a.id}:1"), s + 1)
        self.assertEqual(R.heard.get(f"{h.id}:1"), s)

    def test_own_ticket_and_restart_keep_the_heard_round(self):
        g = genesis()
        n = FakeNode(g)
        n.cfg["wage_ticket"] = lottery.MIN_LOT   # the owner's choice since 0.89 (default off: the place lot is the lot)
        R = roundsmod.Rounds(n)
        fund(n.ledger, n.account.id, 10 ** 6 * units.UNITS_PER_BYTE)
        s = 7
        R.now = lambda t=None: s
        R.round_start = lambda r: time.time() - 10 ** 6   # «late enough in the round»
        q = R._buy_ticket(s)
        self.assertIsNotNone(q)
        rid = f"{q['from']}:{q['counter']}"
        self.assertEqual(R.heard[rid], s)
        R.save()
        R2 = roundsmod.Rounds(n)
        self.assertEqual(R2.heard.get(rid), s, "the heard round survives a restart (rounds.json)")


class K2StartShare(unittest.TestCase):
    def test_zero_stake_keys_take_no_start_share(self):
        chip = SigningKey().id
        sybil = {SigningKey().id: 0 for _ in range(999)}
        rr = reward.rule_receipts("n", 3, {chip: 0}, "00" * 32, notaries=sybil)
        self.assertEqual([q["to"] for q in rr], [chip])
        self.assertEqual(rr[0]["amount"], reward.reward(3))
        self.assertEqual(rr[0]["chip"]["role"], "start")
        # no chip place on the closing list: nothing is minted, however many free keys declared a stake of 0
        self.assertEqual(reward.rule_receipts("n", 3, {}, "00" * 32, notaries=sybil), [])

    def test_through_settle_with_the_chip_rule(self):
        g = genesis()
        led = balance.Ledger(g, SigningKey(), bindings={})
        chip = SigningKey()
        stakes = {}
        t0 = int(time.time()) - 5000
        for i in range(200):
            k = SigningKey()
            self.assertTrue(led.take_stake(notary.sign_stake(k, g["network"], 0, t0 + i)))
            stakes[k.id] = 0
        new = lottery.settle(led, 3, secrets.token_bytes(32), [chip.id], stakes=stakes,
                             place_of=lambda a: "L:chip" if a == chip.id else None, shared=True)
        self.assertEqual([q["to"] for q in new], [chip.id])
        # 0.89 (task a2db): the chip place holds its free place lot (role relay, the 80 % relay pot of this network
        # without payout:whole); the 200 stake-0 keys take part in nothing, their 20 % stay unminted
        self.assertEqual((new[0]["chip"]["role"], new[0]["amount"]), ("relay", reward.pots(3)[0]))


class K3AndroidPlace(unittest.TestCase):
    NET = "net-gaps"

    def test_one_chip_is_one_place_however_many_keys_apps_or_accounts(self):
        """The place is the chip's attestation key (the certificate that signed the app's key), like the TPM's AK on a
        PC: a second app, a cleared and re-installed app, a user profile, a clone on the same phone all land on the same
        place (owner 16.12.2026 17:26: no app signing key decides; nobody decides which app counts)."""
        acc = SigningKey()
        chain, roots, leaf_key, root = make_chain(attest.challenge(self.NET, acc.id), digest=b"\x11" * 32)
        chip = make_chain.last_mid
        c = attest.check_record(attest.sign_record(acc, self.NET, b64(chain), 1000), self.NET, roots)
        self.assertTrue(c["own_place"], c)
        self.assertTrue(c.get("spki"), "the leaf public key is kept for the chip signatures")
        places = {c["place"]}
        key_places = {c["key_place"]}
        for i in range(5):   # another build of the app (other signing digest), fresh account, fresh key, same chip
            acc2 = SigningKey()
            chain2, roots2, _, _ = make_chain(attest.challenge(self.NET, acc2.id), root=root, mid=chip, digest=bytes([i + 1]) * 32)
            c2 = attest.check_record(attest.sign_record(acc2, self.NET, b64(chain2), 1000), self.NET, roots2)
            self.assertTrue(c2["own_place"], c2)
            places.add(c2["place"])
            key_places.add(c2["key_place"])
        self.assertEqual(len(places), 1, "one chip gave more than one place")
        self.assertEqual(len(key_places), 6, "(the keys themselves differ: that was the 0.73 place)")
        # another phone (another attestation certificate) is another place
        acc3 = SigningKey()
        chain3, roots3, _, _ = make_chain(attest.challenge(self.NET, acc3.id), root=root)
        c3 = attest.check_record(attest.sign_record(acc3, self.NET, b64(chain3), 1000), self.NET, roots3)
        self.assertNotIn(c3["place"], places)
        # through the settlement: six accounts of one chip on the closing list = ONE participant, like one TPM
        book = attest.Book(self.NET, None, roots)
        accs = []
        for i in range(6):
            a = SigningKey()
            ch, _, _, _ = make_chain(attest.challenge(self.NET, a.id), root=root, mid=chip)
            self.assertTrue(book.take(attest.sign_record(a, self.NET, b64(ch), 1000)))
            accs.append(a.id)
        part = lottery.taking_part(secrets.token_bytes(32), 3, accs + [acc3.id], lambda a: book.place_of(a) or (c3["place"] if a == acc3.id else None))
        self.assertEqual(len(part), 2)
        self.assertEqual(len(set(part) & set(accs)), 1)

    def test_a_key_the_chip_made_for_another_app_name_holds_no_place(self):
        """Phones with remote key provisioning (Android 13+) give every app its own attestation key: 50 renamed copies
        of the app on one locked phone would be 50 places. The chip writes the package names into the certificate, so a
        key made for another name holds no place; the name is no key (every fork keeps it, nobody holds it)."""
        places = set()
        for i in range(50):   # 50 renamed apps, each with its own remotely provisioned attestation key (own mid cert)
            acc = SigningKey()
            chain, roots, _, _ = make_chain(attest.challenge(self.NET, acc.id), app=f"org.evil.app{i}")
            c = attest.check_record(attest.sign_record(acc, self.NET, b64(chain), 1000), self.NET, roots)
            self.assertTrue(c["ok"], c)
            self.assertFalse(c["own_place"], c)
            self.assertIn("another app", c["why"])
            places.add(c["place"])
        self.assertEqual(len(places), 50, "(the attestation keys differ, as with remote provisioning)")
        acc = SigningKey()   # the app itself, whatever build signed it, holds the place
        chain, roots, _, _ = make_chain(attest.challenge(self.NET, acc.id), digest=b"\x77" * 32)
        c = attest.check_record(attest.sign_record(acc, self.NET, b64(chain), 1000), self.NET, roots)
        self.assertTrue(c["own_place"], c)
        self.assertEqual(attest.APP_PACKAGE, "org.bytenet.app")

    def test_a_leaked_key_box_on_googles_revocation_list_gives_no_place(self):
        """owner 16.12.2026 17:55 («geleakte Keybox»): a chain whose attestation certificate Google revoked (the
        bundled snapshot mesh/roots/android_attestation_status.json, 1881 serials on 16.12.2026) is valid but gives no
        place; the real list loads, the two real Phone A chains of the home network are not on it (checked separately)."""
        acc = SigningKey()
        chain, roots, _, _ = make_chain(attest.challenge(self.NET, acc.id))
        r = attest.sign_record(acc, self.NET, b64(chain), 1000)
        ok = attest.check_record(r, self.NET, roots)
        self.assertTrue(ok["own_place"], ok)
        bad = attest.check_record(r, self.NET, roots, revoked_list={"2": "KEY_COMPROMISE"})   # serial 2 = the chip's certificate
        self.assertTrue(bad["ok"])
        self.assertFalse(bad["own_place"])
        self.assertIn("revocation list", bad["why"])
        self.assertEqual(bad["revoked"][1], "KEY_COMPROMISE")
        rev = attest.load_revoked()
        self.assertGreater(len(rev), 1000, "the bundled snapshot of Google's list is missing")
        self.assertTrue(all(len(s) <= 40 and s == s.lower() for s in list(rev)[:50]))

    def test_place_counts_only_with_the_chip_signature_on_the_beacon(self):
        g = genesis()
        n = FakeNode(g)
        R = roundsmod.Rounds(n)
        phone = SigningKey()
        chain, roots, leaf_key, _ = make_chain(attest.challenge(g["network"], phone.id))
        book = attest.Book(g["network"], None, roots)
        self.assertTrue(book.take(attest.sign_record(phone, g["network"], b64(chain), 1000)))
        pc = SigningKey()
        R.place_of = lambda a: "T:pc" if a == pc.id else book.place_of(a)
        R.chip_key_of = book.chip_key
        s = 5
        # the phone reveals for round s+1 WITHOUT the chip signature (a record from a deleted key, or a PC playing phone)
        beacons(R, [pc, phone], s + 1)
        self.assertEqual(set(R.beacon.revealed(s + 1)), {pc.id, phone.id}, "both reveals move the seed")
        self.assertEqual(R.closing(s + 1), [pc.id], "a phone without the chip's signature holds no place in the round")
        # with the chip's signature over the very same texts it counts
        R2 = roundsmod.Rounds(FakeNode(g))
        R2.place_of, R2.chip_key_of = R.place_of, book.chip_key

        def chip_sign(account, text):
            if account != phone.id:
                return None
            return base64.b64encode(leaf_key.sign(text, ec.ECDSA(hashes.SHA256()))).decode()
        beacons(R2, [pc, phone], s + 1, chip_sign=chip_sign)
        self.assertEqual(R2.closing(s + 1), sorted([pc.id, phone.id]))
        # a wrong signature (another key) does not count
        other = ec.generate_private_key(ec.SECP256R1())
        R3 = roundsmod.Rounds(FakeNode(g))
        R3.place_of, R3.chip_key_of = R.place_of, book.chip_key
        beacons(R3, [phone], s + 1, chip_sign=lambda a, t: base64.b64encode(other.sign(t, ec.ECDSA(hashes.SHA256()))).decode())
        self.assertEqual(R3.closing(s + 1), [])

    def test_the_node_asks_its_app_to_sign_and_publishes_only_then(self):
        g = genesis()
        phone = SigningKey()
        n = FakeNode(g, key=phone)
        R = roundsmod.Rounds(n)
        chain, roots, leaf_key, _ = make_chain(attest.challenge(g["network"], phone.id))
        book = attest.Book(g["network"], None, roots)
        book.take(attest.sign_record(phone, g["network"], b64(chain), 1000))
        R.place_of, R.chip_key_of = book.place_of, book.chip_key
        r = 4
        out = R._publish(r)
        self.assertEqual(out, [], "nothing goes out before the chip signed")
        want = R.chip_texts()
        self.assertEqual(len(want), 1, want)        # the commitment for r+1 (no reveal yet: no commitment of mine for r)
        sigs = [{"id": w["id"], "sig": base64.b64encode(leaf_key.sign(bytes.fromhex(w["text"]), ec.ECDSA(hashes.SHA256()))).decode()}
                for w in want]
        self.assertEqual(R.chip_signed(sigs), 1)
        self.assertEqual(len(n.sent), 1)
        m = n.sent[0]["list"][0]
        self.assertEqual((m["round"], m["node"]), (r + 1, phone.id))
        self.assertTrue(m.get("chip"))
        self.assertEqual(R.chip_texts(), [])
        # next round: the reveal for r+1 wants a signature too, then the phone is on its own closing list
        R._publish(r + 1)
        want = R.chip_texts()
        self.assertEqual({w["kind"] for w in want}, {"c", "v"})
        sigs = [{"id": w["id"], "sig": base64.b64encode(leaf_key.sign(bytes.fromhex(w["text"]), ec.ECDSA(hashes.SHA256()))).decode()}
                for w in want]
        self.assertEqual(R.chip_signed(sigs), 2)
        self.assertEqual(R.closing(r + 1), [phone.id])


class K4RoundCertificate(unittest.TestCase):
    """Since task da90 the voters of a round are its CHIP PLACES (one chip = one vote), from round 0 on, with or without
    stake; the stake committee certifies only a round without any chip place. The nodes below are relays with places."""

    def _place_nodes(self, views, n=4, s=5):
        g = genesis()
        net = g["network"]
        nodes = [FakeNode(g) for _ in range(n)]
        places = {x.account.id: f"L:dev-{i}" for i, x in enumerate(nodes)}
        pairs = beacon_pairs(net, [x.account for x in nodes], s + 1)
        Rs = []
        for x, seen in zip(nodes, views(pairs)):
            R = roundsmod.Rounds(x)
            R.place_of = places.get
            for c, _ in pairs:   # every commitment in time (task 96c3: a confirmer never votes for a seed over a
                R._take(c, s)    # commitment it did not hear in time); the views differ in the REVEALS they missed
            for _, v in seen:
                R._take(v, s + 1)
            R.now = lambda t=None: s + 2
            Rs.append(R)
        return g, nodes, Rs, s

    def _committee_pair(self):
        g, nodes, Rs, s = self._place_nodes(lambda p: [p, p[:3], p, p])   # B missed one reveal (the Phone B on 16.12.2026)
        return g, nodes, Rs, s, Rs[0].epoch(s)

    def test_with_confirmers_nobody_mints_from_its_own_view(self):
        g, nodes, Rs, s, e = self._committee_pair()
        A, B, RA, RB = nodes[0], nodes[1], Rs[0], Rs[1]
        self.assertEqual(RA.settle(s), [])
        self.assertEqual(RB.settle(s), [])
        self.assertEqual([q for q in A.ledger.entries() if reward.is_rule(q)], [])
        self.assertEqual([q for q in B.ledger.entries() if reward.is_rule(q)], [])
        self.assertIn(s, RA.open)
        self.assertFalse(A.ledger.committee(e).active, "nobody staked: the places certify all the same")
        self.assertIsInstance(RA.round_committee(s, RA.open[s]), roundsmod.PlaceCommittee)
        self.assertNotEqual(RA.digest(RA.body(s)), RB.digest(RB.body(s)), "the two views differ (that is the point)")

    def _proposer_first(self, s, pairs, lap=roundsmod.SYMMETRIC_LAPS):
        """(proposer node, its Rounds), [(other node, its Rounds), ...]: the clock of every node stands between the first
        and the second proposer time of round s in `lap` (the times depend on the account alone, not on a node's view).
        Lap 1 since task 3812 (docs/REWARD.md §32): in lap 0 the body check is symmetric, a body that lacks a reveal a
        place heard in time is refused there; these tests are about converging on the proposer's partial view, the
        one-way rule of gp7 that holds from lap 1 on."""
        R0 = pairs[0][1]
        order = sorted((x[0].account.id for x in pairs), key=lambda a: R0.proposer_at(s, a, lap))
        t = (R0.proposer_at(s, order[0], lap) + R0.proposer_at(s, order[1], lap)) / 2
        for _, R in pairs:
            R.clock = lambda t=t: t
        P = next(x for x in pairs if x[0].account.id == order[0])
        return P, [x for x in pairs if x is not P]

    def test_the_certificate_makes_all_mint_the_same(self):
        g, nodes, Rs, s, e = self._committee_pair()
        for R in Rs:
            R.settle(s)
        (pn, PR), others = self._proposer_first(s, list(zip(nodes, Rs)))
        prop = PR.propose(s)
        self.assertIsNotNone(prop)
        body, slot, pv = prop["body"], prop["slot"], prop["pv"]
        self.assertEqual(body, PR.body(s))
        self.assertEqual(pv["commitment"], PR.digest(body))
        self.assertEqual(pv["rid"], notary.round_pre_rid(s, slot), "step 1: a prevote, not a binding vote")
        pres = [pv]
        for on, OR in others:
            self.assertIsNone(OR.propose(s), "not its slot: a place proposes nothing, it answers the proposer")
            # the real node sends its body, its prevote, the commitments and reveals of the body's revealers and its
            # tickets; the other place verifies the body here (also when it missed a reveal) and prevotes for it
            OR.catch_up(s, body, PR.evidence(s, body), [])
            if on.account.id not in body["revealers"]:
                # the proposer missed this place's reveal: the place does not sign a body that leaves it out (task
                # 4de8, G1); the others are still at least two thirds
                self.assertEqual(OR.incompatible(s, body), "my own reveal is left out")
                self.assertIsNone(OR.prevote_for(s, body, pv, slot))
                continue
            self.assertEqual(OR.incompatible(s, body), "")
            po = OR.prevote_for(s, body, pv, slot)
            self.assertIsNotNone(po)
            self.assertEqual(po["commitment"], pv["commitment"])
            self.assertIs(OR.prevote_for(s, body, pv, slot), po, "the prevote stays")
            pres.append(po)
        com = PR.round_committee(s, body)
        # four places, or three when the drawn proposer is B (it missed the fourth reveal): at least two thirds either
        # way (3 of 4, 2 of 3; task gp7)
        self.assertEqual((com.total, com.threshold), (len(body["relays"]), (len(body["relays"]) * 2 + 2) // 3))
        self.assertIsNone(PR.polka(s, slot, body, pres[:com.threshold - 1]), "below two thirds there is no polka")
        polka = PR.polka(s, slot, body, pres)
        self.assertIsNotNone(polka, "at least two thirds can verify the body")
        self.assertIsNone(PR.lock_of(s), "nobody is bound before the polka: no place is ever stuck on a body others refuse")
        mine = PR.commit(s, slot, body, polka)
        self.assertEqual(mine["rid"], notary.round_rid(s, slot), "step 2: the binding vote names the slot")
        self.assertEqual(PR.lock_of(s)["digest"], PR.digest(body), "the proposer is locked on the body it voted for")
        votes = [mine]
        for on, OR in others:
            vo = OR.vote_for(s, body, mine, slot, polka)
            if on.account.id not in body["revealers"]:
                self.assertIsNone(vo)
                continue
            self.assertIsNotNone(vo)
            self.assertEqual(vo["commitment"], mine["commitment"])
            self.assertIs(OR.vote_for(s, body, mine, slot, polka), vo, "the vote stays")
            votes.append(vo)
        voters = [v for v in votes if v["notary"] in com.weights]
        self.assertIsNone(PR.certificate(s, slot, body, voters[:com.threshold - 1]), "below two thirds is not enough")
        self.assertIsNotNone(PR.certificate(s, slot, body, voters[:com.threshold]), "at least two thirds is")
        # the certificate that travels carries every vote that came: a place the proposer's view left out (B missed
        # one reveal) counts one place more and needs one vote more than the proposer's own threshold
        cert = PR.certificate(s, slot, body, voters)
        self.assertEqual(cert["slot"], slot)
        for R in Rs:
            self.assertTrue(R.take_round_cert(cert))
        minted = [sorted((q["to"], q["amount"], q["counter"]) for q in x.ledger.entries() if reward.is_rule(q)) for x in nodes]
        self.assertTrue(minted[0])
        for m in minted[1:]:
            self.assertEqual(m, minted[0])
        # nobody staked and nobody paid a wage ticket: the places hold their free place lots (0.89, role relay)
        self.assertEqual({q["chip"]["role"] for q in nodes[0].ledger.entries() if reward.is_rule(q)}, {"relay"})
        self.assertLessEqual(sum(a for _, a, _ in minted[0]), reward.reward(s))
        RB = Rs[1]
        self.assertEqual(RB.inputs[s]["how"], "certified")
        self.assertEqual(len(RB.inputs[s]["relays"]), len(body["relays"]), "B minted the certified list, not its own")
        for R in Rs:
            self.assertNotIn(s, R.open)
        self.assertEqual(RB.settle(s), [], "a certified round is not settled twice")
        self.assertFalse(RB.take_round_cert(cert), "the same certificate twice changes nothing")

    def test_three_views_converge_on_the_proposer(self):
        """Lab 16.12.2026 run 3: three views of a round, none above 2/3, the round stayed open for ever (every voter
        voted for its own view). With the drawn proposer every place verifies the proposer's body (commitments and
        reveals carried) and votes for it: a certificate."""
        g, nodes, Rs, s = self._place_nodes(lambda p: [p, p[:3], p[1:], p])
        for R in Rs:
            R.settle(s)
        self.assertEqual(len({R.digest(R.body(s)) for R in Rs[:3]}), 3, "three views (that is the point)")
        (pn, PR), others = self._proposer_first(s, list(zip(nodes, Rs)))
        for on, OR in others:
            self.assertIsNone(OR.propose(s))
        prop, pres, votes, cert = steps(PR, [OR for _, OR in others], s)
        body = prop["body"]
        for on, OR in others:   # left out by the proposer: no prevote, no vote (task 4de8, G1)
            self.assertEqual(any(v["notary"] == on.account.id for v in votes), on.account.id in body["revealers"],
                             OR.incompatible(s, body))
        self.assertIsNotNone(cert)
        for R in Rs:
            self.assertTrue(R.take_round_cert(cert))
        minted = [sorted((q["to"], q["amount"]) for q in x.ledger.entries() if reward.is_rule(q)) for x in nodes]
        for m in minted[1:]:
            self.assertEqual(m, minted[0])
        self.assertEqual({len(R.inputs[s]["relays"]) for R in Rs}, {len(body["relays"])}, "all minted from the certified list")

    def test_no_vote_outside_the_slot_or_without_the_proposers_vote_or_for_a_body_that_does_not_verify(self):
        g, nodes, Rs, s, e = self._committee_pair()
        for R in Rs:
            R.settle(s)
        (pn, PR), rest = self._proposer_first(s, list(zip(nodes, Rs)))
        on, OR = rest[0]
        prop = PR.propose(s)
        body, slot, vp = prop["body"], prop["slot"], prop["pv"]
        # an ask in the proposer's name without its signed prevote, or with another place's: nothing
        self.assertIsNone(OR.prevote_for(s, body, None, slot))
        forged = notary.sign_vote(on.account, g["network"], e, notary.round_pre_rid(s, slot), PR.digest(body))
        self.assertIsNone(OR.prevote_for(s, body, forged, slot), "the asker's prevote must come from the owner of the slot")
        # the proposer naming another place's slot, or a slot of a lap that has not begun: nothing
        other = OR.slot_key(s, on.account.id, OR.lap(s))
        self.assertIsNone(OR.prevote_for(s, body, notary.sign_vote(pn.account, g["network"], e, notary.round_pre_rid(s, other),
                                                                   PR.digest(body)), other))
        ahead = PR.slot_key(s, pn.account.id, PR.lap(s) + 1)
        self.assertIsNone(OR.prevote_for(s, body, notary.sign_vote(pn.account, g["network"], e, notary.round_pre_rid(s, ahead),
                                                                   PR.digest(body)), ahead))
        # an account without a place is no voter, whatever it signs
        stranger = SigningKey()
        self.assertNotIn(stranger.id, PR.round_committee(s, body).weights)
        # a body with a changed seed or a ticket nobody holds does not verify
        OR.catch_up(s, body, PR.evidence(s, body), [])
        self.assertEqual(OR.incompatible(s, dict(body, seed="00" * 32)), "seed")
        self.assertEqual(OR.incompatible(s, dict(body, tickets=[["ab" * 32, 1, 100]])), "a ticket unknown here")
        self.assertEqual(OR.incompatible(s, body), "")
        po = OR.prevote_for(s, body, vp, slot)
        self.assertEqual(po["commitment"], PR.digest(body))
        # no binding vote in the one-step form of 0.99 (no slot, no polka), none without a polka of two thirds
        self.assertIsNone(OR.vote_for(s, body, vp))
        third = rest[1][1]
        third.catch_up(s, body, PR.evidence(s, body), [])
        p3 = third.prevote_for(s, body, vp, slot)
        com = PR.round_committee(s, body)   # 4 places (threshold 3), or 3 when the proposer is B (threshold 2)
        short = [vp, po, p3][:com.threshold - 1]
        self.assertIsNone(PR.polka(s, slot, body, short), f"{len(short)} of {com.total} is no polka")
        self.assertIsNone(PR.commit(s, slot, body, short))
        self.assertIsNone(OR.vote_for(s, body, vp, slot, short))
        polka = PR.polka(s, slot, body, [vp, po, p3])
        self.assertIsNotNone(polka)
        mine = PR.commit(s, slot, body, polka)
        self.assertIsNone(OR.vote_for(s, body, po, slot, polka), "the ask of step 2 carries the proposer's own vote")
        self.assertEqual(OR.vote_for(s, body, mine, slot, polka)["commitment"], PR.digest(body))

    def test_without_places_or_stake_nothing_is_minted(self):
        """Before task da90 the bootstrap minted from the own view (timing rule) and split the ledger; now a round
        without any chip place and without stake mints nothing, and one with places waits for their certificate."""
        g = genesis()
        R = roundsmod.Rounds(FakeNode(g))
        relays = [SigningKey() for _ in range(3)]
        beacons(R, relays, 6)
        R.now = lambda t=None: 7
        self.assertEqual(R.settle(5), [])
        self.assertEqual(R.settled, 5)
        self.assertNotIn(5, R.open)
        self.assertEqual([q for q in R.k.ledger.entries() if reward.is_rule(q)], [])
        R2 = roundsmod.Rounds(FakeNode(g))
        R2.place_of = {k.id: f"L:dev-{i}" for i, k in enumerate(relays)}.get
        beacons(R2, relays, 6)
        R2.now = lambda t=None: 7
        self.assertEqual(R2.settle(5), [])
        self.assertIn(5, R2.open)
        self.assertEqual(len(certify(R2, 5, relays)), 3)


if __name__ == "__main__":
    unittest.main()
