"""Attack simulation for the four critical gaps of the audit of 16.12.2026 (task c0eb; closed by task e6fa), against
the real code on sys.path. Run it on main 0.73 (before) and on the fixed branch (after) and compare:

    python tests/sim_audit_gaps.py

K1 late wage ticket: an attacker with 3 of 10 chip places waits for the closing seed (public in round r+1), grinds a
   fresh account whose draw hits only his places and pays a 1-TB ticket for round r. Share of the relay pot he takes.
K2 0-stake start share: 999 free keys with a 0-stake statement against one chip device in a start round.
K3 one locked phone, many keys: 50 attested keys of ONE chip (same attestation certificate), how many places the round
   counts, and how many of them take part without the chip signing the beacon; and 50 renamed apps on a phone with
   remote key provisioning (every app its own attestation key).
K4 two nodes with different views of a round (one missed a reveal) and an active committee: do they mint different
   receipts (fork), and does the certificate make them mint the same.
"""
import base64
import os
import secrets
import sys
import tempfile
import time

# BYTE_CODE_ROOT: run the same simulation against another checkout (main 0.73 = before, the fixed branch = after)
sys.path.insert(0, os.environ.get("BYTE_CODE_ROOT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from mesh import attest, balance, fairnet, lottery, notary, reward  # noqa: E402
from mesh import rounds as roundsmod  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_attest import b64, make_chain  # noqa: E402

ROUND_S = 20
NEW = hasattr(roundsmod.Rounds, "take_round_cert")   # the fixed code (task e6fa) or main 0.73


class FakeNode:
    def __init__(self, g, key=None):
        self.account = key or SigningKey()
        self.data_dir = tempfile.mkdtemp(prefix="simgaps-")
        self.cfg = {}
        self.ledger = balance.Ledger(g, self.account, bindings={})
        self.running = True

    def save_ledger(self):
        pass

    def event(self, *a, **k):
        pass

    def _gossip(self, *a, **k):
        pass

    def _spread(self, *a, **k):
        pass


def genesis():
    return fairnet.make("sim gaps", start=int(time.time()) - 100 * ROUND_S, round_s=ROUND_S, dev=True, seed=None, commit=None)   # raw beacons (task 3812)


def fund(led, account, units):
    with led.lock:
        led.incoming[account] = led.incoming.get(account, 0) + units
        led.final_in[account] = led.final_in.get(account, 0) + units


def beacons(R, keys, r, chip_sign=None):
    for k in keys:
        nonce = secrets.token_bytes(32)
        c, v = lottery.commit(k, R.network, r, nonce), lottery.reveal(k, R.network, r, nonce)
        if chip_sign:
            for m, text in ((c, lottery.commit_text(c)), (v, lottery.reveal_text(v))):
                s = chip_sign(k.id, text)
                if s:
                    m["chip"] = s
        R._take(c, r - 1)
        R._take(v, r)


def k1():
    g = genesis()
    n = FakeNode(g)
    R = roundsmod.Rounds(n)
    relays = [SigningKey() for _ in range(10)]
    places = {k.id: f"L:dev-{i}" for i, k in enumerate(relays)}
    R.place_of = places.get
    s = 5
    beacons(R, relays, s + 1)
    seed_close = R.seed(s + 1)
    own = {k.id for k in relays[:3]}
    R.now = lambda t=None: s
    for k in relays[3:]:   # seven honest 1-BYTE tickets during round s
        fund(n.ledger, k.id, 10 ** 6 * reward.UNITS_PER_BYTE)
        q = balance.sign_receipt(k, g["network"], reward.RULE_ACCOUNT, lottery.MIN_LOT, 7, lottery.route_reference(s))
        n.ledger.absorb_list([q])
        R.park([q])
    tries = 0
    while True:
        tries += 1
        a = SigningKey()
        if all(x in own for x in lottery.route(seed_close, f"{a.id}:1", [k.id for k in relays], lottery.HOPS, places.get, True)):
            break
    big = 10 ** 12 * reward.UNITS_PER_BYTE
    fund(n.ledger, a.id, big)
    R.now = lambda t=None: s + 1
    qa = balance.sign_receipt(a, g["network"], reward.RULE_ACCOUNT, big, 1, lottery.route_reference(s))
    n.ledger.absorb_list([qa])
    R.park([qa])
    R.now = lambda t=None: s + 2
    new = R.settle(s)
    if NEW and hasattr(R, "round_committee") and s in R.open:   # task da90: minted only with the chip places' certificate
        body = R.open[s]
        votes = [notary.sign_vote(k, R.network, R.epoch(s), roundsmod.round_rid(s), R.digest(body)) for k in relays]
        R.take_round_cert(notary.make_cert(body, "round", votes, R.round_committee(s, body)))
        new = [q for q in R.k.ledger.entries() if reward.is_rule(q) and q["chip"].get("round") == s]
    route = [q for q in new if q["chip"]["role"] == "route"]
    w = lottery.wage_weights([(q["to"], q["amount"], 1) for q in route])
    tot = sum(w.values()) or 1
    share = sum(w.get(x, 0) for x in own) / tot
    back = sum(q["amount"] for q in route if q["to"] in own and q["amount"] >= big // 3)
    print(f"K1 late ticket, attacker 3 of 10 chip places, ground account after {tries} tries, 1 TB ticket paid in round r+1:")
    print(f"   relay-pot share of the attacker {100 * share:.1f} % (fair 30 %), ticket money back to him {back} units of {big}")


def k2():
    g = genesis()
    led = balance.Ledger(g, SigningKey(), bindings={})
    chip = SigningKey()
    stakes = {}
    t0 = int(time.time()) - 5000
    for i in range(999):
        k = SigningKey()
        led.take_stake(notary.sign_stake(k, g["network"], 0, t0 + i))
        stakes[k.id] = 0
    new = lottery.settle(led, 3, secrets.token_bytes(32), [chip.id], stakes=stakes,
                         place_of=lambda a: "L:chip" if a == chip.id else None, shared=True)
    tot = sum(q["amount"] for q in new) or 1
    to_chip = sum(q["amount"] for q in new if q["to"] == chip.id)
    print(f"K2 start round, 1 chip device vs 999 free keys with a 0-stake statement: {len(new)} receipts, chip device "
          f"{100 * to_chip / tot:.1f} %, free keys {100 * (tot - to_chip) / tot:.1f} %")


def k3():
    net = "sim-gaps"
    acc = SigningKey()
    chain, roots, leaf, root = make_chain(attest.challenge(net, acc.id))
    chip = getattr(make_chain, "last_mid", None)
    book = attest.Book(net, None, roots)
    keys, accs = {}, []
    for i in range(50):   # one locked phone, an attacker's own app: 50 keys in the chip
        a = SigningKey()
        try:
            ch, _, lk, _ = make_chain(attest.challenge(net, a.id), root=root, mid=chip)
        except TypeError:   # main 0.73: the test helper knows no shared chip certificate (the place was the key anyway)
            ch, _, lk, _ = make_chain(attest.challenge(net, a.id), root=root)
        book.take(attest.sign_record(a, net, b64(ch), 1000))
        keys[a.id], accs = lk, accs + [a]
    places = {book.place_of(a.id) for a in accs}
    print(f"K3 one locked phone, 50 attested keys from the same chip: {len(places)} place(s) in the round")
    g = genesis()
    R = roundsmod.Rounds(FakeNode(g))
    R.place_of = book.place_of
    if hasattr(book, "chip_key"):
        R.chip_key_of = book.chip_key
    beacons(R, accs, 6)                                  # the 50 keys reveal, nobody's chip signs (keys harvested once)
    listed = R.closing(6) if hasattr(R, "closing") else R.beacon.revealed(6)
    part = lottery.taking_part(secrets.token_bytes(32), 5, listed, R.place_of)
    print(f"   without the chip's signature on the beacon: {len(listed)} on the closing list, {len(part)} taking part")
    if hasattr(R, "closing"):
        R2 = roundsmod.Rounds(FakeNode(g))
        R2.place_of, R2.chip_key_of = book.place_of, book.chip_key
        beacons(R2, accs, 6, chip_sign=lambda a, t: base64.b64encode(keys[a].sign(t, ec.ECDSA(hashes.SHA256()))).decode())
        listed = R2.closing(6)
        part = lottery.taking_part(secrets.token_bytes(32), 5, listed, R2.place_of)
        print(f"   with the chip signing all 50: {len(listed)} on the closing list, {len(part)} taking part (one chip = one place)")
    # remote key provisioning (Android 13+): every app gets its OWN attestation key from the chip; 50 renamed copies
    book2 = attest.Book(net, None, roots)
    own = 0
    for i in range(50):
        a = SigningKey()
        try:
            ch, _, _, _ = make_chain(attest.challenge(net, a.id), root=root, app=f"org.evil.app{i}")
        except TypeError:
            ch, _, _, _ = make_chain(attest.challenge(net, a.id), root=root)
        book2.take(attest.sign_record(a, net, b64(ch), 1000))
        own += 1 if book2.place_of(a.id) else 0
    print(f"   remote key provisioning, 50 renamed apps on one locked phone, each with its own attestation key: {own} place(s)")


def k4():
    g = genesis()
    net = g["network"]
    A, B = FakeNode(g), FakeNode(g)
    s = 5
    e = notary.epoch_of(reward.round_start(s, g["start"], ROUND_S))
    for n in (A, B):
        for k in (A.account, B.account):
            n.ledger.take_stake(notary.sign_stake(k, net, 1000 * reward.UNITS_PER_BYTE, (e - 2) * notary.EPOCH_S), check_cover=False)
    RA, RB = roundsmod.Rounds(A), roundsmod.Rounds(B)
    relays = [SigningKey() for _ in range(4)]
    places = {k.id: f"L:dev-{i}" for i, k in enumerate(relays)}
    RA.place_of = RB.place_of = places.get
    pairs = []
    for k in relays:   # one commitment and reveal per relay, B sees three of the four
        nonce = secrets.token_bytes(32)
        pairs.append((lottery.commit(k, net, s + 1, nonce), lottery.reveal(k, net, s + 1, nonce)))
    for R, seen in ((RA, pairs), (RB, pairs[:3])):
        for c, v in seen:
            R._take(c, s)
            R._take(v, s + 1)
    payer = SigningKey()   # one wage ticket both nodes hold in time: drawn over four places at A, over three at B
    for n, R in ((A, RA), (B, RB)):
        fund(n.ledger, payer.id, 10 ** 6 * reward.UNITS_PER_BYTE)
        R.now = lambda t=None: s
        q = balance.sign_receipt(payer, net, reward.RULE_ACCOUNT, 300 * reward.UNITS_PER_BYTE, 1, lottery.route_reference(s))
        n.ledger.absorb_list([q])
        R.park([q])
    for R in (RA, RB):
        R.now = lambda t=None: s + 2
    RA.settle(s)
    RB.settle(s)

    def minted(n):
        return sorted((q["to"][:8], q["amount"]) for q in n.ledger.entries() if reward.is_rule(q))
    print(f"K4 two confirmers, one missed a reveal, round settled: A minted {len(minted(A))} receipts, B {len(minted(B))}, "
          f"same: {minted(A) == minted(B)}" + ("" if NEW else "  (0.73: each node mints its own view, the fork is permanent)"))
    if NEW and hasattr(RA, "round_committee"):   # task da90: the round's chip places vote (here the four relays)
        body = RA.body(s)
        RB.catch_up(s, body, RA.evidence(s, body), [])
        com = RA.round_committee(s, body)
        votes = [notary.sign_vote(k, net, e, roundsmod.round_rid(s), RA.digest(body)) for k in relays]
        cert = notary.make_cert(body, "round", votes, com)
        RA.take_round_cert(cert)
        RB.take_round_cert(cert)
        print(f"   with the chip places' round certificate: A {len(minted(A))} receipts, B {len(minted(B))}, "
              f"same: {minted(A) == minted(B)}, both minted from the certified list of {len(RB.inputs[s]['relays'])}")
    elif NEW and hasattr(RA, "vote_for"):   # 0.74: the proposer of the slot asks, the other verifies its body and votes for it
        for R in (RA, RB):
            R.proposer_slot = lambda s_, t=None: 0
        PR, OR = (RA, RB) if RA.proposers(s)[0] == A.account.id else (RB, RA)
        from tests.test_audit_gaps import two_phase
        cert = two_phase(PR, [OR], s)
        RA.take_round_cert(cert)
        RB.take_round_cert(cert)
        print(f"   with the round certificate: A {len(minted(A))} receipts, B {len(minted(B))}, same: {minted(A) == minted(B)}, "
              f"both minted from the certified list of {len(RB.inputs[s]['relays'])} (the proposer's view)")
    elif NEW:   # the first fix of task e6fa (every confirmer votes for its own view): two views, no certificate
        cert = None   # 0.74's first fix (every confirmer voted for its own view) is gone: no API for it any more
        print(f"   votes on own views: certificate {'yes' if cert else 'NO (the round stays open for ever)'}")


if __name__ == "__main__":
    print("code:", "fixed (task e6fa)" if NEW else "main 0.73 (before)")
    k1()
    k2()
    k3()
    k4()
