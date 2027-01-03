"""Property tests of money (release checklist R11): seeded random worlds on mesh/balance.py.

A world is a genesis with a few accounts and a random stream of payments between them (whole units, also sub-BYTE
amounts, also attempts beyond the balance). Every honest node hears every receipt the moment it is made (the online
network); OBSERVERS (fresh nodes with their own keys) hear the whole stream afterwards, in pages, the way the network
delivers it. After each world, on every node:

- the sum is conserved: the balances of all accounts add up to exactly the genesis allocation (nothing is minted,
  nothing vanishes, whatever was refused);
- no balance is negative, no account spent more than it received, no secure balance (available) above the listed one;
- no double spend: every number of every payer is in the list exactly once, and only numbers the payers really signed;
  a receipt signed beyond the payer's cover (the real key, past `pay`) is never recorded by a node that hears it live
  and never certified; a cloned key that re-uses a number (restored backup) gets exactly one version recorded and the
  payer blocked everywhere;
- any order of delivery: observers that hear the stream in the orders the protocol produces end with the same list
  head (`Ledger.digest`) as the honest nodes, the same balance of every account and the same circulation:
  (1) the pages of one neighbour in its record order (`Ledger.pages`), (2) with confirmers, receipts and certificates
  in ANY random order (the certificate settles each slot, `take_cert` records it whatever the local cover).

Measured, not asserted (the test prints it): without certificates, pages of several neighbours interleaved at random
can leave a late node with another uncertified list, because a receipt is covered against the LIST and a later
receipt of the same payer can use up the cover that an earlier one needed (first heard wins). The sums hold anyway;
on the main network every payment is certified, which is (2).

The control: a tampered receipt (another amount under the same signature) is never recorded.

Default 12 seeds x 80 payments (a few seconds). More: BYTE_PROPERTY_SEEDS=200 python -I -X utf8 -m unittest discover -s tests -t . -p test_money_properties.py
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, units  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, receipt_id, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_notary import certify  # noqa: E402

SEEDS = int(os.environ.get("BYTE_PROPERTY_SEEDS", "12"))
STEPS = int(os.environ.get("BYTE_PROPERTY_STEPS", "80"))
ACTORS = 6
OBSERVERS = 3
PAGE = 7          # small pages so that chains (A pays B, B pays C) regularly land in different pages
E = notary.EPOCH_S
T0 = 10_000 * E   # a fixed clock: epoch 10_000 (as tests/test_notary.py)
B = units.UNITS_PER_BYTE


class World:
    """One random economy: actors with ledgers, the stream they produced, what the payers really signed.
    confirmers > 0: that many stakers (100 BYTE each, staked one epoch earlier) certify every payment."""

    def __init__(self, seed: int, forge: bool = False, confirmers: int = 0):
        self.rng = random.Random(seed)
        self.forge = forge        # payers also sign receipts beyond their cover (a modified client)
        self.clk = [T0 + 5]
        self.keys = [SigningKey() for _ in range(ACTORS)]
        self.confirmers = [SigningKey() for _ in range(confirmers)]
        alloc = [[k.id, self.rng.choice([0, 1, 5, 50, 500, 1000]) * B] for k in self.keys]
        if sum(a for _, a in alloc) == 0:
            alloc[0][1] = 100 * B
        alloc += [[k.id, 100 * B] for k in self.confirmers]
        self.g = create_genesis(f"money-property-{seed} | units:8", alloc)
        self.total = sum(a for _, a in alloc)
        self.issuer = self.g["issuer"]
        self.L = {}
        for k in self.keys + self.confirmers:
            self.L[k.id] = self.node(k)
        self.stakes = []
        for k in self.confirmers:          # staked in epoch e-1, so the committee of epoch e holds them
            self.clk[0] = T0 - E + 5
            self.stakes.append(self.L[k.id].stake(100 * B))
            self.clk[0] = T0 + 5
        for L in self.L.values():
            for s in self.stakes:
                L.take_stake(s)
        self.stream = []      # every receipt that reached the network (honest and hostile), in the order it was made
        self.certs = {}       # receipt id -> certificate (worlds with confirmers)
        self.signed = set()   # (from, counter) of every receipt an honest payer really signed with `pay`
        self.refused = 0      # pay() refusals for lack of cover
        self.forged = []      # receipts beyond cover, signed with the real key

    def node(self, k: SigningKey) -> Ledger:
        L = Ledger(self.g, k, bindings={})
        L.clock = lambda: self.clk[0]
        return L

    def observer(self) -> Ledger:
        O = self.node(SigningKey())
        for s in self.stakes:
            O.take_stake(s)
        return O

    def deliver(self, q: dict):
        """The online network: with confirmers the payment is certified first; the recipient accepts (online check or
        certificate), every other node hears it by gossip."""
        cert = None
        if self.confirmers:
            com = self.L[self.confirmers[0].id].committee()
            try:
                cert = certify(q, self.confirmers, self.L, com)
            except Exception:   # noqa: BLE001 - no votes (payer not covered in the confirmers' view): no certificate
                cert = None
            if cert is not None and notary.check_cert(cert, com):
                self.certs[receipt_id(q)] = cert
            else:
                cert = None
        for acc, L in self.L.items():
            if acc == q["to"]:
                try:
                    L.accept(q, online=True, cert=cert)
                except Rejected:
                    L.absorb_list([q])
            elif cert is not None:
                L.take_cert(cert)
            else:
                L.absorb_list([q])
        self.stream.append(q)

    def run(self, steps: int):
        actors = self.keys
        for _ in range(steps):
            payer = self.rng.choice(actors)
            to = self.rng.choice([k for k in actors if k is not payer]).id
            P = self.L[payer.id]
            avail = P.available()
            r = self.rng.random()
            if r < 0.15 or avail < units.MIN_RECEIPT:
                amount = max(avail, 0) + self.rng.randint(1, 10) * B     # more than it has
            elif r < 0.5:
                amount = self.rng.randint(units.MIN_RECEIPT, avail)      # any number of units (sub-BYTE change)
            else:
                amount = self.rng.randint(1, max(1, avail // B)) * B    # whole BYTE
            try:
                q = P.pay(to, amount)
            except Rejected as e:
                assert e.reason == "coverage", e
                assert amount > avail
                self.refused += 1
                if self.forge and self.rng.random() < 0.5:   # the payer signs it anyway: the real key, past the balance check
                    f = sign_receipt(payer, self.g["network"], to, amount, P.counter + 100 + len(self.forged))
                    self.forged.append(f)
                    self.deliver(f)
                continue
            self.signed.add((payer.id, q["counter"]))
            self.deliver(q)

    # --- the orders in which a late node can hear the stream ---
    def pages_random(self, rng: random.Random, stream=None) -> list:
        items = list(self.stream if stream is None else stream)
        rng.shuffle(items)
        return [items[i:i + PAGE] for i in range(0, len(items), PAGE)]

    def pages_of_neighbour(self, L: Ledger) -> list:
        """What one neighbour sends: its list in record order (a receipt after the ones that covered it)."""
        return L.pages(PAGE)

    def pages_interleaved(self, rng: random.Random, neighbours: list) -> list:
        """Several neighbours answer at once: their in-order page streams merged at random."""
        streams = [list(self.pages_of_neighbour(L)) for L in neighbours]
        out = []
        while any(streams):
            s = rng.choice([s for s in streams if s])
            out.append(s.pop(0))
        return out

    def feed(self, L: Ledger, pages: list, certs=None, rng: random.Random | None = None) -> int:
        """Deliver pages (and certificates, shuffled in) repeatedly until the node learns nothing new, as gossip
        repeats every page. Returns the number of rounds."""
        events = [("page", p) for p in pages] + [("cert", c) for c in (certs or [])]
        rounds = 0
        while True:
            rounds += 1
            if rng is not None:
                rng.shuffle(events)
            new = 0
            for kind, body in events:
                if kind == "page":
                    new += L.absorb_list(body)["new"]
                else:
                    new += bool(L.take_cert(body))
            if new == 0 or rounds > 50:
                return rounds


def certified_balances(L: Ledger, w: World) -> dict:
    """Balances over the receipts that count for consensus (genesis + certified; what checkpoint_body settles)."""
    inc, out = {}, {}
    for rid, q in L.redeemed.items():
        if q["from"] == w.issuer or rid in L.certs:
            inc[q["to"]] = inc.get(q["to"], 0) + q["amount"]
            out[q["from"]] = out.get(q["from"], 0) + q["amount"]
    return {a: inc.get(a, 0) - out.get(a, 0) for a in (set(inc) | set(out)) - {w.issuer}}


def check_invariants(tc: unittest.TestCase, w: World, L: Ledger, label: str, listed_negative=None) -> dict:
    """listed_negative: a list to collect accounts whose LISTED balance is below zero instead of failing (test 3 measures
    the one known way there: an uncertified receipt beyond cover under a certified one, see its docstring)."""
    accounts = (set(L.incoming) | set(L.outgoing)) - {w.issuer}
    balances = {a: L.balance(a) for a in accounts}
    tc.assertEqual(sum(balances.values()), w.total, f"{label}: the sum of all balances is not the genesis total")
    for a, b in balances.items():
        if b < 0 and listed_negative is not None:
            listed_negative.append(a)
        else:
            tc.assertGreaterEqual(b, 0, f"{label}: negative balance of {a[:8]}")
            tc.assertLessEqual(L.outgoing.get(a, 0), L.incoming.get(a, 0), f"{label}: {a[:8]} spent more than it received")
        tc.assertLessEqual(L.available(a), max(b, 0), f"{label}: secure balance above the listed balance of {a[:8]}")
    for a, b in certified_balances(L, w).items():
        tc.assertGreaterEqual(b, 0, f"{label}: negative CERTIFIED balance of {a[:8]} (consensus state)")
    tc.assertEqual(L.total_supply(), w.total, f"{label}: circulation moved without the rule account")
    numbers = [(q["from"], q["counter"]) for q in L.redeemed.values() if q["from"] != w.issuer]
    tc.assertEqual(len(numbers), len(set(numbers)), f"{label}: one number recorded twice")
    for q in L.redeemed.values():
        tc.assertEqual(receipt_id(q), f"{q['from']}:{q['counter']}")
    return balances


def picture(L: Ledger, w: World) -> tuple:
    accounts = (set(L.incoming) | set(L.outgoing)) - {w.issuer}
    return L.digest(), {a: L.balance(a) for a in sorted(accounts)}, L.total_supply()


class MoneyProperties(unittest.TestCase):
    def worlds(self, **kw):
        for seed in range(SEEDS):
            w = World(seed, **kw)
            w.run(STEPS)
            yield seed, w

    def honest_nodes_agree(self, seed, w) -> tuple:
        pictures = []
        for acc, L in w.L.items():
            check_invariants(self, w, L, f"seed {seed} node {acc[:8]}")
            recorded = {(q["from"], q["counter"]) for q in L.redeemed.values() if q["from"] != w.issuer}
            self.assertEqual(recorded, w.signed, f"seed {seed}: a live node holds other numbers than were signed")
            pictures.append(picture(L, w))
        self.assertEqual(len({p[0] for p in pictures}), 1, f"seed {seed}: live nodes disagree on the list head")
        return pictures[0]

    def test_1_honest_world_conserves_money_never_negative_no_double_spend(self):
        """Every receipt was covered when it was made (the honest client never signs beyond `available`): the sums,
        no negative balance, every signed number exactly once on every live node; a late node that syncs from ONE
        neighbour (its pages in record order) ends with the same list, balances and circulation."""
        worlds = refused = payments = diverged_random = diverged_mixed = extra_rounds = 0
        for seed, w in self.worlds():
            worlds += 1
            refused, payments = refused + w.refused, payments + len(w.signed)
            self.assertGreater(len(w.signed), 0, f"seed {seed}: no payment happened, the world is too poor")
            ref = self.honest_nodes_agree(seed, w)
            rng = random.Random(seed)
            for i in range(OBSERVERS):   # (1) the protocol's order: one neighbour's pages
                O = w.observer()
                rounds = w.feed(O, w.pages_of_neighbour(w.L[rng.choice(w.keys).id]))
                # one pass would do if _absorb kept the page's record order; it sorts a page by number across payers
                # (for TPM histories), so a chain longer than its 4 passes inside one page waits for the repetition
                extra_rounds += rounds > 2
                check_invariants(self, w, O, f"seed {seed} observer {i}")
                self.assertEqual(picture(O, w), ref, f"seed {seed}: observer {i} (one neighbour) differs")
            # measured: random pages, and two neighbours' page streams interleaved
            O = w.observer()
            w.feed(O, w.pages_random(rng))
            check_invariants(self, w, O, f"seed {seed} random order")
            diverged_random += picture(O, w) != ref
            O = w.observer()
            w.feed(O, w.pages_interleaved(rng, [w.L[k.id] for k in rng.sample(w.keys, 2)]))
            check_invariants(self, w, O, f"seed {seed} interleaved")
            diverged_mixed += picture(O, w) != ref
        self.assertGreater(refused, 0, "no overdraft was ever attempted: the random walk is too tame")
        print(f"\n  {worlds} worlds, {payments} payments, {refused} overdrafts refused by pay(); one-neighbour sync agrees "
              f"in all ({extra_rounds} of {worlds * OBSERVERS} needed a repeated page); without certificates a random page "
              f"order differed in {diverged_random}, two neighbours interleaved in {diverged_mixed} worlds (sums held in "
              f"every one)", file=sys.stderr)

    def test_2_with_confirmers_any_order_of_receipts_and_certificates_agrees(self):
        """The main network: four confirmers certify every payment. Observers hear receipts and certificates in random
        orders (shuffled again on every repetition) and end with the same list head, balances and circulation."""
        worlds = payments = 0
        for seed, w in self.worlds(confirmers=4):
            worlds += 1
            payments += len(w.signed)
            self.assertEqual(len(w.certs), len(w.signed), f"seed {seed}: a covered payment got no certificate")
            ref = self.honest_nodes_agree(seed, w)
            for i in range(OBSERVERS):
                rng = random.Random(seed * 100 + i)
                O = w.observer()
                rounds = w.feed(O, w.pages_random(rng), certs=list(w.certs.values()), rng=rng)
                self.assertLessEqual(rounds, 50, f"seed {seed}: observer {i} never converged")
                check_invariants(self, w, O, f"seed {seed} certified observer {i}")
                self.assertEqual(picture(O, w), ref, f"seed {seed}: certified observer {i} differs")
                self.assertEqual(set(O.certs), set(w.certs))
        print(f"\n  {worlds} certified worlds, {payments} payments: {OBSERVERS} observers per world in random orders "
              f"agree with the live nodes", file=sys.stderr)

    def test_3_receipts_beyond_cover_never_break_sums(self):
        """A modified client signs receipts beyond its cover (the real key, past `pay`). The live nodes refuse them;
        the confirmers give them no certificate; every node holds the sums; the certified balances (what a checkpoint
        settles) are never negative; every observer holds exactly the certified receipts. Measured: how many such
        receipts a late node takes uncertified once later income covers them (valid signatures of the payer over its
        own money), and on how many observers the LISTED balance of such a payer goes below zero: `take_cert` records a
        certified receipt whatever the local cover (the confirmers checked it), and an uncertified receipt beyond cover
        recorded earlier stays, so the listed (not the secure, not the certified) balance can show a minus on that node
        until a checkpoint rebuilds the list. Open follow-up (release watch run 2): evict uncertified receipts of a
        payer when a certified one lands above its cover."""
        worlds = forged = taken_late = certified_forged = 0
        negative = []
        for seed, w in self.worlds(forge=True, confirmers=4):
            worlds += 1
            forged += len(w.forged)
            forged_ids = {receipt_id(f) for f in w.forged}
            certified_forged += len(forged_ids & set(w.certs))
            heads = set()
            for acc, L in w.L.items():
                check_invariants(self, w, L, f"seed {seed} node {acc[:8]} (forgeries)")
                self.assertFalse(forged_ids & set(L.redeemed), f"seed {seed}: a live node took a receipt beyond cover")
                heads.add(L.digest())
            self.assertEqual(len(heads), 1, f"seed {seed}: live nodes disagree")
            ref = picture(next(iter(w.L.values())), w)
            for i in range(OBSERVERS):
                rng = random.Random(seed * 100 + i)
                O = w.observer()
                w.feed(O, w.pages_random(rng), certs=list(w.certs.values()), rng=rng)
                check_invariants(self, w, O, f"seed {seed} observer {i} (forgeries)", listed_negative=negative)
                late = forged_ids & set(O.redeemed)
                taken_late += len(late)
                self.assertEqual(set(O.certs), set(w.certs), f"seed {seed}: observer {i} misses a certified receipt")
                self.assertTrue(set(w.certs) <= set(O.redeemed))
                self.assertEqual(picture(O, w)[2], ref[2])
                if not late:
                    self.assertEqual(picture(O, w), ref)
        self.assertGreater(forged, 0, "no receipt beyond cover was ever signed: the random walk is too tame")
        self.assertEqual(certified_forged, 0, "the confirmers certified a receipt beyond cover")
        print(f"\n  {worlds} worlds, {forged} receipts beyond cover: refused live, never certified, sums and certified "
              f"balances held everywhere; late nodes took {taken_late} of them uncertified once later income covered them, "
              f"listed balance below zero on {len(negative)} observer/account pairs", file=sys.stderr)

    def test_4_sub_byte_change_never_disappears(self):
        """Many payments of odd unit amounts (1 BYTE = 10^8 units): the units add up exactly, no rounding anywhere."""
        for seed, w in self.worlds():
            for L in w.L.values():
                accounts = (set(L.incoming) | set(L.outgoing)) - {w.issuer}
                self.assertEqual(sum(L.balance(a) for a in accounts), w.total)
                for q in L.redeemed.values():
                    self.assertIsInstance(q["amount"], int)
                    if q["from"] != w.issuer:
                        self.assertGreaterEqual(q["amount"], units.MIN_RECEIPT)
            odd = [q for q in w.stream if q["amount"] % B]
            if seed == 0:
                self.assertGreater(len(odd), 0, "no sub-BYTE amount in the stream, the test proves nothing about change")

    def test_5_cloned_key_reusing_a_number_is_recorded_once_and_blocked_everywhere(self):
        """A restored backup of a payer that missed part of the list signs an old number again (another recipient or
        amount): every node keeps exactly one version, builds the fraud proof and blocks the payer; sums still hold."""
        clones = 0
        for seed, w in self.worlds():
            rng = random.Random(seed + 7)
            payer = max(w.keys, key=lambda k: len([q for q in w.stream if q["from"] == k.id]))
            mine = [q for q in w.stream if q["from"] == payer.id and (payer.id, q["counter"]) in w.signed]
            if len(mine) < 2:
                continue
            # the clone heard the stream only up to the middle of the payer's own receipts (in record order)
            cut = w.stream.index(mine[len(mine) // 2])
            C = w.node(payer)
            w.feed(C, [w.stream[i:i + PAGE] for i in range(0, cut, PAGE)])
            C.check_waiting(online=True)   # the clone is online: what it heard to itself becomes secure
            self.assertLess(C.counter, mine[-1]["counter"] + 1, "the clone must be behind")
            if C.available() < units.MIN_RECEIPT:
                continue
            clones += 1
            other = rng.choice([k for k in w.keys if k is not payer]).id
            dup = C.pay(other, rng.randint(units.MIN_RECEIPT, C.available()))
            self.assertIn((payer.id, dup["counter"]), w.signed, "the clone re-used a number of the real payer")
            first = next(q for q in mine if q["counter"] == dup["counter"])
            self.assertNotEqual(receipt_text(first), receipt_text(dup))
            for i in range(OBSERVERS):
                # a late node hears one neighbour's pages (record order, so the first version is covered) and the
                # duplicate from somewhere else, at a random point
                pages = w.pages_of_neighbour(w.L[payer.id])
                pages.insert(random.Random(seed * 100 + i).randrange(len(pages) + 1), [dup])
                O = w.observer()
                w.feed(O, pages)
                bal = check_invariants(self, w, O, f"seed {seed} observer {i} (double spend)")
                held = O.redeemed.get(receipt_id(dup))
                self.assertIsNotNone(held)
                self.assertIn(receipt_text(held), (receipt_text(first), receipt_text(dup)))
                self.assertTrue(O.is_blocked(payer.id), f"seed {seed}: observer {i} saw both versions and did not block")
                self.assertEqual(len(O.proofs), 1)
                self.assertGreaterEqual(bal.get(payer.id, 0), 0)
            # the live nodes hear the duplicate too: blocked, nothing reversed
            for L in w.L.values():
                L.absorb_list([dup])
                self.assertTrue(L.is_blocked(payer.id))
                self.assertEqual(receipt_text(L.redeemed[receipt_id(dup)]), receipt_text(first), "first version wins")
                check_invariants(self, w, L, f"seed {seed} node after proof")
                if L.k.id == payer.id:
                    with self.assertRaises(Rejected) as cm:
                        L.pay(other, units.MIN_RECEIPT)
                    self.assertEqual(cm.exception.reason, "fraud", "the blocked payer cannot pay any more")
                elif L.k.id == other:
                    with self.assertRaises(Rejected) as cm:
                        L.accept(dup, online=True)
                    self.assertIn(cm.exception.reason, ("fraud", "duplicate"))
        self.assertGreater(clones, 0)
        print(f"\n  {clones} double spends by a cloned key: one version kept, payer blocked on every node", file=sys.stderr)

    def test_7_fresh_node_is_complete_after_one_delivery_of_one_neighbours_pages(self):
        """The first sync of a fresh node (also the recovery of R25): a neighbour sends its list once, in record order,
        in pages of the real size (LIST_MAX); a neighbour never repeats a page (`pages(after=...)`). The fresh node must
        hold the whole list after that one delivery. Before the fix in `_page_order` (balance.py) 22 of 60 such syncs
        ended incomplete (the page was sorted by number across payers); the per-payer order of a TPM history is kept."""
        from mesh.balance import LIST_MAX, _page_order
        incomplete = 0
        for seed, w in self.worlds():
            N = w.L[w.keys[seed % ACTORS].id]
            O = w.observer()
            for page in N.pages(LIST_MAX):
                O.absorb_list(page)
            incomplete += picture(O, w) != picture(N, w)
            self.assertEqual(picture(O, w), picture(N, w), f"seed {seed}: fresh node incomplete after one delivery")
            # the page order: the sender's order across payers, number order inside each payer
            page = [q for p in N.pages(LIST_MAX) for q in p]
            shuffled = list(page)
            random.Random(seed).shuffle(shuffled)
            ordered = _page_order(shuffled)
            self.assertEqual(sorted(map(receipt_id, ordered)), sorted(map(receipt_id, shuffled)))
            for payer in {q["from"] for q in page}:
                mine = [q["counter"] for q in ordered if q["from"] == payer]
                self.assertEqual(mine, sorted(mine), "each payer's own receipts in number order")
            slots = [q["from"] for q in shuffled]
            self.assertEqual([q["from"] for q in ordered], slots, "the payer of every position stays: the sender's order")
        self.assertEqual(incomplete, 0)

    def test_6_control_a_tampered_receipt_is_never_recorded(self):
        """One receipt of the stream gets another amount under the same signature: no node records that version
        (the checks above are not satisfied by accident), and a tampered copy is no proof against the payer."""
        w = World(1)
        w.run(STEPS)
        real = next(q for q in w.stream if (q["from"], q["counter"]) in w.signed)
        bad = dict(real, amount=real["amount"] + 1)
        O = w.observer()
        stream = [bad if q is real else q for q in w.stream]
        w.feed(O, w.pages_random(random.Random(5), stream=stream))
        self.assertIsNone(O.redeemed.get(receipt_id(real)), "the tampered version never reaches the list")
        check_invariants(self, w, O, "control")
        self.assertFalse(O.is_blocked(real["from"]), "a tampered copy is no proof against the payer")


if __name__ == "__main__":
    unittest.main()
