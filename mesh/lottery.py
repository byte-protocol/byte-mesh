"""Verifiable relay draw (Zufallsnachweis) for the round reward (mesh/reward.py). owner 14.12.2026 19:50 / 20:29.

Why: the reward is paid for relaying that was PAID for. Whoever could pick the relay that earns a lot would pay his own
relay with his own money and collect the whole round (task 41d0: a changed node with self-trade takes ~100 %). So the
relay that earns the lot is DRAWN, and everyone can check the draw:

1. Round seed, commit-reveal (like RANDAO): in round r-1 every relay publishes a COMMITMENT c = H(network, r, nonce)
   (H(network, node, r, nonce) in a «commit:node» network, task 3812: the account is bound in, a copied commitment
   under another signature verifies nowhere) signed with its node key; in round r it REVEALS the nonce. seed_r = H(seed_{r-1}, r, all revealed nonces sorted).
   Nobody knows seed_r before the reveals, and a relay that withholds its reveal only removes its own nonce (one bit of
   bias per withholder; the known RANDAO limit, named in the docs). seed_0 = H(network). A commitment moves the seed
   only on a node that got it while round r-1 ran (`Beacon.heard`, task 96c3): one fed in later, after the reveals
   were seen, is no input.
2. Ticket (task 9699): the first paid relaying receipt of round r of a payer (reference "relay:<r>:<nonce>", amount
   at least MIN_LOT, payer and relay of different owners, payer older than AGE_ROUNDS). One ticket per payer and round,
   pumping more receipts adds nothing.
3. Draw AFTER the round: the lot of a ticket goes to relays_sorted[H(seed_{r+1}, P) mod n] over the ELIGIBLE relays
   (on the closing list = revealed for r+1, and paid a ticket-sized receipt in round r by another owner), WHOEVER the
   payer paid. seed_{r+1} does not exist while the payer pays, so he cannot steer his ticket, and skipping
   unfavourable draws is impossible. A withheld reveal for r+1 removes the withholder from the list.
4. Settlement (since task fe48, owner 15.12.2026 20:08): NOT the tickets above any more but WAGE TICKETS with drawn
   relays (section «wage traffic» below): settle -> reward.rule_receipts (80 % relays by wage weight, 20 % stakers by
   stake) -> Ledger.record_rule. lots() stays for the attack tests of 0.42 / d7ce. Deterministic for everyone who holds the
   same receipts and reveals.

Why tickets and not «paid the drawn relay» (the rule up to 0.41): with the draw known while paying, a payer pays
only when his own relay is drawn; with A free accounts and relay share x that is x*A free lots per round, money in a
circle back to himself (measured: 1 of 11 relays and 2000 accounts took 80 %, with 10 extra relay ids 98 %). With
tickets the attacker's share is the share of the eligible list he holds, however much he sends in a circle, however
many accounts or friends he has (tests/test_reward_attacks.py).

Sybil relays without stake (task d7ce, owner 15.12.2026 11:53: W25 «Platz nach Pfand gewichten» = NO, opening a
relay stays free and without stake, everybody must be able to earn). Up to here a place on the eligible list was a node
id that reveals plus one self-paid receipt, so k relay ids gave k shares. With `place_of` (attested network lines,
mesh/places.py; the Sybil guard of 12.12. 07:24 «payment by real device/real line, never by wallet») two
things change:
- PLACE = LINE. Relay ids and payer accounts on one attested line are ONE place: one ticket per paying line, one draw
  slot per relay line; a payer and a relay on the same line are no ticket (a line cannot pay itself).
- THE LOT FOLLOWS THE CUSTOMER. The ticket of an attested paying line is drawn (seed_{r+1}) only among the places it
  really paid in round r, so its lot goes to whoever relayed for it; paying more relays splits it, never adds (cap
  per payer = 1 lot). A ticket of an account WITHOUT an attested line (free keys) is drawn among the attested places
  only, and all of them together are ONE ticket per round: free keys add nothing. Without any line it is the 0.42 rule.
A relay without a line attestation still earns: every attested customer it relayed for sends it that customer's lot.
The `weights` hook (stake) stays in the code for the tests but is NOT used for relays (W25 = no). in_time is the hook
for the round close (receipts known before seed_{r+1}); agreement on the set of receipts of a round is the open point
(gossip ledger without blocks).
"""
from . import reward, units
from .crypto import canonical, sha, verify

AGE_ROUNDS = 144               # a payer counts after one day of rounds (keys are cheap, time is not): reward.DAY_ROUNDS of the network


@units.on_change
def _rescale_age():
    global AGE_ROUNDS
    AGE_ROUNDS = reward.DAY_ROUNDS


@units.on_change
def _rescale():
    """MIN_LOT / PLACE_LOT follow the unit of the network (units.apply, task 44bc): 1.00 BYTE under both rules."""
    global MIN_LOT, PLACE_LOT
    MIN_LOT = 1 * units.UNITS_PER_BYTE   # at least 1.00 BYTE paid (task 333a minimum receipt)
    PLACE_LOT = MIN_LOT            # the free lot of every chip place of the closing list, each round (owner 21.12.2026 22:41,
    #                                task a2db, docs/PLACE-LOT.md): weight 1 B = one relayed byte; wage traffic adds on top


REF_PREFIX = "relay:"
UNATTESTED = "U:"              # the one ticket of all payers without an attested line (place rule, task d7ce)
LATE = 1 << 62                 # «heard round» of a commitment this beacon never saw arrive: never in time


class BadBeacon(Exception):
    pass


# ---------- references ----------

def relay_reference(r: int, nonce_hex: str) -> str:
    """The invoice reference a creditor hands out: round and a fresh random part (node._send_invoice)."""
    return f"{REF_PREFIX}{int(r)}:{nonce_hex}"


def parse_reference(ref):
    """(round, nonce) of a relaying reference, else None."""
    if not isinstance(ref, str) or not ref.startswith(REF_PREFIX):
        return None
    parts = ref[len(REF_PREFIX):].split(":", 1)
    if len(parts) != 2 or not parts[1]:
        return None
    try:
        return int(parts[0]), parts[1]
    except ValueError:
        return None


# ---------- beacon: commit-reveal ----------

def _commit_text(m: dict) -> bytes:
    return b"BYTE-commit|" + canonical({k: m[k] for k in ("network", "node", "round", "c")})


def _reveal_text(m: dict) -> bytes:
    return b"BYTE-reveal|" + canonical({k: m[k] for k in ("network", "node", "round", "nonce")})


# the texts the account key signs; a phone's CHIP key signs the same texts (field «chip», mesh/rounds.py, audit K3)
commit_text = _commit_text
reveal_text = _reveal_text


def commitment(network: str, r: int, nonce: bytes, node: str | None = None) -> str:
    """c = H(network, r, nonce); with `node` (a «commit:node» network, fairnet.commit_node, task 3812 / security audit 6373
    B5) c = H(network, node, r, nonce): the commitment binds the ACCOUNT too, so a copy of somebody's commitment under
    another signature (and the later reveal of the same nonce from that account) verifies nowhere. Another domain
    string, so the two forms never collide. Networks without the tag keep the old form for ever."""
    if node is not None:
        return sha(b"BYTE-beacon|node", network.encode(), str(node).encode(), str(int(r)).encode(), nonce).hex()
    return sha(b"BYTE-beacon", network.encode(), str(int(r)).encode(), nonce).hex()


def commit(signing_key, network: str, r: int, nonce: bytes, bind: bool = False) -> dict:
    """A relay's commitment for round r (published during round r-1). bind=True: the «commit:node» form (task 3812)."""
    m = {"network": network, "node": signing_key.id, "round": int(r),
         "c": commitment(network, r, nonce, signing_key.id if bind else None)}
    m["sig"] = signing_key.sign(_commit_text(m))
    return m


def reveal(signing_key, network: str, r: int, nonce: bytes) -> dict:
    """The matching reveal (published during round r)."""
    m = {"network": network, "node": signing_key.id, "round": int(r), "nonce": nonce.hex()}
    m["sig"] = signing_key.sign(_reveal_text(m))
    return m


def check_commit(m, network: str) -> bool:
    try:
        return (m["network"] == network and type(m["round"]) is int and isinstance(m["c"], str) and len(m["c"]) == 64
                and verify(m["node"], _commit_text(m), m["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def check_reveal(m, network: str, commits: dict, bind: bool = False) -> bool:
    """A reveal counts only with the node's commitment of the same round (commits = {node id: commitment dict}).
    bind=True («commit:node», task 3812): the commitment must be the one of THIS account for this nonce."""
    try:
        c = commits.get(m["node"])
        return (c is not None and m["network"] == network and c["round"] == m["round"] and type(m["round"]) is int
                and isinstance(m["nonce"], str) and len(m["nonce"]) == 64
                and commitment(network, m["round"], bytes.fromhex(m["nonce"]), m["node"] if bind else None) == c["c"]
                and verify(m["node"], _reveal_text(m), m["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def genesis_seed(network: str) -> bytes:
    return sha(b"BYTE-seed-0", network.encode())


def seed(prev_seed: bytes, r: int, reveals: list) -> bytes:
    """seed_r from the previous seed and the revealed nonces (order-independent: sorted)."""
    nonces = sorted(bytes.fromhex(m["nonce"]) for m in reveals)
    return sha(b"BYTE-seed", prev_seed, str(int(r)).encode(), *nonces)


class Beacon:
    """Keeps commitments and reveals per round and derives the seeds; the relay list of a round = the nodes that
    revealed for it (their ACCOUNTS, given by the caller, are what the draw picks from).

    IN TIME (task 96c3, the same rule as the wage tickets of audit K1): a commitment for round r moves the seed only if
    THIS beacon got it while round r-1 ran at the latest (`heard`, the round in which it arrived here). A commitment
    that arrives later (as history, or carried by a vote request) is kept, so its reveal is valid and travels on, but
    the reveal is no input of seed_r: whoever saw the honest reveals of round r first and then made a commitment for r
    (nonces tried offline) cannot pick the seed. A caller without a clock (heard None) takes everything in time.

    bind=True («commit:node» in the genesis name, fairnet.commit_node; task 3812, security audit 6373 B5): a reveal
    verifies only against a commitment of the account's own form H(network, node, r, nonce); a commitment copied from
    another account (same c, another signature) is kept as a message but its reveal is refused."""

    def __init__(self, network: str, bind: bool = False):
        self.network = network
        self.bind = bool(bind)
        self.commits = {}      # round -> {node: commitment}
        self.reveals = {}      # round -> {node: reveal}
        self.heard = {}        # (round, node) -> round in which the commitment arrived here (None: no clock)
        self.double_commits = {}   # (round, node) -> [first, second]: two DIFFERENT valid commitments of one account for one
        #                            round (evidence, task dc24; the first one heard keeps counting, nothing else changes)
        self.seeds = {0: genesis_seed(network)}

    def take_commit(self, m, current: int | None = None, heard: int | None = None) -> bool:
        """current = the round now: a commitment for round r counts only while round r-1 runs (a late commitment,
        made after the honest reveals were seen, could try nonces offline and pick the seed; review task 9699).
        heard = the round in which it arrived here (default `current`); history passes current None and heard = now."""
        if not check_commit(m, self.network) or (current is not None and m["round"] != current + 1):
            return False
        heard = current if heard is None else heard
        key = (m["round"], m["node"])
        first = self.commits.setdefault(key[0], {}).setdefault(key[1], m)   # the first commitment of a node stays
        if first["c"] != m["c"] and key not in self.double_commits:
            # a second, DIFFERENT commitment of the same account for the same round: kept as evidence (task dc24), not
            # silently dropped as before; which one counts is unchanged (the first), that is the owner's rule question
            self.double_commits[key] = [first, m]
            while len(self.double_commits) > 4096:
                self.double_commits.pop(min(self.double_commits))
        old = self.heard.get(key, LATE)
        if first["c"] == m["c"] and old is not None and (heard is None or heard < old):   # the earliest arrival counts
            self.heard[key] = heard
            for k in [k for k in self.seeds if k >= key[0]]:
                del self.seeds[k]
        return True

    def in_time(self, r: int, node: str) -> bool:
        """The commitment of `node` for round r arrived here while round r-1 ran at the latest."""
        if node not in self.commits.get(r, {}):
            return False
        h = self.heard.get((r, node))
        return h is None or h < r

    def take_reveal(self, m, current: int | None = None) -> bool:
        """current = the round now: a reveal for round r counts only while round r runs."""
        if not isinstance(m, dict) or not check_reveal(m, self.network, self.commits.get(m.get("round"), {}), self.bind):
            return False
        if current is not None and m["round"] != current:
            return False
        self.reveals.setdefault(m["round"], {})[m["node"]] = m
        for k in [k for k in self.seeds if k >= m["round"]]:   # a seed read earlier is derived again with this reveal
            del self.seeds[k]
        return True

    def timely(self, r: int) -> dict:
        """{node: reveal} of round r whose commitment arrived here in time: the inputs of seed_r."""
        return {n: m for n, m in self.reveals.get(r, {}).items() if self.in_time(r, n)}

    def revealed(self, r: int) -> list:
        """Every node with a valid reveal for round r (also one whose commitment came late here)."""
        return sorted(self.reveals.get(r, {}))

    def seed(self, r: int) -> bytes:
        """seed_r, derived round by round (seed_0 is fixed; a round without reveals still moves the seed on)."""
        if r < 0:
            raise BadBeacon("no rounds before the start")
        for k in range(1, r + 1):
            if k not in self.seeds:
                self.seeds[k] = seed(self.seeds[k - 1], k, list(self.timely(k).values()))
        return self.seeds[r]


# ---------- draw and lots ----------

def draw(seed_r: bytes, payer: str, relays: list, weights: dict | None = None) -> str:
    """The relay (account) drawn for a payer: uniform over the sorted relay list, or by `weights` {relay: int}
    (a relay with weight 0 is never drawn; splitting one weight over many accounts changes nothing)."""
    rel = sorted(set(relays))
    if weights is not None:
        rel = [x for x in rel if int(weights.get(x, 0)) > 0]
    if not rel:
        raise BadBeacon("no relays in this round")
    h = int.from_bytes(sha(b"BYTE-draw", seed_r, payer.encode()), "big")
    if weights is None:
        return rel[h % len(rel)]
    total = sum(int(weights[x]) for x in rel)
    i = h % total
    for x in rel:
        i -= int(weights[x])
        if i < 0:
            return x
    return rel[-1]                       # pragma: no cover - unreachable


def is_ticket(q: dict, r: int, owner_key=None) -> bool:
    """A paid relaying receipt of round r from someone to a relay of ANOTHER owner, big enough (task 9699).
    owner_key maps an account to its owner (default: the account; the node passes its own-devices map)."""
    if not isinstance(q, dict):
        return False
    p = parse_reference(q.get("reference"))
    if p is None or p[0] != r or type(q.get("amount")) is not int or q["amount"] < MIN_LOT:
        return False
    if not (isinstance(q.get("from"), str) and isinstance(q.get("to"), str) and type(q.get("counter")) is int):
        return False
    if reward.RULE_ACCOUNT in (q["from"], q["to"]):
        return False
    own = owner_key or (lambda a: a)
    return own(q["from"]) != own(q["to"])


def first_rounds(receipts) -> dict:
    """First round a payer was seen paying for relaying (from the references). Only as good as the references are
    honest; the docs name this."""
    first = {}
    for q in receipts:
        p = parse_reference(q.get("reference")) if isinstance(q, dict) else None
        if p is not None and p[0] >= 0:
            first[q["from"]] = min(first.get(q["from"], p[0]), p[0])
    return first


def lots(receipts, r: int, seed_close: bytes, relays: list, first_seen: dict | None = None, payer_key=None,
         owner_key=None, weights: dict | None = None, in_time=None, place_of=None) -> dict:
    """{relay: lots} of round r (task 9699: tickets, not «paid the drawn relay»).

    - TICKET: the first (lowest number) paid relaying receipt of round r of a payer identity, at least MIN_LOT, payer
      and relay of different owners, payer older than AGE_ROUNDS. One ticket per payer identity, pumping adds nothing.
    - ELIGIBLE: the relays of the closing list (`relays` = the accounts that revealed for round r+1) that were paid
      at least one ticket-sized receipt in round r by another owner: proof of paid relaying in this round.
    - The lot of a ticket goes to draw(seed_close, payer, eligible, weights), WHOEVER the payer paid. seed_close is
      seed_{r+1}: it is revealed only after the round, so a payer cannot know where his ticket lands and skipping
      gains nothing; self-paid traffic in a circle only adds tickets that land on all eligible relays alike.
    - weights: None = every eligible relay counts once (the rule today); a dict (e.g. stake) = by weight.
    - in_time(q) -> bool: the receipt was known (certified/witnessed) before seed_close was revealed; a receipt
      released later is no ticket (otherwise a payer could wait for the seed and release only lucky tickets).
    payer_key maps a receipt to the identity that counts (default: the account; the node passes its line/device key).
    - place_of(account) -> attested line or None (task d7ce, mesh/places.place_map): see the module text; None = 0.42."""
    if place_of is not None:
        return _place_lots(receipts, r, seed_close, relays, first_seen, payer_key, owner_key, weights, in_time, place_of)
    first_seen = first_rounds(receipts) if first_seen is None else first_seen
    listed = set(relays)
    best, paid = {}, set()
    for q in receipts:
        if not is_ticket(q, r, owner_key) or (in_time is not None and not in_time(q)):
            continue
        if q["to"] in listed:
            paid.add(q["to"])
        fr = first_seen.get(q["from"])
        if fr is None or r - fr < AGE_ROUNDS:
            continue
        key = payer_key(q) if payer_key else q["from"]
        if key not in best or q["counter"] < best[key]["counter"]:
            best[key] = q
    eligible = sorted(paid)
    if weights is not None:
        eligible = [x for x in eligible if int(weights.get(x, 0)) > 0]
    out = {}
    if not eligible:
        return out
    for key in sorted(best):
        to = draw(seed_close, key, eligible, weights)
        out[to] = out.get(to, 0) + 1
    return out


def _place_lots(receipts, r, seed_close, relays, first_seen, payer_key, owner_key, weights, in_time, place_of) -> dict:
    """lots() with attested lines (task d7ce): place = line, the lot of a paying line follows the places it paid."""
    first_seen = first_rounds(receipts) if first_seen is None else first_seen
    listed = set(relays)

    def place(a):                        # the draw slot of a relay account: its line, else the account alone
        t = place_of(a)
        return "L:" + t if t else "A:" + a

    best, paid, bought = {}, set(), {}
    for q in receipts:
        if not is_ticket(q, r, owner_key) or (in_time is not None and not in_time(q)):
            continue
        lp = place_of(q["from"])
        if lp is not None and lp == place_of(q["to"]):
            continue                     # a line paying a relay on the same line: no ticket, no proof of relaying
        if q["to"] in listed:
            paid.add(q["to"])
        fr = first_seen.get(q["from"])
        if fr is None or r - fr < AGE_ROUNDS:
            continue
        key = "L:" + lp if lp else UNATTESTED   # all tickets without a line are ONE ticket (review d7ce: a flood of
        # free keys gave a relay without customers its share of the attested places)
        if key not in best or q["counter"] < best[key]["counter"]:
            best[key] = q
        if lp and q["to"] in listed:
            bought.setdefault(key, set()).add(q["to"])
    if not any(k != UNATTESTED for k in best) and not any(place_of(x) for x in paid):
        # no line attested at all (start, test networks): the 0.42 rule, a ticket per payer over the paid relays
        return lots(receipts, r, seed_close, relays, first_seen, payer_key, owner_key, weights, in_time)
    eligible = sorted(paid)
    if weights is not None:
        eligible = [x for x in eligible if int(weights.get(x, 0)) > 0]
    if not eligible:
        return {}
    eligible_set = set(eligible)
    attested = [x for x in eligible if place_of(x)] or eligible   # no attested place at all: the 0.42 list
    out = {}
    for key in sorted(best):
        pool = sorted(bought.get(key, set()) & eligible_set) or attested
        slots = {}
        for x in pool:
            slots.setdefault(place(x), []).append(x)
        slot = draw(seed_close, key, list(slots))                 # one draw over places: ids on one line share it
        to = draw(seed_close, key + "|" + slot, slots[slot])      # then the relay account inside that place
        out[to] = out.get(to, 0) + 1
    return out


# ---------- wage traffic with drawn relays (owner 15.12.2026 20:08, task fe48) ----------
#
# The circle attack on the rule above: whoever pays his OWN relays gets the relay part of the reward for relays he paid
# himself (with the place rule his ticket even follows his own payment). the owner's answer: for traffic that earns a part
# of the round reward the SENDER does not choose the relays; they are drawn by verifiable randomness that nobody knows
# when the money is paid, from ALL relays of the round. So the money of circle traffic lands with strangers.
#
# - WAGE TICKET: a receipt from the sender TO the rule account (reward.RULE_ACCOUNT, nobody's key) with reference
#   «route:<r>», at least MIN_LOT, known before seed_{r+1} (in_time). Paying it costs the sender the amount; nothing
#   comes back to him except through the draw.
# - DRAW: after round r the closing seed seed_{r+1} draws HOPS (3, the privacy default) relays of different places for
#   every ticket: route(seed_close, receipt id, relays of the closing list). Same seed + same list = same relays for
#   everyone (the confirmers and every node can check it). The seed does not exist while the ticket is paid: no
#   foresight, no grinding over accounts or counters, no «send only when my relay is drawn».
# - PAYOUT: the rule pays every drawn relay amount // HOPS (reward.rule_receipts payouts, role «route»). The relays
#   carry the sender's data for that ticket (the app routes its wage traffic over them in the next round).
# - PLACE LOT (owner 21.12.2026 22:41, task a2db; docs/PLACE-LOT.md): every chip place of the closing list holds
#   PLACE_LOT (1 B) of weight for free each round, just for taking part in the free control channel (commit + reveal,
#   chip-signed, in time). So a device with 0 balance earns from its first round without paying, a quiet round with
#   stake still pays its relays, and with real wage traffic (a 1-MB page = 10^8 units) the traffic decides.
#   Control-channel bytes never weigh per byte (free to inflate), and a key without a chip holds no place and no lot.
# - WEIGHT: a relay's part of the relay pot = PLACE_LOT + what it got from wage tickets in the round. An owner of a share x of the
#   relay places gets x of every ticket's money and x of the weight, whoever pays, so circle traffic of T costs him
#   (1 - x) * T and adds nothing to his share (tests/sim_circle.py). Many real relays = the fair share, nothing more.
# - PLACES: with attested lines (mesh/places.py) relay ids on one line are one place, and all relays without a line
#   together are one place; without any attestation (start, test networks) every relay account is its own place.
# Traffic over relays the sender chooses (references «relay:<r>:<nonce>», paid directly) keeps its fee, but gives no
# weight and no part of the round reward.

ROUTE_PREFIX = "route:"
HOPS = 3                       # three relays per ticket, like the privacy default of every sending


def route_reference(r: int) -> str:
    """The reference of a wage ticket for round r."""
    return f"{ROUTE_PREFIX}{int(r)}"


def parse_route_reference(ref):
    """Round of a wage-ticket reference, else None."""
    if not isinstance(ref, str) or not ref.startswith(ROUTE_PREFIX):
        return None
    try:
        return int(ref[len(ROUTE_PREFIX):])
    except ValueError:
        return None


def _slots(relays, place_of=None, shared: bool = False) -> dict:
    """{place: [relay accounts]}.
    Line rule (shared False, place_of from observer attestations, task d7ce): one place per attested line, every relay
    without one in the one UNATTESTED place; without any attestation every account is its own place.
    Chip rule (shared True, what the node wires; owner 15.12.2026 23:39 «one place per device via the security chip»,
    16.12.2026 13:52 «relay reward ONLY for devices with a verified chip»): a relay without a place (no enrolled TPM, no
    accepted key attestation with a locked boot loader) is in NO slot: it relays and earns its fees like everybody, but
    the round reward passes it by. There is no shared place any more: k keys without a chip = 0 places, not 1."""
    rel = sorted(set(relays))
    lines = {x: place_of(x) for x in rel} if place_of is not None else {}
    if shared:
        slots = {}
        for x in rel:
            if lines.get(x):
                slots.setdefault("L:" + lines[x], []).append(x)
        return slots
    if not any(lines.values()):
        return {"A:" + x: [x] for x in rel}
    slots = {}
    for x in rel:
        slots.setdefault("L:" + lines[x] if lines[x] else UNATTESTED, []).append(x)
    return slots


def route(seed_close: bytes, key: str, relays: list, hops: int = HOPS, place_of=None, shared: bool = False) -> list:
    """The drawn relays of one wage ticket: `hops` places drawn one after the other without repeat (uniform over the
    places), then one account inside each place. key = the ticket's receipt id."""
    slots = _slots(relays, place_of, shared)
    free, out = sorted(slots), []
    for i in range(min(int(hops), len(free))):
        slot = draw(seed_close, f"{key}|{i}", free)
        free.remove(slot)
        out.append(draw(seed_close, f"{key}|{i}|{slot}", slots[slot]))
    return out


def wage_tickets(receipts, r: int, in_time=None) -> list:
    """The wage tickets of round r: receipts TO the rule account with reference «route:<r>», at least MIN_LOT, known in
    time; sorted by receipt id (payer:counter), so every node walks them in the same order."""
    out = []
    for q in receipts:
        if not (isinstance(q, dict) and q.get("to") == reward.RULE_ACCOUNT and q.get("from") != reward.RULE_ACCOUNT
                and isinstance(q.get("from"), str) and type(q.get("counter")) is int and type(q.get("amount")) is int
                and q["amount"] >= MIN_LOT and parse_route_reference(q.get("reference")) == r):
            continue
        if in_time is not None and not in_time(q):
            continue
        out.append(q)
    return sorted(out, key=lambda q: (q["from"], q["counter"]))


def ticket_tuples(receipts, r: int, in_time=None) -> list:
    """The wage tickets of round r as [(payer, counter, amount)], sorted: what a round body names (mesh/rounds.py)."""
    return [(q["from"], q["counter"], q["amount"]) for q in wage_tickets(receipts, r, in_time)]


def payouts_of(tickets, seed_close: bytes, relays: list, place_of=None, shared: bool = False) -> list:
    """[(relay, ticket amount, hops)] for reward.rule_receipts from ticket tuples (payer, counter, amount)."""
    out = []
    for payer, counter, amount in tickets:
        hops = route(seed_close, f"{payer}:{counter}", relays, HOPS, place_of, shared)
        out += [(to, int(amount), len(hops)) for to in hops]
    return out


def route_payouts(receipts, r: int, seed_close: bytes, relays: list, place_of=None, in_time=None,
                  shared: bool = False) -> list:
    """[(relay, ticket amount, hops)] for reward.rule_receipts: every wage ticket of round r to its drawn relays."""
    return payouts_of(ticket_tuples(receipts, r, in_time), seed_close, relays, place_of, shared)


def wage_weights(payouts) -> dict:
    """{relay: units it got from wage tickets}: the relay weight of the round."""
    w = {}
    for to, amount, hops in payouts:
        w[to] = w.get(to, 0) + amount // hops
    return w


def taking_part(seed_close: bytes, r: int, relays: list, place_of) -> list:
    """Chip rule: ONE account per place (= per checked chip) takes part in the round, drawn inside its place by the
    closing seed; accounts without a place take no part (owner 16.12.2026 13:52). Without this k keys on one device
    (or k devices without a chip) would take k equal start shares."""
    out = []
    for slot, accs in sorted(_slots(relays, place_of, True).items()):
        out.append(accs[0] if len(accs) == 1 else draw(seed_close, f"part|{r}|{slot}", accs))
    return sorted(out)


def traffic_by_account(receipts, r: int, place_of=None) -> dict:
    """The receipted relaying traffic of round r (task b4d1, docs/REWARD.md §32): {relay account: units others paid it}.
    Counted: every paid relaying receipt whose reference names round r («relay:<r>:<nonce>»), at least MIN_LOT, payer and
    relay different accounts. Only a receipt the payer SIGNED counts: the money moved and the relay confirmed it, nothing
    else is a byte of traffic. Not counted: a receipt whose payer sits on the very chip place of the relay (a device paying
    itself; `place_of` maps an account to its chip place, None = unknown = counts). Every receipt counts once; the sum
    per account is what a round body names (mesh/rounds.py) and what `derive` weighs."""
    out = {}
    for q in receipts:
        if not (isinstance(q, dict) and isinstance(q.get("from"), str) and isinstance(q.get("to"), str)
                and type(q.get("counter")) is int and type(q.get("amount")) is int and q["amount"] >= MIN_LOT
                and q["to"] != q["from"] and q["to"] != reward.RULE_ACCOUNT and q["from"] != reward.RULE_ACCOUNT):
            continue
        p = parse_reference(q.get("reference"))
        if p is None or p[0] != r:
            continue
        if place_of is not None:
            pp = place_of(q["from"])
            if pp and pp == place_of(q["to"]):
                continue
        out[q["to"]] = out.get(q["to"], 0) + q["amount"]
    return dict(sorted(out.items()))


def traffic_weights(traffic: dict, seed_close: bytes, r: int, relays: list, place_of) -> dict:
    """{taking-part account: units} for the relay pot of round r. Chip rule: the traffic of a PLACE (= one checked chip,
    every account on it) is booked on the one account `taking_part` names for the place; traffic to an account without a
    place or off the closing list weighs nothing. No cap, nothing per account: a place weighs exactly what others paid it."""
    w = {}
    for slot, accs in sorted(_slots(relays, place_of, True).items()):
        who = accs[0] if len(accs) == 1 else draw(seed_close, f"part|{r}|{slot}", accs)
        w[who] = sum(max(0, int(traffic.get(a, 0))) for a in accs)
    return w


def settle(ledger, r: int, seed_close: bytes, relays: list, in_time=None, place_of=None,
           stakes: dict | None = None, shared: bool = False, fees: int = 0, whole: bool | None = None,
           place_lot: bool | None = None) -> list:
    """Derive and record the reward receipts of round r from this ledger's own list (seed_close = seed_{r+1}, relays =
    the closing list, place_of = attested lines or None, stakes = {account: stake} of the stakers taking part, 0
    allowed, Ledger.reward_stakes), fees = the fees this round pays out again on top of its reward (names.pot_fees;
    owner 16.12.2026 15:07: fees join the next round's reward instead of burning).

    The wage tickets of the round go out to their drawn relays; the relay pot (80 %) follows what every relay got from
    them on top of the free PLACE_LOT every chip place holds (owner 21.12.2026 22:41: taking part in the free control
    channel is the lot; a device with 0 balance earns from its first round), the staker pot (20 %) the stake. With
    `shared` (the node) only relays with a checked chip have a place, take part and are drawn: no chip, no place, no lot,
    no relay reward (owner 16.12.2026 13:52); a ticket that finds no attested relay stays in the rule account. Without
    `shared` (lab) the relays weigh 0 and, while nobody has weight, every taking part account gets the same (role start,
    reward.rule_receipts). Returns the new receipts."""
    receipts = [q for q in ledger.entries() if not reward.is_rule(q)]
    tickets = ticket_tuples(receipts, r, in_time)
    from . import fairnet
    if whole is None:   # the network's rule (task 4de8): from the name of its genesis block
        whole = fairnet.payout_whole(getattr(ledger, "g", None))
    if place_lot is None:   # the network's rule (task a2db): the tag «lot:place» in the name of its genesis block
        place_lot = fairnet.place_lot(getattr(ledger, "g", None))
    rr = derive(ledger.network, r, seed_close, relays, tickets, place_of, stakes, shared, fees, whole, place_lot)
    return ledger.record_rule(rr)


def derive(network: str, r: int, seed_close: bytes, relays: list, tickets: list, place_of=None,
           stakes: dict | None = None, shared: bool = False, fees: int = 0, whole: bool = False,
           place_lot: bool = False, traffic: dict | None = None, pay_traffic: bool = False, fees_work: bool = False) -> list:
    """The rule receipts of round r from the INPUTS alone (no ledger): seed_{r+1}, the closing list, the wage tickets as
    (payer, counter, amount), the places, the stakers, the fees. Everyone holding the same inputs derives bit for bit the
    same receipts; the round certificate of the confirmers (mesh/rounds.py, audit K4, task e6fa) fixes exactly these
    inputs, so a node whose own list differs mints the certified round and not its own."""
    payouts = payouts_of(tickets, seed_close, relays, place_of, shared)
    # PLACE LOT (owner 21.12.2026 22:41, task a2db): every chip place of the closing list holds PLACE_LOT for free, so a
    # device with 0 balance earns from its first round without paying anything and the relay pot is never empty while one
    # checked chip takes part (before: weight 0, and a round with stake but without any wage ticket paid the relays
    # nothing). Only the drawn wage tickets add weight: control-channel bytes never count per byte (chatter is free to
    # make: the PC heard ~10,000 times more beacon traffic than it relayed in an hour, task 8675). Only in a network whose
    # genesis name carries the tag «lot:place» (fairnet.place_lot, the default of every block since 0.90): a money rule
    # never changes under a running network, so a network made before (generalprobe 6) keeps the start-share rule and
    # nodes of every version mint the same receipts. Without the chip rule (shared False: the lab path without places)
    # the relays weigh 0 and the start rule applies.
    # PAY BY TRAFFIC (owner 26.12.2026 17:56, task b4d1, docs/REWARD.md §32; tag «pay:traffic», fairnet.pay_traffic): the
    # relay pot of the round goes to the chip places in proportion to the traffic others paid them in this round, as the
    # round body names it (`traffic`, receipted relaying payments of the round, lottery.traffic_by_account). No place lot, no
    # weight from wage tickets (their money still goes to their drawn relays): who forwarded nothing for others gets nothing
    # from the relay pot. A round without any traffic splits the relay pot equally between the taking part chip places
    # (weight 1 each, role «relay»), so a quiet network still pays whoever takes part and a device with 0 balance earns.
    # FEES BY WORK («fees:work», task e5bb, docs/REWARD.md §36): the fees are paid apart from the issuance, to the relays by
    # their work weight only: with pay:traffic the receipted traffic, else the wage tickets paid to them; never a place lot.
    work = None
    if fees_work:
        work = (traffic_weights(traffic or {}, seed_close, r, relays, place_of) if pay_traffic and shared
                else wage_weights(payouts))
    if pay_traffic and shared:
        part = traffic_weights(traffic or {}, seed_close, r, relays, place_of)
        if not any(part.values()):   # nobody forwarded anything for others in this round: the relay pot is split equally
            part = dict.fromkeys(part, 1)   # between the chip places that took part (no carry-over, no special account)
        return reward.rule_receipts(network, r, part, seed_close.hex(), notaries=stakes, payouts=payouts, fees=fees,
                                    whole=whole, work=work)
    part = (dict.fromkeys(taking_part(seed_close, r, relays, place_of), PLACE_LOT if place_lot else 0) if shared
            else dict.fromkeys(relays, 0))
    for a, w in wage_weights(payouts).items():
        part[a] = part.get(a, 0) + w
    return reward.rule_receipts(network, r, part, seed_close.hex(), notaries=stakes, payouts=payouts, fees=fees,
                                whole=whole, work=work)
