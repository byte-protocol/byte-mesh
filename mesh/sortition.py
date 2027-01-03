"""Drawn confirmer groups (checking groups, task 62b3, PROTOTYPE on branch komitee-62b3, not wired into node.py).

Today (mesh/notary.py) every confirmer votes on every payment, so the network confirms about as many payments as ONE
confirmer can (measured 15.12.2026, task 6d03: 4.4 to 10.8 secure payments/s). Here every payment is confirmed only by
the group of its payer, and many groups work side by side, so the capacity grows with the number of confirmers.

One rule for everybody, no limits, no special accounts:
- GROUPS: the number of groups of an epoch is G = floor(effective confirmers / GROUP_TICKETS), at least 1
  (effective confirmers = (sum w)^2 / sum w^2, the inverse Herfindahl index of the stakes: 1000 equal stakes = 1000,
  one stake of 99.8 % = about 1). G = 1 is exactly today's rule (everybody, exact stake, no draw).
- ACCOUNT -> GROUP: H(account) mod G. Fixed by the account alone, so an attacker cannot try accounts
  until one lands in a group he dominates (the seed only decides WHO sits in a group, never WHICH group an account has).
  Every slot (payer, number) of one payer goes to the same group in an epoch: two versions of one slot always meet the
  same confirmers, a double spend over two groups cannot happen.
- WHO SITS IN A GROUP: GROUP_TICKETS tickets drawn with replacement, each ticket lands on an account with probability
  stake / total stake (H(seed, epoch, group, i)). A member's vote weight = its tickets. Splitting a stake over many keys
  does not change the expected tickets (Sybil-neutral); a big stake sits in many groups and does the work of many groups.
  Threshold inside the group stays notary's «more than 2/3 of the weight».
- SEED: from the stakers, never from the free relays (lottery.py commit-reveal: m free relays that withhold = 2^m seeds to
  choose from = grinding a group). seed_{e+1} = H(seed_e, the reveal with the lowest weighted priority), priority =
  -ln(u)/stake (exponential race: the winner is drawn by stake). A staker can only bias the seed by withholding when ITS
  reveal is the lowest (probability = its stake share), one extra choice per epoch. The reveal must be a VRF output
  (RFC 9381 ECVRF-EDWARDS25519): an Ed25519 signature is NOT unique (the signer chooses the nonce), so in this prototype
  `reveal_value` is a stand-in and marked as such.
- HANDOVER between epochs: at the end of an epoch a group signs the state of its accounts; an honest member signs only a
  handover that contains every slot it voted for (`handover_ok`). A certificate (> 2/3) and a handover (> 2/3) share more
  than 1/3 of the weight, so while the attacker holds less than 1/3 of the group, a certified slot is always handed on and
  the next group can never certify a second version.
- INCOMING money: the recipient's group does not need to have seen the payment; the certificate of the payer's group is
  the proof (everybody derives every group from the stake records and the seed). The recipient's group records which
  certificates it has credited, so one certificate counts once.
- OFFLINE payments are untouched (trust class, no confirmers).

The price, stated honestly (docs/COMMITTEES.md, tests/sim_komitee.py): a drawn group is only as safe as its draw. With
exactly 1/3 bad stake no group size is safe (the draw lands above 1/3 half of the time); with 1/5 bad stake a group of
GROUP_TICKETS = 400 tickets fails with 1.8e-10 per group and epoch (docs/COMMITTEES.md).
"""
import math
from bisect import bisect_right

from .crypto import sha
from .notary import Committee

GROUP_TICKETS = 400          # tickets per group; tests/sim_komitee.py: 1/5 bad stake -> 1.8e-10 per group and epoch (712 for 1e-9 per year)


def effective_count(weights: dict) -> float:
    """(sum w)^2 / sum w^2: 1000 equal stakes = 1000, one dominating stake = about 1."""
    ws = [w for w in weights.values() if w > 0]
    if not ws:
        return 0.0
    s = sum(ws)
    return s * s / sum(w * w for w in ws)


def group_count(weights: dict, tickets: int = GROUP_TICKETS) -> int:
    return max(1, int(effective_count(weights) // tickets))


def group_of(account: str, groups: int) -> int:
    """H(account) mod groups. Independent of the seed and the epoch, so nobody can steer an account into a group; when
    the number of groups changes, the handover of the old groups carries every account's state to its new group."""
    if groups <= 1:
        return 0
    return int.from_bytes(sha(b"BYTE-group", account.encode()), "big") % groups


def draw_group(network: str, epoch: int, seed: bytes, group: int, weights: dict, tickets: int = GROUP_TICKETS) -> dict:
    """{account: tickets} of one group: `tickets` draws with replacement, each landing on an account by its stake."""
    accs = sorted(a for a, w in weights.items() if w > 0)
    cum, total = [], 0
    for a in accs:
        total += weights[a]
        cum.append(total)
    out = {}
    if not total:
        return out
    for i in range(tickets):
        x = int.from_bytes(sha(b"BYTE-ticket", network.encode(), seed, str(int(epoch)).encode(),
                               str(int(group)).encode(), str(i).encode()), "big") % total
        a = accs[bisect_right(cum, x)]
        out[a] = out.get(a, 0) + 1
    return out


def committee_for(payer: str, network: str, epoch: int, seed: bytes, weights: dict,
                  tickets: int = GROUP_TICKETS) -> Committee:
    """The confirmers that decide the slots of `payer` in `epoch`. With one group: everybody with the exact stake (today's
    rule unchanged). With more: the drawn group of the payer's prefix, weight = tickets."""
    g = group_count(weights, tickets)
    if g == 1:
        return Committee(network, epoch, dict(weights))
    return Committee(network, epoch, draw_group(network, epoch, seed, group_of(payer, g), weights, tickets))


# ---------- seed from the stakers ----------

def reveal_value(key, network: str, epoch: int) -> bytes:
    """STAND-IN for a VRF output (prototype only): the hash of the confirmer's Ed25519 signature over (network, epoch).
    Not unique against a cheating signer (free nonce); the real thing is an ECVRF proof (RFC 9381)."""
    return sha(b"BYTE-reveal", bytes.fromhex(key.sign(b"BYTE-reveal|" + network.encode() + b"|" + str(int(epoch)).encode())))


def priority(prev_seed: bytes, value: bytes, stake: int) -> float:
    """Exponential race: -ln(u)/stake; the lowest wins, with probability stake / total stake."""
    u = (int.from_bytes(sha(b"BYTE-prio", prev_seed, value), "big") + 1) / (2 ** 256 + 1)
    return -math.log(u) / stake


def next_seed(prev_seed: bytes, reveals: dict, weights: dict) -> bytes:
    """reveals = {account: value}. Only staked accounts count; without any reveal the seed still moves on."""
    best = None
    for acc, v in sorted(reveals.items()):
        w = weights.get(acc, 0)
        if w > 0:
            p = priority(prev_seed, v, w)
            if best is None or p < best[0]:
                best = (p, v)
    return sha(b"BYTE-seed-groups", prev_seed, best[1] if best else b"")


# ---------- handover between epochs ----------

def handover_ok(body: dict, my_votes: dict) -> bool:
    """body = {"slots": {rid: commitment or "conflict"}}; my_votes = {rid: commitment} this member voted for. An honest
    member signs only a handover that carries each of its votes (or marks the slot as a conflict: the payer signed two
    versions, which is a fraud proof against the payer and blocks it, balance.fraud)."""
    slots = body.get("slots", {}) if isinstance(body, dict) else {}
    return all(slots.get(rid) in (c, "conflict") for rid, c in my_votes.items())
