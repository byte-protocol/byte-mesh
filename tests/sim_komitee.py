"""Simulation for drawn confirmer groups (mesh/sortition.py, task 62b3). Not a unit test: prints the tables of
docs/COMMITTEES.md. Standard library only.

A  group size: smallest group (tickets) so that one group in one epoch fails with probability <= 1e-9, for a share f of
   bad stake. Fails = the attacker holds enough tickets to get two certificates for two versions (safety) or to block
   the group (liveness). With threshold > 2/3 both happen at the same point: more than 1/3 of the group.
B  the real draw (sortition.draw_group with SHA-256) against the formula: same tail, so the formula is the draw.
C  capacity with 10 ... 100,000 equal confirmers from the measured per-confirmer figure (task 6d03).
D  the seed: a seed from free relays (withholding) against the staker race.
E  the whole network over a year (all groups, all epochs).

python -I -X utf8 tests/sim_komitee.py
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import sortition  # noqa: E402
from mesh.crypto import sha  # noqa: E402

EPOCHS_PER_YEAR = 365 * 24 * 6          # 10-minute epochs (notary.EPOCH_S)


def log_pmf(k, n, p):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(p) + (n - k) * math.log1p(-p)


def tail(n, p, at_least):
    """P(X >= at_least), X ~ Binomial(n, p), summed in log space."""
    if at_least <= 0:
        return 1.0
    if at_least > n:
        return 0.0
    m = max(log_pmf(k, n, p) for k in range(at_least, n + 1))
    return math.exp(m) * sum(math.exp(log_pmf(k, n, p) - m) for k in range(at_least, n + 1))


def need(k, q):
    t = math.floor(q * k) + 1                 # votes for a certificate (more than q)
    return max(0, 2 * t - k), k - t + 1       # attacker tickets for two certificates / for blocking


def group_fail(k, f, q=2 / 3):
    a_safe, a_live = need(k, q)
    return tail(k, f, a_safe), tail(k, f, a_live)


def smallest(f, target, q=2 / 3, safety_only=False, hi=20000):
    lo_k = None
    k = 4
    while k <= hi:                            # coarse then fine
        s, l = group_fail(k, f, q)
        if s <= target and (safety_only or l <= target):
            lo_k = k
            break
        k = k + max(1, k // 20)
    if lo_k is None:
        return None
    k = max(4, lo_k - lo_k // 20 - 1)
    while True:
        s, l = group_fail(k, f, q)
        if s <= target and (safety_only or l <= target):
            return k
        k += 1


def part_a():
    print("A  Group size for 1e-9 per group and epoch (threshold > 2/3)")
    print("   bad share f | tickets k | fails at k=400")
    for f in (1 / 3, 0.30, 0.25, 0.20, 0.15, 0.10):
        k = smallest(f, 1e-9, hi=20000) if f < 1 / 3 else None
        s, l = group_fail(400, f)
        print(f"   {f:11.3f} | {k if k else 'none (the draw lands above 1/3 half the time)':>9} | {max(s, l):.2e}")
    print("   exactly 1/3 with a higher threshold (only double spend counted; blocking almost always):")
    for q in (0.75, 0.80):
        k = smallest(1 / 3, 1e-9, q=q, safety_only=True)
        print(f"   q={q:.2f}: k={k}, group blocked with probability {group_fail(k, 1 / 3, q)[1]:.3f}")
    print(f"   compare Ethereum: 128 members, attacker 1/3, attacker >= 2/3 of a committee: {tail(128, 1 / 3, 86):.1e}")
    print()


def part_b(trials=4000, k=60, f=0.25):
    """The real draw: 1000 equal stakes, the first f of them bad; count groups where the bad hold > 1/3 of the tickets."""
    ws = {f"{i:064x}": 100 for i in range(1000)}
    bad = {f"{i:064x}" for i in range(int(1000 * f))}
    a_safe, _ = need(k, 2 / 3)
    hits = 0
    for e in range(trials):
        d = sortition.draw_group("sim", e, sha(b"sim-seed"), 0, ws, k)
        if sum(v for a, v in d.items() if a in bad) >= a_safe:
            hits += 1
    print(f"B  Real draw, k={k}, f={f}, {trials} epochs: {hits / trials:.4f} of the groups above 1/3; formula {tail(k, f, a_safe):.4f}")
    print()


def capacity(n, c, k=sortition.GROUP_TICKETS):
    ws = {f"{i:064x}": 100 for i in range(n)}
    g = sortition.group_count(ws, k)
    if g == 1:
        return g, n, c
    d = n * (1 - (1 - 1 / n) ** k)            # distinct members of a group
    return g, d, min(g * c, n * c / d)        # each group about one confirmer's worth; never more than the total work


def part_c():
    lab, phone = 145.0, 145.0 * 456 / 1940    # certificates/s per confirmer: lab PC (6d03); phone scaled by vote speed
    print("C  Capacity, equal confirmers, k = 400 tickets (1/5 bad stake), certificates per second for the whole network")
    print("   needs the save fix first (6d03 proposal A); with 3 paid relays a payment costs 4 certificates today, 1 bundled")
    print("   confirmers |  groups | members/group | PC-class certs/s | phones certs/s | payments/s today (/4) | bundled (/1)")
    for n in (10, 100, 1000, 10_000, 100_000):
        g, d, cap = capacity(n, lab)
        _, _, capp = capacity(n, phone)
        print(f"   {n:11,} | {g:7,} | {d:13.0f} | {cap:16,.0f} | {capp:14,.0f} | {capp / 4:9,.0f} .. {cap / 4:9,.0f} | {capp:,.0f} .. {cap:,.0f}")
    for f, k in ((0.25, smallest(0.25, 1e-9)),):
        print(f"   with 1/4 bad stake (k={k}): 1000 confirmers = {capacity(1000, lab, k)[0]} group, 10,000 = "
              f"{capacity(10_000, lab, k)[0]} groups, 100,000 = {capacity(100_000, lab, k)[0]} groups")
    print("   recipient: a certificate of a 400-ticket group carries about 220 signatures to check (> 2/3 of about 330 members):")
    print(f"   Phone C 605 checks/s = {220 / 605:.2f} s, Laptop 5300/s = {220 / 5300 * 1000:.0f} ms; size about 220 x 0.47 kB = {220 * 0.47:.0f} kB")
    print()


def part_d(k=400, f=0.20, groups=25):
    p = max(group_fail(k, f))
    print(f"D  Seed grinding: one group fails with p = {p:.1e} (k={k}, f={f}); {groups} groups per epoch")
    print("   seed from free relays (commit-reveal, each withholding relay doubles the choices):")
    for m in (0, 10, 20, 30, 40):
        tries = groups * 2 ** m
        print(f"     {m:2d} attacker relays: {tries:.1e} groups to pick from per epoch -> success {1 - math.exp(-tries * p):.1e}")
    print(f"   seed from the staker race: at most 1 + f extra choices per epoch -> success {1 - math.exp(-groups * (1 + f) * p):.1e}")
    print()


def part_e(f=0.20):
    print(f"E  Whole network over a year (f={f}, all groups, {EPOCHS_PER_YEAR:,} epochs): expected failed group-epochs")
    for k in (400, 600):
        p = max(group_fail(k, f))
        for g in (25, 250):          # one group = everybody with the exact stake, no draw, no draw risk
            print(f"   k={k}, {g:3d} groups: {p * g * EPOCHS_PER_YEAR * 2:.1e} per year (x2 seed margin)")
    k1y = smallest(f, 1e-9 / (250 * EPOCHS_PER_YEAR * 2))
    print(f"   1e-9 per YEAR for 250 groups needs k = {k1y}")
    print()


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()
