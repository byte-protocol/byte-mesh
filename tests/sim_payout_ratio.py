"""Simulation: the fairest split of the round reward between stakers and relays (task fe48, owner 15.12.2026 19:47).

The rule (mesh/reward.py `split`): every round the reward is split into a STAKER pot (by locked stake) and a RELAY pot
(by lots = paid, receipted relaying, mesh/lottery.py). Staking and relaying with 0 is allowed; while EVERYBODY has 0
(the start) every taking part account gets the same. A pot whose side has no weight goes to the other side.

What is measured for every split (staker percent sigma = 0, 10, ..., 100) and round length (10 s, 600 s):
- an attacker who opens 1000 empty accounts in round 0 (stakers and relays), stakes everything he gets, and fakes relay
  traffic over k rented lines (k = 1, 4, 16; place rule of task d7ce: a line paying itself is no ticket);
- honest users: H0 at round 0 (10 or 100), doubling weekly towards 100,000 (logistic), each one line that relays and
  pays; they keep a part l of their money for payments (l = 0.2 or 0.5) and stake the rest only as far as the staker pot
  is worth it: s = (1 - l) * sigma / (sigma + h), h = 0.05, 0.15, 0.3 (how strongly honest users react to the staking
  reward). This is the one behavioural assumption; the result is the worst case over all of them.
- relay lots need a payer older than one day (lottery AGE), so for the first day the relay pot has no weight and goes to
  the stakers (rule above); variant «A» instead splits it equally per relay account (to show why it must not).

Numbers: attacker share of all money and of the stake (confirmer power, > 1/3 blocks certificates) after 1 day, 1 week,
30 days, 1 year; honest relay share of the emission after 30 days (incentive to relay for real); worst case over all
scenarios. Emission per second is the same for both round lengths (a 10-second round pays 1/60 of a 10-minute round).

    python tests/sim_payout_ratio.py            # table (takes about a minute)
    python tests/sim_payout_ratio.py --quick    # fewer scenarios
"""
import itertools
import math
import sys

DAY = 86400.0
AGE = DAY                       # lottery.AGE: a payer counts after one day
SYBILS = 1000
H_MAX = 100_000.0
DOUBLING = 7 * DAY
CHECK = {"1 day": DAY, "1 week": 7 * DAY, "30 days": 30 * DAY, "1 year": 365 * DAY}


def honest(t, h0):
    """Honest users (= lines) at time t: logistic, doubling weekly at first."""
    g = math.log(2) / DOUBLING
    x = math.exp(g * t)
    return h0 * x / (1 + h0 * (x - 1) / H_MAX)


def run(sigma, round_s, h0, k, liquid, half, empty="keep", age=AGE, horizon=365 * DAY):
    """One scenario. Returns {check: (attacker money share, attacker stake share, honest relay share of emission)}.

    empty: what happens to a pot whose side has no weight while the other side has some: "keep" = stays unminted on the
    rule account (like «a round without lots mints nothing»), "other" = goes to the other side, "equal" = split equally
    per taking part account (the relay pot per relay account: the 1000 Sybils take it).
    age: seconds until a payer's tickets count (lottery AGE_ROUNDS * round length)."""
    s = (1 - liquid) * sigma / (sigma + half) if sigma > 0 else 0.0   # honest stake fraction
    rate = 1.0 / 600                                                   # reward per second (1 = one 10-min reward)
    r0 = rate * round_s                                                # round 0: everybody 0 -> the same per account
    att = r0 * SYBILS / (SYBILS + h0)
    hon = r0 - att
    t = round_s
    out, checks = {}, sorted(CHECK.items(), key=lambda kv: kv[1])
    relay_hon_acc, emitted_t = 0.0, 0.0
    ci = 0
    while ci < len(checks):
        dt = max(round_s, min(t / 400, 3600.0)) if t > 3600 else round_s
        dt = math.floor(dt / round_s) * round_s or round_s
        if t + dt > checks[ci][1]:
            dt = max(round_s, checks[ci][1] - t)
        rew = rate * dt
        st_att, st_hon = att, s * hon                                   # stake locked before the round
        stake_share = st_att / (st_att + st_hon) if st_att + st_hon > 0 else 0.0
        # relay weights = lots. Payer tickets count after `age`. Lines are attested by the confirmers (> 2/3 seen):
        # an attacker with more than 1/3 of the stake blocks or forges them, then every Sybil account is a payer
        # (0.42 fallback); below 1/3 his 1000 accounts are his k rented lines (place rule, task d7ce).
        if t < age:
            rw_att, rw_hon = 0.0, 0.0
        else:
            rw_hon = honest(t - age, h0)
            rw_att = float(SYBILS) if stake_share > 1 / 3 else float(k)
        stake_pot, relay_pot = rew * sigma, rew * (1 - sigma)
        if rw_att + rw_hon <= 0:
            if empty == "other":
                stake_pot, relay_pot = rew, 0.0
            elif empty == "equal":
                rw_att, rw_hon = float(SYBILS), honest(t, h0)
            else:
                relay_pot = 0.0
        if st_att + st_hon <= 0:
            if empty == "other":
                stake_pot, relay_pot = 0.0, rew
            else:
                stake_pot = 0.0
        if stake_pot:
            att += stake_pot * stake_share
            hon += stake_pot * (1 - stake_share)
        if relay_pot:
            a = relay_pot * rw_att / (rw_att + rw_hon)
            att += a
            hon += relay_pot - a
            relay_hon_acc += relay_pot - a
        emitted_t += rew
        t += dt
        if t >= checks[ci][1] - 1e-6:
            st = att / (att + s * hon) if att + s * hon > 0 else 1.0
            out[checks[ci][0]] = (att / (att + hon), st, relay_hon_acc / emitted_t if emitted_t else 0.0)
            ci += 1
    return out


def scenarios(quick=False):
    if quick:
        return list(itertools.product([10], [4], [0.5], [0.15]))
    return list(itertools.product([10, 100], [1, 4, 16], [0.2, 0.5], [0.05, 0.15, 0.3]))


def table(round_s, empty="keep", age=AGE, quick=False):
    rows = {}
    for pct in range(0, 101, 10):
        sigma = pct / 100
        worst = {c: [0.0, 0.0, 1.0] for c in CHECK}
        for h0, k, liquid, half in scenarios(quick):
            res = run(sigma, round_s, h0, k, liquid, half, empty, age)
            for c, (m, st, rel) in res.items():
                w = worst[c]
                w[0], w[1], w[2] = max(w[0], m), max(w[1], st), min(w[2], rel)
        rows[pct] = worst
    return rows


def score(worst):
    """Worst-case attacker stake share (confirmer power), averaged over 1 week, 30 days and 1 year: lower = fairer and
    safer. Stake is what the attacker keeps forever (stake pot preserves shares), so it is the share that matters."""
    return (worst["1 week"][1] + worst["30 days"][1] + worst["1 year"][1]) / 3


VARIANTS = [   # (label, round length, empty pot, age in seconds)
    ("10-min rounds, empty pot stays unminted, age 1 day", 600, "keep", AGE),
    ("10-min rounds, empty pot goes to the other side", 600, "other", AGE),
    ("10-min rounds, empty relay pot equal per relay account", 600, "equal", AGE),
    ("10-s rounds, empty pot stays unminted, age 1 day", 10, "keep", AGE),
    ("10-s rounds, empty pot stays unminted, age 144 rounds (24 min)", 10, "keep", 144 * 10),
    ("10-min rounds, empty pot stays unminted, no age", 600, "keep", 0),
    ("10-s rounds, empty pot stays unminted, no age", 10, "keep", 0),
]


def main(argv):
    quick = "--quick" in argv
    best = []
    for label, round_s, empty, age in VARIANTS:
        rows = table(round_s, empty, age, quick)
        print()
        print(label)
        print("stake:relay | attacker money 1d / 1w / 30d / 1y | attacker STAKE 1d / 1w / 30d / 1y | honest relay 30d | score")
        for pct, w in rows.items():
            m = " / ".join(f"{w[c][0] * 100:5.1f}" for c in CHECK)
            st = " / ".join(f"{w[c][1] * 100:5.1f}" for c in CHECK)
            print(f"   {pct:3d}:{100 - pct:<3d}   | {m} | {st} | {w['30 days'][2] * 100:5.1f} | {score(w) * 100:5.1f}")
        pct = min(rows, key=lambda p: (round(score(rows[p]), 4), p))
        best.append((label, pct, rows[pct]))
    print()
    for label, pct, w in best:
        print(f"fairest {pct}:{100 - pct} | {label} | worst attacker stake 1w {w['1 week'][1] * 100:.1f} %, "
              f"30d {w['30 days'][1] * 100:.1f} %, 1y {w['1 year'][1] * 100:.1f} %, money 1y {w['1 year'][0] * 100:.2f} %")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
