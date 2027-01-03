"""Issuance and divisibility check of ALL THREE network rules (task 5733 of 14.12.2026, rewritten for task 44bc, 25.12.2026;
the 2^80 rule of task 0a10 added the same evening).
Pure integer arithmetic over mesh/reward.py itself; prints every step; ends with RESULT OK or RESULT FAIL.
Run: python tools/supply_check.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import reward, units  # noqa: E402

U128, I64, JS = 2 ** 128 - 1, 2 ** 63 - 1, 2 ** 53 - 1
YEAR = 52_560                               # rounds of 600 s in 365 days
WORLD_ZB = 9.2                              # ITU 2026: about 9.2 ZB of internet traffic a year (analysis 22fb)
ok = True


def step(name, value, note=""):
    print(f"  {name:<50} {value}  {note}")


for dec, sp, label in ((units.DECIMALS_NEW, units.SUPPLY_HALVING, "units:8 | supply:halving:32EB/20000/1YB/1EB/1000s (every block since 0.133): eras of 20,000 rounds of 1000 s paying 32, 16, 8 EB to exactly 1 YB, then 1 EB a round for ever, no upper bound"),
                       (units.DECIMALS_NEW, units.SUPPLY_2_80, "units:8 | supply:2^80/2^16 (blocks of 0.125-0.131): 2^80 units a round"),
                       (units.DECIMALS_NEW, units.SUPPLY_2_82, "units:8 | supply:2^82/2^16 (blocks of 0.122-0.124): 2^82 units a round"),
                       (units.DECIMALS_OLD, units.SUPPLY_LEGACY, "legacy (no tag): 1 BYTE = 100, 50 EB / 210,000 / 21 YB")):
    units.configure(dec, sp)
    U, R, H, T = units.UNITS_PER_BYTE, reward.ROUND_REWARD, reward.HALVING_ROUNDS, reward.TOTAL
    print(f"\n== {label}")
    step("units per BYTE", U)
    step("reward of round 0 (units)", R, f"= {units.fmt_amount(R)}, popcount {bin(R).count('1')}")
    step("rounds per era", H, f"= {H * reward.ROUND_S / 86400:.1f} days" if H else "(no halving: a period of 10^8 s a step)")
    step("eras with at least one unit", reward.ERAS)
    if T is None:   # fine halving to 1 YB, then a fixed reward for ever: no total
        E, TAILR = reward.SCHEDULE_END, reward.TAIL_REWARD
        year = 365 * 86400 // reward.ROUND_S
        phase1 = sum(reward.reward(r) for r in range(E))
        good = all(reward.emitted(r + 1) - reward.emitted(r) == reward.reward(r) for r in list(range(3000)) + [e * H + d for e in range(reward.ERAS + 2) for d in (-1, 0, 1) if e * H + d >= 0] + [E - 1, E, E + 1, 10 ** 9])
        step("rounds of phase 1 (to the 1 YB line)", E, f"= {E * reward.ROUND_S / 86400 / 30.4375:.1f} months")
        step("sum of phase 1 == 1 YB exactly", phase1 == 10 ** 24 * U and reward.emitted(E) == phase1 and reward.SCHEDULE_TOTAL == phase1, units.fmt_amount(phase1))
        step("every halving exact (32 EB >> k)", all((R >> k) << k == R for k in range(reward.ERAS)))
        step("tail a round", units.fmt_amount(TAILR), f"= {TAILR * year // U} BYTE a year of 365 days")
        step("reward(r) never 0, constant, no LAST_ROUND", (reward.reward(E), reward.reward(10 ** 12), reward.LAST_ROUND))
        step("emitted(r+1) - emitted(r) == reward(r) (sampled)", good)
        ok &= (phase1 == 10 ** 24 * U and reward.emitted(E) == phase1 and good and reward.reward(E) == reward.reward(10 ** 12) == TAILR > 0
               and reward.TOTAL is None and all((R >> k) << k == R for k in range(reward.ERAS)))
        for y in (1, 2, 4, 10, 20, 35, 50):
            e = reward.emitted(y * year)
            step(f"minted after {y:>2} years", units.fmt_amount(e), f"= {e / (10 ** 24 * U):.3f} YB, growth {100 * TAILR * year / e:.2f} % a year")
        continue
    # 1) the sum of every round, era by era, against the closed formula and the cap
    by_eras = sum((R >> k) * H for k in range(reward.ERAS))
    tail = reward.LAST_ROUND + 1 - reward.SCHEDULE_END
    step("sum of the eras (units)", by_eras)
    step("tail rounds of one unit", tail)
    step("eras + tail == TOTAL", by_eras + tail == T, f"TOTAL = {T} = {units.fmt_amount(T)}")
    step("emitted(LAST_ROUND + 1) == TOTAL", reward.emitted(reward.LAST_ROUND + 1) == T)
    step("reward(LAST_ROUND), reward(LAST_ROUND + 1)", (reward.reward(reward.LAST_ROUND), reward.reward(reward.LAST_ROUND + 1)))
    ok &= by_eras + tail == T and reward.emitted(reward.LAST_ROUND + 1) == T and reward.reward(reward.LAST_ROUND + 1) == 0
    # 2) every halving exact?
    exact = all((R >> k) << k == R for k in range(reward.ERAS))
    step("every halving without remainder", exact, "(a power of two)" if exact else "(the tail makes up the remainders)")
    # 3) the closed formula is the running sum
    acc, good = 0, True
    for r in list(range(2000)) + [e * H + d for e in range(reward.ERAS + 1) for d in (-1, 0, 1)] + [reward.LAST_ROUND + d for d in (-1, 0, 1)]:
        if r < 0:
            continue
        good &= reward.emitted(r + 1) - reward.emitted(r) == reward.reward(r)
    for r in range(2000):
        good &= reward.emitted(r) == acc
        acc += reward.reward(r)
    step("emitted(r+1) - emitted(r) == reward(r) (sampled)", good)
    ok &= good
    # 4) width
    step("bits of TOTAL", T.bit_length(), "of 128")
    step("fits int64 (SQLite INTEGER)?", T <= I64, "NO -> never store amounts as int64/REAL" if T > I64 else "")
    step("fits a JavaScript number exactly?", T <= JS, "NO -> text twins / BigInt in the app")
    step("largest exact JS balance", f"{JS // U} BYTE", f"= {units.fmt_amount(JS)}")
    ok &= T.bit_length() <= 128
    # 5) pace
    year = 365 * 86400 // reward.ROUND_S   # rounds of this rule in 365 days
    for y in (1, 2, 4, 10, 20):
        e = reward.emitted(y * year)
        step(f"minted after {y:>2} years", units.fmt_amount(e), f"= {100 * e / T:.1f} % of the total")
    year1 = reward.emitted(year) / U / 10 ** 21
    step("first year against the traffic of the world", f"{year1:.2f} ZB", f"= {year1 / WORLD_ZB:.2f} x {WORLD_ZB} ZB")
    step("per person (8.2 billion)", units.fmt_amount(T // 8_200_000_000))
    step("last minting round", reward.LAST_ROUND, f"= {reward.LAST_ROUND * reward.ROUND_S / 86400 / 365.25:.1f} years")
    # 6) the smallest things
    step("smallest unit", units.fmt(1) + " BYTE", "= one relayed byte at 1/U of 1:1")
    step("smallest receipt", units.fmt(units.MIN_RECEIPT) + " BYTE")
    step("1:1 relay rate (units per byte)", reward.UNITS_PER_BYTE, "50 % wage = " + str(reward.UNITS_PER_BYTE // 2))

units.configure(units.DECIMALS_NEW, units.SUPPLY_HALVING)
print("\nRESULT", "OK" if ok else "FAIL")
sys.exit(0 if ok else 1)
