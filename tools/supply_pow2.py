"""Genesis variant «power of two» (owner 14.12.2026 ~23:30, task d79a): round reward = 2^k units, halved every 210,000 rounds.
Pure integer arithmetic, nothing is built into the network. Run: python tools/supply_pow2.py"""
import math

U, EB, YB = 100, 10 ** 18, 10 ** 24
ROUNDS, ROUND_S = 210_000, 600
TARGET_UNITS = 50 * EB * U                 # 50 EB per round, in units
U128, I64, JS = 2 ** 128 - 1, 2 ** 63 - 1, 2 ** 53 - 1
YEAR_S = 365.25 * 86400

k = min((math.floor(math.log2(TARGET_UNITS)), math.floor(math.log2(TARGET_UNITS)) + 1), key=lambda e: abs(2 ** e - TARGET_UNITS))
print(f"nearest power of two to 50 EB = {TARGET_UNITS} units: 2^{k} = {2 ** k} units = {2 ** k / U / EB:.4f} EB ({2 ** k / TARGET_UNITS * 100:.2f} % of 50 EB)")
for e in (k - 1, k, k + 1):
    tot = sum(ROUNDS * (2 ** e >> i) for i in range(e + 1))
    print(f"  2^{e}: total {tot / U / YB:.4f} YB ({tot / U / YB / 21 * 100:.1f} % of 21 YB)")

R = 2 ** k
eras = [(i, R >> i) for i in range(k + 1)]               # reward 2^(k-i) >= 1 unit
total = sum(ROUNDS * r for _, r in eras)
assert total == ROUNDS * (2 ** (k + 1) - 1)
print(f"\nreward per round 2^{k} units = {R // U} BYTE; eras with reward >= 1 unit: {len(eras)}; exact halvings (every one without remainder): {k}")
print(f"total = 210000 x (2^{k + 1} - 1) = {total} units = {total // U} BYTE = {total / U / YB:.4f} YB; {total / U / YB / 21 * 100:.2f} % of 21 YB; diff {21 - total / U / YB:.4f} YB")
print(f"  (ideal 2 x 2^{k} x 210000 = {2 * R * ROUNDS}, lost to the last unit: {2 * R * ROUNDS - total} units = 210000 units, exact)")
print(f"bits of total: {total.bit_length()} of 128 (headroom factor {U128 // total}); fits int64: {total <= I64}; fits JS number: {total <= JS}")
first_big = next(i for i, r in eras if r < U)
print(f"\nduration at 10 min per round:")
for n, lab in ((1, "1 era (first halving)"), (4, "4 eras"), (10, "10 eras"), (first_big, f"{first_big} eras: reward < 1 BYTE from here"), (len(eras), f"all {len(eras)} eras (last unit paid)")):
    s = n * ROUNDS * ROUND_S
    paid = sum(ROUNDS * r for _, r in eras[:n])
    print(f"  {lab:<48} {s / YEAR_S:8.1f} years, {paid / total * 100:9.5f} % of total minted")
# when 99 / 99.99 % are out
acc = 0
for i, r in eras:
    acc += ROUNDS * r
    if acc / total >= 0.99 and 'p99' not in dir():
        p99 = (i + 1) * ROUNDS * ROUND_S / YEAR_S
        print(f"  99 % minted after era {i} = {p99:.1f} years")
print(f"  era 0 reward per round {R // U} BYTE; in era {first_big - 1}: {(R >> (first_big - 1)) / U} BYTE; last era: {(R >> k) / U} BYTE (1 unit)")
# Rust coins: tier <= 127; 2^k reward is a single coin
print(f"Rust coins: a round reward is ONE coin of tier {k} (MAX_TIER 127); total needs tiers up to {total.bit_length() - 1}")
# compare reward.py current
cur = 50 * EB * U
print(f"\nvs reward.py now: {cur} units, 33 halvings of 50 EB... shifted: eras until zero = {cur.bit_length()}, remainder lost by odd shifts: yes (50 EB x 100 = {cur} = 2^{(cur & -cur).bit_length() - 1} x odd)")
print("RESULT OK")

# ---- Nachtrag 23:31: how long should it flow? Halving interval H (rounds) at 10 min per round, 52,560 rounds = 365 days.
RY = 52_560
print("\nVariants: R = best power of two for ~21 YB, H = rounds per halving. Share of the total minted after t years / reward then vs start")
YEARS = (1, 4, 10, 20, 30)


def minted(R, H, n):
    """Units minted in the first n rounds (exact, shift per era like reward.py)."""
    out, era = 0, 0
    while n > 0 and (R >> era):
        c = min(n, H)
        out += c * (R >> era)
        n -= c
        era += 1
    return out


for H, name in ((210_000, "4.0 y (Bitcoin homage)"), (420_480, "8 y"), (525_600, "10 y"), (788_400, "15 y"), (1_051_200, "20 y")):
    e = max(range(60, 80), key=lambda x: -abs(2 * 2 ** x * H - 21 * YB * U))
    Rv = 2 ** e
    tot = minted(Rv, H, 10 ** 9)
    row = " | ".join(f"{y}y {minted(Rv, H, y * RY) / tot * 100:5.1f}% ({(Rv >> ((y * RY) // H)) / Rv * 100:5.1f}%)" for y in YEARS)
    last = (e + 1) * H / RY
    print(f"H={H:>9} ({name:<22}) R=2^{e} ({Rv / U / EB:5.1f} EB) total {tot / U / YB:5.2f} YB ({tot / U / YB / 21 * 100:5.1f}%) halvings {e}, {last:6.0f} y | {row}")
