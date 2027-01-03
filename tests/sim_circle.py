"""Simulation: circle traffic against drawn relays (owner 15.12.2026 20:08, task fe48).

The attacker owns a share x of the relay places and sends circle traffic: wage tickets worth T per round, hoping to
earn more of the relay pot P (80 % of the round reward). Honest senders buy wage tickets worth V per round. Everything
is drawn with the REAL functions (mesh/lottery.route_payouts, wage_weights): seed_{r+1} is random per round, the
attacker cannot see it when he pays (a ticket must be known before the seed: in_time).

Per round the attacker gets: his part of the relay pot (his wage weight / all) * P, plus what his own relays got from
wage tickets, minus what he paid. Gain of circle traffic = (that with T) - (that with T = 0), averaged over the rounds.
P is set to 1000 * V: at the start the round reward is huge against any fee, so the reward part must not grow at all.

The same attacker against the rule before (task d7ce, «the lot follows the customer»): he pays his own relays directly,
his ticket lands on his own place; there circle traffic wins (printed for comparison).

    python tests/sim_circle.py
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import lottery, reward  # noqa: E402

PLACES = 200
ROUNDS = 200
V = 100 * reward.UNITS_PER_BYTE            # honest wage tickets per round: 100 tickets of 1 BYTE
P = 1000 * V                               # relay pot per round (huge against fees, like the start)
TICKET = 1 * reward.UNITS_PER_BYTE


def acc(tag, i):
    return f"{tag}{i:06d}".ljust(64, "0")


def ticket(payer, counter, r, amount=TICKET):
    return {"network": "s" * 64, "from": payer, "to": reward.RULE_ACCOUNT, "amount": amount, "counter": counter,
            "reference": lottery.route_reference(r), "chip": None, "sig": "00" * 64}


def one_round(rng, r, relays, mine, n_honest, n_attack):
    qs = [ticket(acc("h", i), r * 10_000 + i, r) for i in range(n_honest)]
    qs += [ticket(acc("a", i % 7), r * 10_000 + 5000 + i, r) for i in range(n_attack)]   # 7 attacker accounts
    seed_close = rng.getrandbits(256).to_bytes(32, "big")            # unknown when the tickets were paid
    payouts = lottery.route_payouts(qs, r, seed_close, relays)
    w = lottery.wage_weights(payouts)
    total = sum(w.values())
    own_w = sum(v for k, v in w.items() if k in mine)
    paid_back = own_w                                                # what his relays got from all tickets
    return own_w / total * P + paid_back - n_attack * TICKET


def drawn(x, t_factor, seed=7):
    relays = [acc("r", i) for i in range(PLACES)]
    mine = set(relays[: round(x * PLACES)])
    n_honest = V // TICKET
    diffs = []
    for r in range(ROUNDS):
        rng = random.Random(seed * 1_000_003 + r)                     # same seed with and without circle traffic
        b = one_round(rng, r, relays, mine, n_honest, 0)
        rng = random.Random(seed * 1_000_003 + r)
        diffs.append(one_round(rng, r, relays, mine, n_honest, int(n_honest * t_factor)) - b)
    mean = sum(diffs) / ROUNDS
    se = (sum((d - mean) ** 2 for d in diffs) / (ROUNDS - 1) / ROUNDS) ** 0.5
    return mean, se


def old_rule(x, t_factor):
    """d7ce: an attested paying line's lot goes to the places it paid. The attacker's k paying lines pay his own relay
    lines: k extra lots, all his; fees go to himself (cost 0). Expected values, honest lines one ticket each."""
    honest_lines = V // TICKET
    k = max(1, round(x * PLACES))
    base = x * P                                         # without circle traffic: his share of the honest tickets
    with_circle = (x * honest_lines + k) / (honest_lines + k) * P if t_factor else base
    return base, with_circle


def main():
    print(f"{PLACES} relay places, {ROUNDS} rounds, honest wage tickets V = {V // reward.UNITS_PER_BYTE} BYTE per round, "
          f"relay pot P = 1000 V")
    print("attacker share | circle T | drawn relays: gain per round (BYTE) +- 2 SE | expected -(1-x)T | old rule d7ce: gain")
    worst, fit = None, True
    for x in (0.01, 0.10, 0.30, 0.50):
        for t in (1, 10):
            mean, se = drawn(x, t)
            gain, err = mean / reward.UNITS_PER_BYTE, 2 * se / reward.UNITS_PER_BYTE
            expect = -(1 - x) * t * V / reward.UNITS_PER_BYTE
            ob, oc = old_rule(x, t)
            print(f"   {x * 100:5.1f} %    |  {t:3d} V   | {gain:10.1f} +- {err:7.1f} | {expect:10.1f} "
                  f"| {(oc - ob) / reward.UNITS_PER_BYTE:+12.1f} ({(oc - ob) / P * 100:+.2f} % of P)")
            worst = gain if worst is None else max(worst, gain)
            fit = fit and abs(gain - expect) <= 1.5 * err      # 3 SE: the measured gain is the expected loss
    print()
    print(f"largest mean circle gain with drawn relays: {worst:.1f} BYTE per round "
          f"({'<= 0: circle traffic only costs' if worst <= 0 else 'NOT below 0'}); every mean within 3 SE of "
          f"-(1-x)T: {'yes' if fit else 'NO'}")
    return 0 if worst <= 0 and fit else 1


if __name__ == "__main__":
    sys.exit(main())
