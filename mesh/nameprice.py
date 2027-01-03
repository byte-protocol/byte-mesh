"""Price of a name of one's own choice (owner 16.12.2026 15:33 «Ja» to the proposal of task caf2; steps of ten in seconds
of relay wage since 1.1.2027 15:53, task b07f):

    price = seconds(length) x the wage ONE verified relay place earns per second, from the round reward of the day before.

- Seconds by length of the word, powers of ten like every other step of the network: 100,000 s (10^5, about 1.2 days) for 6
  and more characters, 1,000,000 s (10^6, about 12 days) for 4-5, 10,000,000 s (10^7, about 4 months) for 1-3. Registering
  and changing (= a new claim) cost the same; a renewal costs the price valid on the day it is paid. Until 1.1.2027 the
  steps were 1 / 30 / 365 relay days.
- The daily wage of a place is read from the rule receipts every node derives itself (mesh/reward.py, roles «relay» and
  «start»): what the rule paid to relay places in the reference day, divided by the number of distinct accounts it paid,
  normalised to one day of DAY_ROUNDS rounds; a second of wage is a day divided by 86,400. Nobody needs a table, a market
  or a price feed: the same receipts give the same price on every node (deterministic, integer arithmetic). In BYTE the
  price falls by itself with every new place; in effort it stays the same for ever: a name costs every participant about a
  day (12 days, 4 months) of relay earnings, in round 0 and in round two million alike. No cap, no tier per wallet, no
  special account (owner 1.1.2027 15:50: the rule is a brake on name spam, about one day of work of ONE relay).
- Reference day: the last complete day (DAY_ROUNDS rounds) that every node has settled when the certificate's round
  began (rounds settle two rounds later). The price therefore changes once a day, not every round, and the app can show
  the price that will be charged. Before the first complete day the rounds settled so far count, normalised to a day.
- Day 0 (owner 1.1.2027 15:49/15:50, task b07f): before the first settled round, or when the receipts of the reference
  day name nobody (the network stood still), the EXPECTED wage stands in: the relay pot of the day (reward.pots) divided
  by the NUMBER OF VERIFIED RELAY PLACES the network has (places_fn), i.e. what the rule would pay each of them. Until
  1.1.2027 the denominator was one (one place got the whole pot of the day, 2.2 ZB in era 0 at 86 rounds a day), so at
  the start of the network nobody could buy a name until the first settled day. No table: the same formula, the
  expected denominator instead of the measured one. Without any place known (a node alone) the denominator is one.
- The reference round of a record: the round of its fee certificate's epoch (confirmed form), else the round of the
  record's own time (the older form that carries its fee).

Nothing here is online. See byte docs/NAMES.md §14.
"""
from . import reward, units

DAY_ROUNDS = 86                    # one day of the round reward: reward.DAY_ROUNDS (86 rounds of 1000 s, 144 of 600 s; shorter in a lab)
DAY_S = 86400                      # a day of wage in seconds (the unit of the price steps below)


@units.on_change
def _rescale_day():
    global DAY_ROUNDS
    DAY_ROUNDS = reward.DAY_ROUNDS
SETTLED_BACK = 2                   # a round is settled everywhere once round r + 2 runs (mesh/rounds.py settle_due)
# what a name costs in SECONDS of one relay place's wage (owner 1.1.2027 15:53): 1-3 characters 10^7 s (about 4 months),
# 4-5 characters 10^6 s (about 12 days), 6 and more 10^5 s (about 1.2 days); steps of ten like the rest of the network
SECONDS_SHORT, SECONDS_MEDIUM, SECONDS_LONG = 10 ** 7, 10 ** 6, 10 ** 5
MEDIUM_LEN, LONG_LEN = 4, 6


def seconds(word: str) -> int:
    """Seconds of relay wage a word costs by its length (the label without «@»)."""
    n = len(word or "")
    return SECONDS_LONG if n >= LONG_LEN else SECONDS_MEDIUM if n >= MEDIUM_LEN else SECONDS_SHORT


def days(word: str) -> float:
    """The same in days of relay wage (about 1.2 / 11.6 / 115.7): for texts and older callers; the price uses `seconds`."""
    return seconds(word) / DAY_S


def seconds_text(n: int) -> str:
    """How the app says it, in round words a layman reads at once: «≈ 1 day», «≈ 12 days», «≈ 4 months» of relay earnings."""
    d = n / DAY_S
    if d < 2:
        return "≈ 1 day"
    if d < 60:
        return f"≈ {round(d)} days"
    return f"≈ {round(d / 30.4375)} months"


def days_text(n) -> str:
    """Older name of seconds_text: `n` in seconds (the API field is still called days_text)."""
    return seconds_text(int(n))


def of_wage(wage: int, word: str) -> int:
    """The price of `word` when one verified relay place earns `wage` units a day: wage x seconds(word) // DAY_S (integer
    arithmetic, the same on every node). The only line that turns a wage into a price; tests and tools use it too."""
    return int(wage) * seconds(word) // DAY_S


def window(r_now: int) -> tuple:
    """(first round, last round + 1) of the reference day for a record whose reference round is r_now: the last complete
    day settled everywhere; before the first complete day the settled rounds so far; (0, 0) before anything settled."""
    end = int(r_now) - SETTLED_BACK            # rounds < end are settled on every node
    if end <= 0:
        return 0, 0
    d = (end - 1) // DAY_ROUNDS - 1            # the day before the day of the last settled round
    if d < 0:
        return 0, end
    return d * DAY_ROUNDS, (d + 1) * DAY_ROUNDS


def day_wage(r_now: int, wage_fn=None, places_fn=None) -> dict:
    """The daily wage of one verified relay place at reference round r_now, in ledger units, with the basis:
    {wage, places, rounds: (r0, r1), total, known, basis}. wage_fn(r0, r1) -> (units the rule paid to relay places in
    rounds r0..r1-1, number of distinct accounts paid[, number of rounds with such receipts]), from the node's own rule
    receipts (roles relay and start). The average is taken per round WITH receipts, so a node that missed a round of
    the day (it was off, mesh/rounds.py settles at most SETTLE_BACK back) computes the same price as the others.
    known is False when the receipts named nobody: then the EXPECTED wage stands in, the relay pot of a day divided by
    places_fn(r_now) = the number of verified relay places the network has (task b07f; without places_fn, or none
    known, by one: the whole pot). basis says which: «receipts», «places» or «pot»."""
    r0, r1 = window(r_now)
    total = places = paid_rounds = 0
    if wage_fn is not None and r1 > r0:
        got = tuple(wage_fn(r0, r1))
        total, places = max(0, int(got[0])), max(0, int(got[1]))
        paid_rounds = max(0, int(got[2])) if len(got) > 2 else 0
    n = r1 - r0
    if places > 0 and total > 0:
        wage = total * DAY_ROUNDS // (places * (paid_rounds or n))
        return {"wage": wage, "places": places, "rounds": (r0, r1), "total": total, "known": True, "basis": "receipts"}
    if n > 0:
        pot = sum(reward.pots(r)[0] for r in range(r0, r1)) * DAY_ROUNDS // n
    else:
        pot = reward.pots(0)[0] * DAY_ROUNDS
    expected = 0
    if places_fn is not None:
        try:
            expected = max(0, int(places_fn(r_now) or 0))
        except Exception:   # noqa: BLE001 - a broken place count never breaks the price; the whole pot stands in
            expected = 0
    if expected > 0:
        return {"wage": pot // expected, "places": expected, "rounds": (r0, r1), "total": 0, "known": False, "basis": "places"}
    return {"wage": pot, "places": 0, "rounds": (r0, r1), "total": 0, "known": False, "basis": "pot"}


def price(word: str, r_now: int, wage_fn=None, places_fn=None) -> dict:
    """What a name costs at reference round r_now: {price, seconds, days, days_text, wage, places, rounds, known, basis}.
    price = seconds(word) x the wage per second (the daily wage / 86,400), integer arithmetic: wage x seconds // DAY_S."""
    w = day_wage(r_now, wage_fn, places_fn)
    s = seconds(word)
    return {"price": of_wage(w["wage"], word), "seconds": s, "days": s / DAY_S, "days_text": seconds_text(s), **w}
