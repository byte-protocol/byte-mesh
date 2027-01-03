"""Price of a name of one's own choice (owner 16.12.2026 15:33 «Ja» to the proposal of task caf2):

    price = days(length) x the average daily wage of ONE verified relay place from the round reward of the day before.

- days by length of the word: 1 day for 6 and more characters, 30 days (a month) for 4-5, 365 days (a year) for 1-3.
  Registering and changing (= a new claim) cost the same; a renewal costs the price valid on the day it is paid.
- The daily wage of a place is read from the rule receipts every node derives itself (mesh/reward.py, roles «relay» and
  «start»): what the rule paid to relay places in the reference day, divided by the number of distinct accounts it paid,
  normalised to one day of DAY_ROUNDS rounds. Nobody needs a table, a market or a price feed: the same receipts give the
  same price on every node (deterministic, integer arithmetic). In BYTE the price falls by itself with every halving and
  with every new place; in effort it stays the same for ever: a name costs every participant one day (month, year) of
  relay earnings, in round 0 and in round two million alike. No cap, no tier per wallet, no special account.
- Reference day: the last complete day (DAY_ROUNDS rounds) that every node has settled when the certificate's round
  began (rounds settle two rounds later). The price therefore changes once a day, not every round, and the app can show
  the price that will be charged. Before the first complete day the rounds settled so far count, normalised to a day;
  before the first settled round, or when the receipts name nobody, one place gets the whole relay pot of the day
  (reward.pots: the biggest possible price, no special rule: the formula with a denominator of one).
- The reference round of a record: the round of its fee certificate's epoch (confirmed form), else the round of the
  record's own time (the older form that carries its fee).

Nothing here is online. See byte docs/NAMES.md §13.
"""
from . import reward, units

DAY_ROUNDS = 144                   # one day of the round reward: reward.DAY_ROUNDS (144 rounds of 600 s, 86 of 1000 s; shorter in a lab)


@units.on_change
def _rescale_day():
    global DAY_ROUNDS
    DAY_ROUNDS = reward.DAY_ROUNDS
SETTLED_BACK = 2                   # a round is settled everywhere once round r + 2 runs (mesh/rounds.py settle_due)
DAYS_SHORT, DAYS_MEDIUM, DAYS_LONG = 365, 30, 1
# what a name costs in relay days: 1-3 characters a year, 4-5 a month, 6 and more a day (owner 16.12.2026 15:33)
MEDIUM_LEN, LONG_LEN = 4, 6


def days(word: str) -> int:
    """Relay days a word costs by its length (the label without «@»)."""
    n = len(word or "")
    return DAYS_LONG if n >= LONG_LEN else DAYS_MEDIUM if n >= MEDIUM_LEN else DAYS_SHORT


def days_text(n: int) -> str:
    """How the app says it: «1 day», «1 month», «1 year» of relay earnings."""
    return "1 year" if n >= DAYS_SHORT else "1 month" if n >= DAYS_MEDIUM else "1 day"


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


def day_wage(r_now: int, wage_fn=None) -> dict:
    """The daily wage of one verified relay place at reference round r_now, in ledger units, with the basis:
    {wage, places, rounds: (r0, r1), total, known}. wage_fn(r0, r1) -> (units the rule paid to relay places in rounds
    r0..r1-1, number of distinct accounts paid[, number of rounds with such receipts]), from the node's own rule
    receipts (roles relay and start). The average is taken per round WITH receipts, so a node that missed a round of
    the day (it was off, mesh/rounds.py settles at most SETTLE_BACK back) computes the same price as the others. known
    is False when the receipts named nobody and the whole relay pot of a day stands in for the wage of one place."""
    r0, r1 = window(r_now)
    total = places = paid_rounds = 0
    if wage_fn is not None and r1 > r0:
        got = tuple(wage_fn(r0, r1))
        total, places = max(0, int(got[0])), max(0, int(got[1]))
        paid_rounds = max(0, int(got[2])) if len(got) > 2 else 0
    n = r1 - r0
    if places > 0 and total > 0:
        wage = total * DAY_ROUNDS // (places * (paid_rounds or n))
        return {"wage": wage, "places": places, "rounds": (r0, r1), "total": total, "known": True}
    if n > 0:
        pot = sum(reward.pots(r)[0] for r in range(r0, r1)) * DAY_ROUNDS // n
    else:
        pot = reward.pots(0)[0] * DAY_ROUNDS
    return {"wage": pot, "places": 0, "rounds": (r0, r1), "total": 0, "known": False}


def price(word: str, r_now: int, wage_fn=None) -> dict:
    """What a name costs at reference round r_now: {price, days, wage, places, rounds, known}."""
    w = day_wage(r_now, wage_fn)
    d = days(word)
    return {"price": d * w["wage"], "days": d, "days_text": days_text(d), **w}
