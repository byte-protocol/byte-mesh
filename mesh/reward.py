"""Round reward (Rundenlohn): BYTE comes into being like Bitcoin (owner 16.12.2026 11:43/11:44, task 85c1; before:
14.12.2026 19:46 «Ich will Bitcoin. Fair.», 20:29 «3. Januar bleiben wir»).

- The circulation starts at 0. The genesis block gives nothing to anyone (mesh/fairnet.py: no allocation at all). Every
  BYTE that ever exists is MINTED by this rule as a round reward, out of nothing, the same on every node. No account
  holds the supply in advance (up to 0.65 the whole 21 YB sat on RULE_ACCOUNT from the genesis on).
- Every 10-minute ROUND mints a fixed reward, halved every HALVING_ROUNDS rounds. WHICH schedule is a money rule of the
  network, read from the genesis name (mesh/units.py, task 44bc): a block with «supply:2^80/2^16» (every block since 0.125,
  owner 25.12.2026 23:29, task 0a10) mints 2^80 units a round (12.09 PB at eight decimals) and halves every 2^16 = 65,536
  rounds (455 days) by an integer shift: every halving exact, after 80 halvings one unit a round, then nothing (81 eras: the main payout
  takes about 10 years, 40 % after one year, 89 % after four, 99.6 % after ten, then a very long tail of minimal remainders
  down to the last unit after about 101 years), total 2^16 x (2^81 - 1) = 2^97 - 2^16 units = 1.585 ZB; 1.74 EB a day,
  635 EB in the first year. A block with «supply:2^82/2^16» (0.122-0.124, no real network) is the same rule with 2^82 units a round
  (48.36 PB), total 2^16 x (2^83 - 1) units = 6.338 ZB. A block without the tag keeps the homage of 16.12.2026: 50 EB =
  50 x 10^18 BYTE in era 0, halved every 210,000 rounds (about four years); in units the halvings cut off popcount(reward)
  units per round (25 at two decimals), so one unit a round follows until the sum is EXACTLY 21 YB (TOTAL). After
  LAST_ROUND a round mints nothing. reward(r) and
  emitted(r) are closed formulas, the schedule sums to TOTAL to the unit (tests/test_reward.py), and the ledger refuses
  every rule receipt that would mint more than the reward of its round or more than TOTAL in all (balance.Ledger._rule_covers).
- RULE_ACCOUNT is a hash, no private key exists or ever existed, so nobody can sign a receipt for it. It is the address
  the rule mints FROM and the address wage tickets and fees are paid TO.
- The reward of a round is SPLIT (owner 15.12.2026 19:47, task fe48, the simple payout model): STAKE_PERMILLE (20 %)
  to the stakers by the size of their stake (mesh/notary.py), the rest (80 %) to the relays by their wage weight (below).
  Both sides may take part with 0 (stake 0, no wage weight). PLACE LOT (owner 21.12.2026 22:41, task a2db, 0.89/0.90;
  only in a network whose genesis name carries «lot:place», fairnet.place_lot, the default of every block since 0.90): every
  CHIP PLACE of the closing list weighs lottery.PLACE_LOT (1 B) for free each round, so the relay side always has
  weight while one checked chip takes part, a device with 0 balance earns from its first round without paying, and a
  round with stake but without wage tickets still pays its relays. The «everybody 0» rule below (every chip place the
  same share, role «start») is reached only without the chip rule (lab) and in networks without the tag (made before
  0.90, generalprobe 6: a money rule never changes under a running network); a 0-stake
  statement alone is no part (audit 16.12.2026 K2, task e6fa). An account with 0 gets nothing. A side without weight while the other side
  has some mints nothing (like «a round without lots mints nothing»; division remainders are not minted either) - except
  in a network whose genesis name carries «payout:whole» (task 4de8, docs/REWARD.md §17): there the other side takes the
  pot and the remainders go out unit by unit, so every round with anyone to pay mints exactly its reward + fees. No
  caps, no phases, no special accounts. Why 20:80: tests/sim_payout_ratio.py (docs/REWARD.md §9).
- Relay weight = WAGE TRAFFIC with drawn relays (owner 15.12.2026 20:08, mesh/lottery.py route_payouts): only traffic
  whose relays the sender did NOT choose earns a part of the round reward. The sender pays a wage ticket (reference
  «route:<r>») INTO this account; after the round the closing seed draws three relays from all relays of the round and
  the rule pays the ticket out to them (role «route»: passed on, nothing minted). A relay's weight = what it got from
  wage tickets. Traffic in a circle sends the money to strangers (1 - own share of the relays) and gains no weight.
  Traffic over relays the sender chose: the fee only, no part of the round reward.
- FEES JOIN THE NEXT ROUND'S REWARD (owner 16.12.2026 15:07, task 0e32; replaces «burned» of 11:44, task 85c1): a
  fee paid to this account (the name fee, mesh/names.py FEE_TO; network fees) is paid out again by the first round that
  opens after the epoch of its certificate, split like the reward (pots(r, fees)); the friend-request fee is no fee of
  the rule, it goes to the receiver (15:00). What follows describes the 85c1 state that this replaces:
  a fee paid to this account
  stays on the key-less account for ever and leaves the circulation. Why burning and not «to the next round reward»:
  the reward of a round then depends on the fixed table alone, so no node has to agree with the others on «the
  certified fees of round r-1» before it derives the same receipts (up to 0.65 the fees joined the next relay pot, one
  more input that nodes could see differently). A burned BYTE is never minted again: the cap counts what was minted.
- Rule receipts {from: RULE_ACCOUNT, to: relay, amount, counter: round * 2^32 + index, reference: "reward:<round>", chip:
  {"kind": "rule", "round", "lots", "total", "seed", "role": relay | confirm | start | route, "pot"}, sig: proof hash}
  are DERIVED by every node from its own ledger, never signed, never taken over from gossip (balance.Ledger.absorb_list
  drops them, Ledger.record_rule records own derivations). Two nodes that agree on the lots of a round derive bit for
  bit the same receipts (sorted by relay, integer division).

Open (named in byte docs/GENESIS-DISTRIBUTION.md, not solved here): agreement on «the lots of round r» across nodes
(the ledger is a gossip list without blocks; a round close needs K witnesses or a checkpoint), legal review, audit.
Nothing here is online.
"""
import datetime as _dt

from .crypto import canonical, sha

from . import units

LEGACY_ROUND_S = 600                     # 10-minute rounds (144 a day, 52,560 a year): every rule before the fine halving
ROUND_S = LEGACY_ROUND_S                 # the length of a round of the network this process serves (units.apply, _rescale)
TAIL = 1                                 # after the halvings: one unit per round until TOTAL is reached (legacy rule only)
COUNTER_SHIFT = 32                       # receipt counter = round << 32 | index (unique across all rounds)
# Stakers' share (owner 15.12.2026 19:47, task fe48): 20 % of every round's reward to the stakers by stake, 80 % to the
# relays by lots. Chosen by simulation (tests/sim_payout_ratio.py): with 20:80 a round-0 attacker with 1000 empty accounts
# keeps the smallest share of the stake (confirmer power) in the worst case; was 1 % (14.12. 20:41) up to task fe48.
STAKE_PERMILLE = 200
NOTARY_PERMILLE = STAKE_PERMILLE         # older name (confirmers = stakers)
# Genesis moment: 3 January 2027, 18:15:05 UTC = the Bitcoin genesis block's time of day (2009-01-03 18:15:05 UTC).
START = int(_dt.datetime(2027, 1, 3, 18, 15, 5, tzinfo=_dt.timezone.utc).timestamp())

# The one account the reward is minted from (fees and wage tickets are paid into it and out again). sha256 of a fixed text: 64 hex, but no key maps to it.
RULE_ACCOUNT = sha(b"BYTE-round-reward").hex()
KIND = "rule"

# The three issuance rules (a money rule is bound to the genesis name, mesh/units.py, docs/UNITS.md, docs/REWARD.md §26/§29):
# - LEGACY (every block without a supply tag, generalprobe 7 and older; owner 16.12.2026 «wie Bitcoin»): 50 EB
#   a round, halved every 210,000 rounds (about four years), then one unit a round until EXACTLY 21 YB.
# - POWER OF TWO (a family: 2^E UNITS a round, halved every 2^16 = 65,536 rounds = 455 days by an integer shift, so EVERY
#   halving is exact, E + 1 eras down to one unit, no remainder, no tail; total = 2^16 x (2^(E+1) - 1) units):
#   «supply:2^80/2^16» (E = 80, the default of every block made since 0.125; owner 25.12.2026 23:29, task 0a10): 2^80
#   units = 12.09 PB a round at eight decimals, 81 eras (main payout about 10 years: 40/89/99.6 % after 1/4/10 years, then a very
#   long tail of minimal remainders, last unit after about 101 years), total 2^97 - 2^16 units = 1.585 ZB, 1.74 EB a
#   day, 635 EB in the first year (about 7 % of the traffic of the world, 9.2 ZB a year).
#   «supply:2^82/2^16» (E = 82, blocks of 0.122-0.124; owner 25.12.2026 14:49-14:51, task 44bc): 48.36 PB a round, 83
#   eras, total 6.338 ZB, four times the 2^80 rule. No real network was cut with it; the tag stays valid.
LEGACY_TOTAL_BYTE = 21 * 10 ** 24        # 21 YB: the homage (Bitcoin 21 million)
LEGACY_ROUND_REWARD_BYTE = 50 * 10 ** 18 # 50 EB per round in era 0 (Bitcoin 50 BTC per block)
LEGACY_HALVING_ROUNDS = 210_000          # like Bitcoin's 210,000 blocks (1458.3 days of 10-minute rounds)
POW2_EXPONENT = {units.SUPPLY_2_80: 80, units.SUPPLY_2_82: 82}   # units a round in era 0 = 2^E (eight decimals: 12.09 PB / 48.36 PB)
POW2_HALVING_ROUNDS = 2 ** 16            # 65,536 rounds = 455.1 days
POW2_ROUND_REWARD = 2 ** POW2_EXPONENT[units.SUPPLY_2_82]   # the 2^82 constant of 0.122-0.124 (older name)
# FINE HALVING TO 1 YB, THEN A TAIL (task 8990, owner 26.12.2026 20:11, FINAL; it replaces the digit staircase of 19:22/19:45 and two earlier drafts of this rule (16 EB
# eras of 30,000 rounds, tail 100 PB), no network was ever cut with them): rounds of 1000 s, an ERA is 2 x 10^7 s = 20,000 rounds (231 days). PHASE 1: a round of
# era 0 pays 32 EB (3.2 x 10^19 BYTE), era 1 pays 16 EB, era 2 8 EB, era 3 would pay 4 EB, era 4 2 EB ... (every halving exact, a shift by one bit: 32 EB = 2^5 x 10^18 BYTE),
# but the phase runs only until the total minted is EXACTLY 1 YB = 10^24 BYTE: 20,000 x (32 + 16) EB = 0.96 YB after 40,000 rounds, then 5,000 rounds of 8 EB = 0.04 YB, so
# the line is met at the END of round 44,999 (17.1 months in) with no remainder; a round that would pass the line is cut to the rest (the general rule, `stairs()`).
# PHASE 2: from round 45,000 on FOR EVER a fixed 1 EB = 10^18 BYTE a round (31.5 ZB a year, about 3 % of 1 YB a year, the share falling slowly), never 0, NO upper bound
# of the total (the circulation grows for good: growth of the network and its devices). Whole units throughout (1 EB = 10^26 units at eight decimals).
FINE_PERIOD_ROUNDS = 20_000              # rounds of one era: 2 x 10^7 s at 1000 s a round
FINE_FIRST_BYTE = 32 * 10 ** 18          # a round of era 0 pays 32 EB
FINE_CAP_BYTE = 10 ** 24                 # phase 1 ends when exactly 1 YB is minted
FINE_TAIL_BYTE = 10 ** 18                # phase 2: 1 EB a round for ever
FINE_ROUND_S = 1000                      # seconds a round lasts under this rule


def round_s_of(supply: str) -> int:
    """Seconds a round lasts under the issuance rule `supply`: 1000 under the fine halving, 600 under every rule before."""
    return FINE_ROUND_S if supply == units.SUPPLY_HALVING else LEGACY_ROUND_S


def stairs(per_byte: int) -> dict:
    """Phase 1 of the fine halving in units: `rewards` = the reward of one round in every era up to and including the era the 1 YB line falls in (32, 16, 8 EB),
    `cap_round` = the round in which the line is met (the last round of phase 1, it pays `cap_reward` = what is left of the line, 8 EB in this rule
    because the line falls on a round boundary), `end` = the first round of the tail, `total` = 1 YB in units."""
    target = FINE_CAP_BYTE * per_byte
    out, k, cum = [], 0, 0
    while True:
        v = (FINE_FIRST_BYTE * per_byte) >> k
        if cum + FINE_PERIOD_ROUNDS * v >= target:
            full, rest = divmod(target - cum, v)          # `full` whole rounds of v, then a round of `rest` (0 if the line is met exactly)
            out.append(v)
            if rest:                                      # a capped round of `rest` units, the tail starts after it
                return {"rewards": tuple(out), "cap_round": k * FINE_PERIOD_ROUNDS + full, "cap_reward": rest,
                        "end": k * FINE_PERIOD_ROUNDS + full + 1, "total": target}
            return {"rewards": tuple(out), "cap_round": k * FINE_PERIOD_ROUNDS + full - 1, "cap_reward": v,
                    "end": k * FINE_PERIOD_ROUNDS + full, "total": target}
        out.append(v)
        cum += FINE_PERIOD_ROUNDS * v
        k += 1


def schedule(per_byte: int, supply: str = units.SUPPLY_2_80) -> dict:
    """The constants of the issuance rule `supply` in the units of a network with `per_byte` units per BYTE (task 44bc).
    LEGACY: 21 YB, 50 EB, 210,000 (in units of the block: 73 eras at two decimals, 93 at eight), the tail of one unit a
    round makes the sum exact. POWER OF TWO (2^80 since 0.125, 2^82 in 0.122-0.124): 2^E units a round, 2^16 rounds an era,
    E + 1 eras, the geometric sum 2^16 x (2^(E+1) - 1) is exact by itself (popcount 1), no tail. fairnet.check compares a
    block against the schedule of ITS rules; reward(), emitted() and the module constants follow the rules of the network
    this process serves (units.apply)."""
    round_s = round_s_of(supply)
    if supply == units.SUPPLY_HALVING:
        # the rule counts in eight decimals: fairnet.make / fairnet.check refuse a block of this rule with any other unit (like 2^80 / 2^82)
        st = stairs(per_byte)
        # no upper bound: `total` is None; phase 1 mints `schedule_total` = exactly 1 YB, the tail adds tail_reward a round for ever
        return {"supply": supply, "units_per_byte": per_byte, "total": None, "round_reward": st["rewards"][0], "halving_rounds": FINE_PERIOD_ROUNDS,
                "eras": len(st["rewards"]), "schedule_end": st["end"], "schedule_total": st["total"], "round_s": round_s, "last_round": None,
                "tail_reward": FINE_TAIL_BYTE * per_byte, "cap_round": st["cap_round"], "cap_reward": st["cap_reward"]}
    elif supply in POW2_EXPONENT:
        rr, h = 2 ** POW2_EXPONENT[supply], POW2_HALVING_ROUNDS
        total = h * (2 * rr - 1)             # sum over all eras of rr >> k, exact
    elif supply == units.SUPPLY_LEGACY:
        rr, h = LEGACY_ROUND_REWARD_BYTE * per_byte, LEGACY_HALVING_ROUNDS
        total = LEGACY_TOTAL_BYTE * per_byte
    else:
        raise ValueError(f"unknown supply rule: {supply}")
    eras = rr.bit_length()                  # halving eras with a reward of at least one unit
    # what the halvings mint: per round of an era sum(rr >> k) = 2 x rr - popcount(rr)
    sched = h * (2 * rr - bin(rr).count("1"))
    end = eras * h   # first round after the schedule
    return {"supply": supply, "units_per_byte": per_byte, "total": total, "round_reward": rr, "halving_rounds": h,
            "eras": eras, "schedule_end": end, "schedule_total": sched, "round_s": round_s,
            "last_round": end + (total - sched) // TAIL - 1, "tail_reward": TAIL, "cap_round": None, "cap_reward": 0}


@units.on_change
def _rescale():
    """The module constants follow the money rules of the network this process serves (units.apply)."""
    global UNITS_PER_BYTE, SUPPLY, TOTAL, TOTAL_BYTE, ROUND_REWARD, ROUND_REWARD_BYTE, HALVING_ROUNDS, ERAS,         SCHEDULE_END, SCHEDULE_TOTAL, LAST_ROUND, ROUND_S, DAY_ROUNDS, TAIL_REWARD, CAP_ROUND, CAP_REWARD
    s = schedule(units.UNITS_PER_BYTE, units.SUPPLY)
    UNITS_PER_BYTE, SUPPLY, TOTAL, ROUND_REWARD = s["units_per_byte"], s["supply"], s["total"], s["round_reward"]
    HALVING_ROUNDS, ERAS = s["halving_rounds"], s["eras"]
    SCHEDULE_END, SCHEDULE_TOTAL, LAST_ROUND = s["schedule_end"], s["schedule_total"], s["last_round"]
    ROUND_S, TAIL_REWARD, CAP_ROUND, CAP_REWARD = s["round_s"], s["tail_reward"], s["cap_round"], s["cap_reward"]
    DAY_ROUNDS = 86400 // ROUND_S           # rounds of one day: 144 at 600 s, 86 at 1000 s (every «a day of rounds» rule follows)
    # the BYTE view of the constants: whole numbers under the legacy rule, a fraction under a power-of-two rule (2^80 units is no whole BYTE);
    # None where the rule has no upper bound (fine halving with a tail)
    if TOTAL is None:
        TOTAL_BYTE = None
    else:
        TOTAL_BYTE = TOTAL // UNITS_PER_BYTE if TOTAL % UNITS_PER_BYTE == 0 else TOTAL / UNITS_PER_BYTE
    ROUND_REWARD_BYTE = ROUND_REWARD // UNITS_PER_BYTE if ROUND_REWARD % UNITS_PER_BYTE == 0 else ROUND_REWARD / UNITS_PER_BYTE


class BadRule(Exception):
    """A rule receipt that does not follow the rule (or is malformed)."""


def round_of(t: float, start: int = START, round_s: int | None = None) -> int:
    """Round number at unix time t; -1 before the start (no rounds, no lots). round_s: ROUND_S, or the lab rounds of a
    developer block (fairnet.round_s)."""
    if t < start:
        return -1
    return int((t - start) // (round_s or ROUND_S))


def round_start(r: int, start: int = START, round_s: int | None = None) -> int:
    return start + r * (round_s or ROUND_S)


def reward(r: int) -> int:
    """Reward of round r in ledger units: the era reward (halved every HALVING_ROUNDS), never below one unit, until the
    schedule has minted exactly TOTAL; 0 before round 0 and after LAST_ROUND. FINE HALVING: 32, 16, 8 EB for 20,000 rounds each until 1 YB is minted
    exactly (the round that meets the line pays only what is left, CAP_REWARD), then TAIL_REWARD (1 EB) for ever, no last round."""
    if r < 0 or (LAST_ROUND is not None and r > LAST_ROUND):
        return 0
    if r >= SCHEDULE_END:
        return TAIL_REWARD
    if r == CAP_ROUND:
        return CAP_REWARD
    return ROUND_REWARD >> (r // HALVING_ROUNDS)


def emitted(r: int) -> int:
    """What the schedule mints in rounds 0 .. r-1 (closed formula), emitted(LAST_ROUND + 1) == TOTAL (fine halving: exactly 1 YB at the end of phase 1, then
    1 EB a round with no end). A ledger can hold less (a round without lots mints nothing, division remainders stay unminted), never more."""
    if r <= 0:
        return 0
    if r >= SCHEDULE_END:
        return min(TOTAL, SCHEDULE_TOTAL + (r - SCHEDULE_END) * TAIL_REWARD) if TOTAL is not None else SCHEDULE_TOTAL + (r - SCHEDULE_END) * TAIL_REWARD
    era, n = divmod(r, HALVING_ROUNDS)
    return sum(ROUND_REWARD >> k for k in range(era)) * HALVING_ROUNDS + n * (ROUND_REWARD >> era)


def eras(start: int = START) -> list:
    """The halving table: era, first round, reward per round (units), date of the first round, share minted by its end. Fine halving: three eras (the last one cut at the 1 YB line) and one
    row for the tail (no end: minted_by_end None)."""
    out, era = [], 0
    while era < ERAS:
        first = era * HALVING_ROUNDS
        t = _dt.datetime.fromtimestamp(round_start(first, start), _dt.timezone.utc)
        out.append({"era": era, "first_round": first, "reward": ROUND_REWARD >> era, "date": t.strftime("%Y-%m-%d"),
                    "minted_by_end": emitted(min((era + 1) * HALVING_ROUNDS, SCHEDULE_END)) if TOTAL is None else emitted((era + 1) * HALVING_ROUNDS)})
        era += 1
    if TOTAL is None:
        t = _dt.datetime.fromtimestamp(round_start(SCHEDULE_END, start), _dt.timezone.utc)
        out.append({"era": era, "first_round": SCHEDULE_END, "reward": TAIL_REWARD, "date": t.strftime("%Y-%m-%d"), "minted_by_end": None})
    return out


def _text(q: dict) -> bytes:
    fields = {k: q[k] for k in ("network", "from", "to", "amount", "counter", "reference", "chip")}
    return b"BYTE-rule-receipt|" + canonical(fields)


def _proof(q: dict) -> str:
    """Not a signature (there is no key): a 128-hex digest in the signature slot, so the receipt has the shape of every
    other receipt (ids, fingerprints, digests, list heads work unchanged)."""
    h = sha(_text(q))
    return (h + sha(b"BYTE-rule-proof", h)).hex()


def cap_at(r: int):
    """The most the rule account can have minted by the end of round r (the ledger's own bound): emitted(r + 1) under a rule without an upper
    bound (fine halving to 1 YB, then a tail), else the total of the rule."""
    return emitted(r + 1) if TOTAL is None else TOTAL


def pots(r: int, fees: int = 0) -> tuple:
    """(relay pot, staker pot) of round r: STAKE_PERMILLE of (reward + fees) to the stakers, the rest to the relays.
    `fees` = the fees paid into the rule account that this round pays out again (owner 16.12.2026 15:07: fees are not
    burned, they join the next round's reward and are split like it; like Bitcoin's block reward + fees). The mint cap
    stays: fees are redistribution, not new BYTE (balance.Ledger._rule_covers)."""
    total = reward(r) + max(0, int(fees))
    stake = total * STAKE_PERMILLE // 1000
    return total - stake, stake


def fee_pots(fees: int) -> tuple:
    """(relay pot, staker pot) of the FEES of a round under the rule «fees:work» (task e5bb, owner 26.12.2026 18:23, variant A of
    docs/FEES-VARIANTS.md): STAKE_PERMILLE of them to the stakers, the rest to the relays that did the work. Kept apart from
    the issuance (pots), which keeps its place lot."""
    fees = max(0, int(fees))
    stake = fees * STAKE_PERMILLE // 1000
    return fees - stake, stake


def fee_part(q) -> int:
    """How much of a rule receipt came from FEES and not from the issuance (task e5bb, owner 26.12.2026 17:50: «List issuance
    and fees separately»). A round pays out reward(r) + fees as ONE pot (pots), split by lots and stake; every
    receipt of it is therefore the same share of both, so its fee part is amount * fees // (reward(r) + fees) and the rest
    (issuance, new BYTE) is amount minus that. Derived from the chip alone («round», «fees») with no field of its own: the
    receipts, ids and the rule do not change (no consensus change), old receipts with no «fees» are all issuance. A «route»
    receipt passes a paid wage ticket on: neither issuance nor fees, 0."""
    chip = (q.get("chip") or {}) if isinstance(q, dict) else {}
    fees = chip.get("fees")
    if chip.get("work") is True:   # «fees:work»: the fees are receipts of their own (chip part «fees»), nothing to estimate
        return int(q.get("amount") or 0) if chip.get("part") == "fees" and chip.get("role") != "route" else 0
    if chip.get("role") == "route" or type(fees) is not int or fees <= 0 or type(chip.get("round")) is not int:
        return 0
    total = reward(chip["round"]) + fees
    return min(int(q.get("amount") or 0), int(q["amount"]) * fees // total) if total > 0 else 0


def is_mint(q) -> bool:
    """A rule receipt that brings new BYTE into being (roles relay, confirm, start); «route» passes a paid ticket on."""
    return is_rule(q) and (q.get("chip") or {}).get("role") != "route"


def rule_receipts(network: str, r: int, lots: dict, seed_hex: str, notaries: dict | None = None,
                  payouts: list | None = None, fees: int = 0, whole: bool = False,
                  work: dict | None = None) -> list:
    """The reward receipts of round r, deterministic (accounts sorted, integer division, the remainder stays unminted).

    lots = {relay account: lots} (relays on the closing list may be named with 0), notaries = {account: stake} (stakers
    may be named with 0). Weight on at least one side: the relay pot by lots (role «relay»), the staker pot by stake
    (role «confirm»); a side without weight mints nothing, an account with 0 gets nothing. Nobody has weight (the start):
    every named RELAY (= chip place of the closing list) gets the same share of the reward (role «start»); the stakers
    named with 0 get nothing (audit K2, task e6fa).
    payouts = [(relay, package amount, hops)] (mesh/lottery.route_payouts, owner 15.12.2026 20:08): the wage-traffic
    tickets paid INTO the rule account in round r, paid out to their drawn relays, amount // hops each (role «route»).
    fees = the fees (name fees, network fees) this round pays out again on top of its reward (names.Names.pot_fees:
    certified in the epoch before the one this round opens; owner 16.12.2026 15:07), named in the chip of every
    relay/confirm/start receipt so every node checks the same arithmetic.
    work (a network whose name carries «fees:work», fairnet.fees_work; needs payout:whole; task e5bb, docs/REWARD.md §36):
    {account: wage weight of the round} (None = the one pot of every older network). The issuance (reward(r)) is paid as
    always (place lot, 20:80); the FEES are paid out apart in receipts of their own (chip part «fees»): STAKE_PERMILLE to
    the stakers by stake, the rest to the relays by their WORK weight only, no place lot. A round without any work gives
    the relay part to the stakers; nobody staked: all to the relays by work; neither: equally to the chip places.
    whole (a network whose name carries «payout:whole», fairnet.payout_whole; task 4de8, docs/REWARD.md §17): the round
    pays out its WHOLE reward + fees: a side without weight gives its pot to the other side, and the division remainder
    of every pot (and of every wage ticket over its hops) goes one unit each to the first recipients, largest remainder
    first, then by account (chip «extra»: 1). Without it (every network made before) the remainders stay unminted."""
    if r < 0:
        return []
    lots = {a: max(0, int(n)) for a, n in (lots or {}).items()}
    stakes = {a: max(0, int(w)) for a, w in (notaries or {}).items()}
    fees = max(0, int(fees or 0))
    if work is not None and not whole:
        raise ValueError("fees:work needs payout:whole")
    ifees = 0 if work is not None else fees   # the fees that join the ISSUANCE pots (none when they are paid apart)
    out, i = [], 0

    def emit(to, n, tot, pot, role, extra=0, part=None):
        nonlocal i
        amount = pot * n // tot + extra
        if n <= 0 or amount <= 0:
            return
        chip = {"kind": KIND, "round": r, "lots": n, "total": tot, "seed": seed_hex, "role": role, "pot": pot}
        if fees and role != "route":
            chip["fees"] = fees
        if work is not None and role != "route":
            chip["work"] = True
            if part:
                chip["part"] = part
        if whole:
            chip["whole"] = True
        if extra:
            chip["extra"] = 1
        q = {"network": network, "from": RULE_ACCOUNT, "to": to, "amount": amount, "counter": (r << COUNTER_SHIFT) | i,
             "reference": f"reward:{r}", "chip": chip}
        q["sig"] = _proof(q)
        out.append(q)
        i += 1

    def side(weights, pot, role, part=None):
        """Every account of one side by its weight; with whole the remainder units go to the largest remainders."""
        tot = sum(w for w in weights.values() if w > 0)
        if tot <= 0 or pot <= 0:
            return
        accs = sorted(a for a, w in weights.items() if w > 0)
        rest = pot - sum(pot * weights[a] // tot for a in accs)
        first = set(sorted(accs, key=lambda a: (-(pot * weights[a] % tot), a))[:rest])
        for a in accs:
            emit(a, weights[a], tot, pot, role, 1 if a in first else 0, part)

    j = 0   # position inside the hops of one ticket (lottery.payouts_of lists the hops of a ticket one after the other)
    for to, pot, hops in payouts or ():   # wage tickets out to their drawn relays (in the order lottery.route_payouts gives)
        hops, pot = max(1, int(hops)), int(pot)
        emit(to, 1, hops, pot, "route", 1 if whole and j < pot % hops else 0)
        j = (j + 1) % hops
    ltotal, stotal = sum(lots.values()), sum(stakes.values())
    wk = {a: max(0, int(w)) for a, w in (work or {}).items()}

    def fee_side():
        """«fees:work»: the fees of the round apart from the issuance (see `work` above)."""
        if work is None or fees <= 0:
            return
        wtot = sum(wk.values())
        relay_pot, stake_pot = fee_pots(fees)
        if wtot <= 0 and stotal <= 0:      # nobody worked, nobody staked: the same for every chip place of the closing list
            side(dict.fromkeys(sorted(lots), 1), fees, "start", "fees")
            return
        if stotal <= 0:
            relay_pot, stake_pot = fees, 0
        elif wtot <= 0:                     # a round without work: the relay part goes to the stakers
            relay_pot, stake_pot = 0, fees
        side(wk, relay_pot, "relay", "fees")
        side(stakes, stake_pot, "confirm", "fees")

    if ltotal <= 0 and stotal <= 0:
        # everybody 0: the same for every CHIP PLACE of the closing list (owner 15.12. 19:47 «alle 0 = gleich», 16.12.
        # 13:52 «kein Chip = kein Platz, kein Start-Anteil»). Audit 16.12. K2 (task e6fa): up to 0.73 the 0-stake
        # statements counted too, so 999 free keys took 99.9 % of a start round. A staker with 0 takes part in nothing
        # here; without any chip place the round mints nothing, however many keys declared a stake of 0.
        everyone = sorted(lots)
        if whole:
            side(dict.fromkeys(everyone, 1), reward(r) + ifees, "start")
            fee_side()
            return out
        for acc in everyone:
            emit(acc, 1, len(everyone), reward(r) + ifees, "start")
        return out
    relay_pot, stake_pot = pots(r, ifees)
    if whole:
        if stotal <= 0:     # nobody staked: the stakers' pot goes to the relays (the whole round is paid out)
            relay_pot, stake_pot = relay_pot + stake_pot, 0
        elif ltotal <= 0:   # no wage weight: the relays' pot goes to the stakers
            relay_pot, stake_pot = 0, relay_pot + stake_pot
        side(lots, relay_pot, "relay")
        side(stakes, stake_pot, "confirm")
        fee_side()
        return out
    if ltotal > 0:
        for relay in sorted(lots):
            emit(relay, lots[relay], ltotal, relay_pot, "relay")
    if stotal > 0:
        for acc in sorted(stakes):
            emit(acc, stakes[acc], stotal, stake_pot, "confirm")
    return out


def check_receipt(q: dict, network: str):
    """Shape and arithmetic of one rule receipt: round, role, pot, lots, total, amount = pot * lots // total, counter in
    the round's range, proof hash. (Whether the lots, stakes and participants are real is checked where the receipt is
    derived: lottery.settle.)"""
    if not isinstance(q, dict) or q.get("network") != network or q.get("from") != RULE_ACCOUNT:
        raise BadRule("not a rule receipt of this network")
    c = q.get("chip")
    if not (isinstance(c, dict) and c.get("kind") == KIND and type(c.get("round")) is int and c["round"] >= 0
            and type(c.get("lots")) is int and type(c.get("total")) is int and 0 < c["lots"] <= c["total"]
            and isinstance(c.get("seed"), str) and len(c["seed"]) == 64):
        raise BadRule("malformed rule credential")
    r = c["round"]
    role = c.get("role")
    fees = c.get("fees", 0)   # fees of the epoch before, paid out with this round (owner 16.12.2026 15:07); 0 = none
    if type(fees) is not int or fees < 0 or (fees and role == "route"):
        raise BadRule("malformed rule credential")
    if not (isinstance(q.get("to"), str) and len(q["to"]) == 64 and type(q.get("amount")) is int
            and type(q.get("counter")) is int and q.get("reference") == f"reward:{r}"
            and q["counter"] >> COUNTER_SHIFT == r):
        raise BadRule("malformed rule receipt")
    work, part = c.get("work"), c.get("part")
    if work not in (None, True) or part not in (None, "fees") or (part and work is not True) \
            or (work and (c.get("whole") is not True or role == "route")):
        raise BadRule("malformed rule credential")
    if part == "fees":      # «fees:work»: the fees apart from the issuance (fee_pots)
        if fees <= 0:
            raise BadRule("malformed rule credential")
        relay_pot, stake_pot = fee_pots(fees)
        base = fees
    else:
        relay_pot, stake_pot = pots(r, 0 if work else fees)
        base = reward(r) + (0 if work else fees)
    if role == "route":   # a wage ticket paid out to a drawn relay: one share of the package (whether the package was paid
        # and the relay drawn is checked where the receipt is derived, lottery.route_payouts)
        if type(c.get("pot")) is not int or c["pot"] <= 0 or c["lots"] != 1:
            raise BadRule("pot does not follow the rule")
    else:
        want = {"relay": {relay_pot}, "confirm": {stake_pot}, "start": {base}}
        if c.get("whole") is True:   # the whole round: one side may hold both pots (rule_receipts whole=True)
            want["relay"].add(base)
            want["confirm"].add(base)
        if role not in want or c.get("pot") not in want[role] or (role == "start" and c["lots"] != 1):
            raise BadRule("pot does not follow the rule")
    extra = c.get("extra", 0)
    if type(extra) is not int or extra not in (0, 1) or (extra and c.get("whole") is not True):
        raise BadRule("malformed rule credential")
    if q["amount"] != c["pot"] * c["lots"] // c["total"] + extra or q["amount"] <= 0:
        raise BadRule("amount does not follow the rule")
    try:
        proof = _proof(q)
    except (ValueError, TypeError, RecursionError) as e:   # a lone surrogate or a value nested too deep (fuzzing 29.12.2026)
        raise BadRule("malformed rule receipt text") from e
    if q.get("sig") != proof:
        raise BadRule("proof does not match")


def is_rule(q) -> bool:
    return isinstance(q, dict) and q.get("from") == RULE_ACCOUNT
