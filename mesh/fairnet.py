"""The fair network's genesis entry (owner 14.12.2026 20:29 «3. Januar bleiben wir», 19:46 «Ich will Bitcoin. Fair.»).

One signed block, made OFFLINE on 3 January 2027 (Bitcoin's birthday), like Bitcoin's genesis block:
- the NAME carries the date and the headline of the day («BYTE | 2027-01-03 | <headline>»): it is hashed into the
  network id, so the headline proves the block was not made before that day and cannot be changed afterwards;
- the block allocates NOTHING (owner 16.12.2026 11:44, task 85c1: «wie Bitcoin»): the circulation starts at 0, every
  BYTE is minted later by the round-reward rule (mesh/reward.py, mesh/lottery.py) up to the cap reward.TOTAL (21 YB under
  the legacy rule, 1.585 ZB under «supply:2^80/2^16», 6.34 ZB under «supply:2^82/2^16», NO cap under the fine halving: exactly 1 YB after 17 months, then 1 EB a round for ever; max_supply is null there), named in the block as max_supply. No founder share, no search account, no fund, no premine, no pot (up to 0.65 the
  whole 21 YB sat on reward.RULE_ACCOUNT from the genesis on);
- the one-time issuer key is discarded inside balance.create_genesis; the start moment (reward.START) is round 0.

  python -m mesh.fairnet new "HEADLINE OF THE DAY" --out FILE [--start 2027-01-03T18:15:05Z|now] [--thanks TEXT]
                                [--dev --round-s 20]   (developer block: lab rounds, never the main network)
                                [--payout whole|fold] [--lot place|none] [--seed chip|all] [--stake live|forever]
                                [--units 8|2] [--supply halving|2^80|2^82|legacy] [--commit node|net] [--pay traffic|place] [--fees work|pot] [--committee body|seen] [--price fee|wage]
                                (rule tags in the name; the command line defaults to ALL NINE: payout:whole, lot:place,
                                 seed:chip, stake:live, units:8, supply:halving:32EB/20000/1YB/1EB/1000s, commit:node = the rules of the main
                                 network since GP6/0.90/0.108/0.112/0.122/0.125/0.132/0.133; «--pay traffic» adds «pay:traffic»
                                 and «--fees work» adds «fees:work» (0.132, tasks b4d1/e5bb); «fold», «none», «all», «forever», «2»,
                                 «legacy», «net» are the old rules for a lab block, «2^82» (or «pow2») the rule of 0.122-0.124.
                                 0.111, task 803e: before, a forgotten --payout whole cut a main-network block with the fold
                                 rule, not repairable without a new block)
  python -m mesh.fairnet check FILE   (prints the name: the nine tags must be in it for a main-network block)

Nothing here goes online. Making the file is not the public start: that needs the owner's explicit yes, the audit and the
legal review (byte docs/GENESIS-DISTRIBUTION.md).
"""
import datetime as _dt
import json
import sys

from . import reward, units
from .balance import Rejected, check_genesis, create_genesis

PREFIX = "BYTE"
THANKS = "Thank you, Satoshi. Decentral money, now a decentral internet."


def _iso(ts: int) -> str:
    return _dt.datetime.fromtimestamp(int(ts), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s: str) -> int:
    return int(_dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc).timestamp())


WHOLE = "payout:whole"   # rule tag in the NAME (= in the network id): every round pays out its whole reward (task 4de8)
SEED = "seed:chip"       # rule tag: the round seed takes only the reveals of accounts with a verified chip place (the owner
#                          24.12.2026 «Ja», task 5194, docs/REWARD.md §20): one chip = at most one bit of influence on the
#                          draw; free keys reveal like everybody but move nothing. The default of every block made since 0.108.
PLACE = "lot:place"      # rule tag: every chip place of the closing list holds a free place lot (owner 21.12.2026 22:41,
#                          task a2db, docs/REWARD.md §18); the default of every network made since 0.90. A network without
#                          the tag (generalprobe 6 and older) keeps the start-share rule: a money rule never changes under
#                          a running network, so nodes of different versions mint the same receipts (15.12.2026 18:23)
TRAFFIC = "pay:traffic"  # rule tag: the relay pot of a round is split by the receipted traffic the places forwarded for others in it,
#                          not by a place lot (owner 26.12.2026 17:56, task b4d1, docs/REWARD.md §32). The default of every
#                          block that asks for it (built in 0.132, not yet a default); a network without it (every block before) keeps the place lot.
FEES_WORK = "fees:work"  # rule tag: the FEES of a round are paid apart from the issuance, 20 % to the stakers by stake and 80 % to the
#                          relays by their wage-traffic weight only (no place lot); a round without work gives the relay part to
#                          the stakers (owner 26.12.2026 18:23, variant A, task e5bb, docs/REWARD.md §36). Needs payout:whole.
LIVE = "stake:live"      # rule tag: a stake counts in the committee and in the staker share only while its statement is
#                          fresh (notary.LIVE_EPOCHS = 36 epochs = 6 h; the holder renews it every 12 epochs by itself),
#                          so a lost phone or a dead disk stops weighing on everybody else (owner 24.12.2026 21:51 «Ja»,
#                          task 4616, docs/REWARD.md §25, docs/NOTARY.md). The default of every block made since 0.112; a
#                          network without the tag (generalprobe 7 and older) weighs every statement for ever, as before.
UNITS = units.TAG        # rule tag «units:8»: 1 BYTE = 100,000,000 units, eight decimals like Bitcoin (owner 25.12.2026
#                          14:27 «Ok mach 8 stellen», task 44bc, mesh/units.py, docs/UNITS.md). The default of every block
#                          made since 0.122; a network without the tag (generalprobe 7 and older) keeps 1 BYTE = 100 units.
#                          The unit says nothing about the amounts: those are the issuance rule (SUPPLY below).
SUPPLY = units.SUPPLY_TAG   # rule tag «supply:2^80/2^16»: 2^80 units a round (12.09 PB), halved every 2^16 rounds by an integer
#                          shift, 81 eras, total 2^16 x (2^81 - 1) = 2^97 - 2^16 units = 1.585 ZB (owner 25.12.2026 23:29, task 0a10,
#                          mesh/reward.py schedule, docs/REWARD.md §29). The default of every block made since 0.125.
SUPPLY_2_82 = units.SUPPLY_TAG_2_82   # rule tag «supply:2^82/2^16»: the same rule with 2^82 units a round, total 2^16 x (2^83 - 1)
#                          units = 6.34 ZB (owner 25.12.2026 14:49-14:51, task 44bc, docs/REWARD.md §26). The default of the blocks
#                          of 0.122-0.124 (no real network was cut with it). Both need «units:8»: the reward is counted in units.
#                          A network without any supply tag (generalprobe 7 and older) keeps 50 EB a round, 210,000 rounds, 21 YB.
COMMIT = "commit:node"   # rule tag: a beacon commitment binds the account, c = H(network, node, r, nonce) instead of
#                          H(network, r, nonce) (lottery.commitment; security audit 6373 B5, task 3812, docs/REWARD.md §32):
#                          a commitment copied from another account under one's own signature, revealed with the other's
#                          nonce, verifies nowhere. Every node must compute the same c, so it is a rule of the network: the
#                          default of every block made since 0.132; the running network 2ab016bf (no tag) keeps the old form.


PRICE_FEE = units.PRICE_TAG   # rule tag «price:fee» (task 0d96, owner 1.1.2027 19:12 HART: the core idea of BYTE): the receiver of a
#                               payment or the host of a site gets 100 %, every relay on the way gets ONLY its fee (a percentage of
#                               the bytes, or of the amount of a payment), paid by the sender on top; the gateway is a relay too.
#                               mesh/pricing.py, docs/PRICING.md. The default of the command line since 0.197 (make(price="fee")); a block without the tag
#                               keeps the rule of 11.12.-17.12.2026 (relay wage 1:1 by default, gateway 1:1 + markup, flat payments).
COMMITTEE = "committee:body"  # rule tag (task 0d72, 31.12.2026, docs/REWARD.md §40): the committee of a round certificate is the
#                               set of chip places the BODY names (its `places`: the closing list and every chip place seen
#                               revealing in rounds s-1..s+1 by the proposer), so a certificate is valid or not the same on every
#                               node. Without the tag every node counted the places IT saw (rounds.round_committee): on 31.12.2026
#                               a 3-vote certificate was final at a node that knew 4 places and «pending» for ever at one that knew 5.


def name_for(headline: str, start: int, payout: str | None = None, lot: str | None = None, seed: str | None = None,
             stake: str | None = None, decimals: int | None = None, supply: str | None = None,
             commit: str | None = None, pay: str | None = None, fees: str | None = None,
             committee: str | None = None, price: str | None = None) -> str:
    """«BYTE | date | headline», with the rule tags «| payout:whole», «| lot:place», «| seed:chip», «| stake:live»,
    «| units:8», «| supply:2^80/2^16» (or «| supply:2^82/2^16»), «| commit:node», «| pay:traffic», «| fees:work»,
    «| committee:body» and «| price:fee» when the block asks for them. A tag
    sits in the name, so it is part of the network id (balance.check_genesis hashes the name): nobody can add or drop it
    for an existing network, and a node without the rule refuses such a block (its name check fails) instead of
    splitting."""
    h = " ".join(str(headline).split())
    if not h or "|" in h:
        raise Rejected("format", "Headline must not be empty and must not contain «|»")
    return (f"{PREFIX} | {_iso(start)} | {h}" + (f" | {WHOLE}" if payout == "whole" else "")
            + (f" | {PLACE}" if lot == "place" else "") + (f" | {SEED}" if seed == "chip" else "")
            + (f" | {LIVE}" if stake == "live" else "") + (f" | {UNITS}" if decimals == units.DECIMALS_NEW else "")
            + (f" | {units.supply_tag(supply)}" if units.supply_tag(supply) else "")
            + (f" | {COMMIT}" if commit == "node" else "")
            + (f" | {TRAFFIC}" if pay == "traffic" else "")
            + (f" | {FEES_WORK}" if fees == "work" else "")
            + (f" | {COMMITTEE}" if committee == "body" else "")
            + (f" | {PRICE_FEE}" if price == "fee" else ""))


def _tag(g, tag: str) -> bool:
    return isinstance(g, dict) and isinstance(g.get("name"), str) and f" | {tag}" in g["name"]


def payout_whole(g: dict | None) -> bool:
    """Does this network pay out the whole reward of every round (task 4de8, docs/REWARD.md §17)? Only from the name."""
    return _tag(g, WHOLE)


def seed_chip(g: dict | None) -> bool:
    """Does the round seed of this network take only the reveals of verified chip places (task 5194, docs/REWARD.md §20)?
    Only from the name: the tag «seed:chip» is the default of every block made since 0.108 (fairnet.make seed="chip")."""
    return _tag(g, SEED)


def stake_live(g: dict | None) -> bool:
    """Does a stake of this network count only while its statement is fresh (task 4616, docs/REWARD.md §25)? Only from
    the name: the tag «stake:live» is the default of every block made since 0.112 (fairnet.make stake="live")."""
    return _tag(g, LIVE)


def commit_node(g: dict | None) -> bool:
    """Does a beacon commitment of this network bind the account, c = H(network, node, r, nonce) (task 3812, security audit
    6373 B5, docs/REWARD.md §32)? Only from the name: the tag «commit:node» is the default of every block made since 0.132
    (fairnet.make commit="node"); a network without it (2ab016bf and older) keeps c = H(network, r, nonce) for ever."""
    return _tag(g, COMMIT)


def place_lot(g: dict | None) -> bool:
    """Does every chip place of this network hold a free place lot each round (task a2db, docs/REWARD.md §18)? Only from
    the name: the tag «lot:place» is the default of every block made since 0.90 (fairnet.make lot="place")."""
    return _tag(g, PLACE)


def pay_traffic(g: dict | None) -> bool:
    """Is the relay pot of this network split by receipted forwarded traffic (task b4d1, docs/REWARD.md §32)? Only from
    the name: the tag «pay:traffic» is set by fairnet.make(pay="traffic") / «--pay traffic» (not yet a default)."""
    return _tag(g, TRAFFIC)


def fees_work(g: dict | None) -> bool:
    """Are the fees of this network paid by work, apart from the issuance (task e5bb, docs/REWARD.md §36)? Only from the
    name: the tag «fees:work» is set by fairnet.make(fees="work") / «--fees work» (not yet a default)."""
    return _tag(g, FEES_WORK)


def price_fee(g: dict | None) -> bool:
    """Does this network pay relays their fee only, the receiver 100 % (task 0d96, docs/PRICING.md «The price rule»)? Only
    from the name: the tag «price:fee» is the default of every block cut since 0.197 (fairnet.make price="fee", the
    command line); a network without it keeps the relay wage of 1:1, the gateway's 1:1 + markup and the flat payment of
    the blocks before. units.apply reads the same tag for the process (units.PRICE), pricing follows it."""
    return _tag(g, PRICE_FEE)


def committee_body(g: dict | None) -> bool:
    """Is the committee of a round certificate of this network the set of places its BODY names (task 0d72, docs/REWARD.md
    §40)? Only from the name: the tag «committee:body» is the default of every block cut since 0.180 (fairnet.make
    committee="body", the command line); a network without it keeps counting the places each node saw."""
    return _tag(g, COMMITTEE)


def decimals(g: dict | None) -> int:
    """The unit rule of this network (task 44bc, docs/UNITS.md): 8 with the tag «units:8» in the name (the default of
    every block made since 0.122, fairnet.make decimals=8), else 2 (1 BYTE = 100 units, every block before)."""
    return units.decimals_of(g)


def supply(g: dict | None) -> str:
    """The issuance rule of this network (docs/REWARD.md §26/§29): units.SUPPLY_2_80 with the tag «supply:2^80/2^16» in the
    name (the default of every block made since 0.125, task 0a10), units.SUPPLY_2_82 with «supply:2^82/2^16» (blocks of
    0.122-0.124, task 44bc), else units.SUPPLY_LEGACY (50 EB, 210,000 rounds, 21 YB)."""
    return units.supply_of(g)


def make(headline: str, start: int = reward.START, thanks: str = THANKS, round_s: int | None = None,
         dev: bool = False, payout: str | None = None, lot: str | None = "place", seed: str | None = "chip",
         stake: str | None = "live", decimals: int | None = units.DECIMALS_NEW,
         supply: str | None = units.SUPPLY_HALVING, commit: str | None = "node", pay: str | None = None,
         fees: str | None = None, committee: str | None = None, price: str | None = None) -> dict:
    """The fair genesis: nothing to anyone, the rule mints from round 0 on. dev=True: a developer block (lab rounds of
    round_s seconds, never the bundled main network, mesh/network.py); the main network keeps the round length of its supply rule (1000 s fine halving, 600 s before).
    payout="whole": every round pays out its whole reward + fees (reward.rule_receipts whole=True, task 4de8).
    lot="place" (the default since 0.90): every chip place holds a free place lot (lottery.PLACE_LOT, task a2db); lot=None
    makes a block with the start-share rule of the networks before (generalprobe 6 and older). seed="chip" (the default
    since 0.108): the round seed takes only the reveals of verified chip places (§20); seed=None = every timely reveal
    (generalprobe 7 and older). stake="live" (the default since 0.112): a stake weighs only while its statement is fresh
    (§25, notary.LIVE_EPOCHS); stake=None = every statement weighs for ever (generalprobe 7 and older). decimals=8 (the
    default since 0.122, task 44bc): 1 BYTE = 10^8 units, tag «units:8»; decimals=None or 2 = 1 BYTE = 100 units (every
    block before). supply="halving" (the default since 0.133, task 2b49): the fine halving, eras of 20,000 rounds of 1000 s paying 32 EB, 16 EB, 8 EB until exactly 1 YB is minted, then 1 EB a round for ever (no upper bound; tasks 2b49 + 8990), tag «supply:halving:32EB/20000/1YB/1EB/1000s»; supply="2^80" (0.125-0.132, task 0a10): 2^80 units a round, halved every 2^16 rounds, tag
    «supply:2^80/2^16»; supply="2^82" (0.122-0.124, task 44bc): 2^82 units a round, tag «supply:2^82/2^16»; both need
    decimals=8; supply=None or "legacy" = 50 EB, 210,000 rounds, 21 YB (every block before 0.122). commit="node" (the
    default since 0.132, task 3812): a beacon commitment binds the account, tag «commit:node»; commit=None = the plain
    form H(network, r, nonce) of every block before (the running network 2ab016bf).
    pay="traffic" (task b4d1, built 0.132, a default of the command line since 0.133, not of make()): the
    relay pot of a round is split by the receipted traffic the chip places forwarded for others in it, tag «pay:traffic»
    (§32); pay=None keeps the place lot of 0.90-0.131.
    fees="work" (task e5bb, built 0.132, a default of the command line since 0.133): the fees are paid apart from the issuance, by work, tag
    «fees:work» (§36); it needs payout:whole.
    price="fee" (task 0d96, owner 1.1.2027 19:12, built 0.197, a default of the command line, not of make()): the receiver
    gets 100 %, every relay only its fee, tag «price:fee» (mesh/pricing.py, docs/PRICING.md); price=None = the 1:1-based
    prices of the blocks before (the start network c7b166c0 of 31.12.2026 and older).
    The block names its constants in ITS units and rule (reward.schedule)."""
    if fees == "work" and payout != "whole":
        raise Rejected("format", "Genesis: «fees:work» needs «payout:whole»")
    d = units.DECIMALS_NEW if decimals == units.DECIMALS_NEW else units.DECIMALS_OLD
    sp = supply if supply in units.SUPPLY_TAGS else units.SUPPLY_LEGACY
    if sp != units.SUPPLY_LEGACY and d != units.DECIMALS_NEW:
        raise Rejected("format", f"Genesis: the rule {units.supply_tag(sp)} counts in units of eight decimals (units:8)")
    s = reward.schedule(units.scale(d), sp)
    round_s = int(round_s) if round_s else s["round_s"]
    g = create_genesis(name_for(headline, start, payout, lot, seed, stake, d, sp, commit, pay, fees, committee, price), [])
    g.update({"kind": "fair", "headline": " ".join(str(headline).split()), "start": int(start), "thanks": thanks,
              "max_supply": s["total"], "units_per_byte": s["units_per_byte"], "round_s": round_s,
              "round_reward": s["round_reward"], "halving_rounds": s["halving_rounds"]})
    if s["total"] is None:   # fine halving: no upper bound (max_supply is null), the tail of every round after the four eras is named in the block (checked in check())
        g["tail_reward"] = s["tail_reward"]
    if dev:
        g["dev"] = True
    return g


def round_s(g: dict | None) -> int:
    """Length of a round in this network: the one of its supply rule (1000 s fine halving, 600 s before; read from the name, not
    from the process), or the lab rounds of a developer block."""
    v = (g or {}).get("round_s")
    if (g or {}).get("dev") and type(v) is int and v > 0:
        return int(v)
    return reward.round_s_of(supply(g))


def check(g: dict) -> dict:
    """Signatures and network id (balance.check_genesis) plus the fair rules: name = date + headline, no allocation at
    all (also not to the rule account: blocks of 0.64/0.65 with the 21 YB pot are refused), the cap of this node."""
    check_genesis(g)
    if g.get("kind") != "fair" or type(g.get("start")) is not int:
        raise Rejected("format", "Genesis: not a fair-network block")
    if g["name"] != name_for(g.get("headline", ""), g["start"], "whole" if payout_whole(g) else None,
                             "place" if place_lot(g) else None, "chip" if seed_chip(g) else None,
                             "live" if stake_live(g) else None, decimals(g), supply(g), "node" if commit_node(g) else None,
                             "traffic" if pay_traffic(g) else None, "work" if fees_work(g) else None,
                             "body" if committee_body(g) else None, "fee" if price_fee(g) else None):
        raise Rejected("format", "Genesis: name does not match date and headline")
    if supply(g) != units.SUPPLY_LEGACY and decimals(g) != units.DECIMALS_NEW:
        raise Rejected("format", f"Genesis: the rule {units.supply_tag(supply(g))} counts in units of eight decimals (units:8)")
    if fees_work(g) and not payout_whole(g):
        raise Rejected("format", "Genesis: «fees:work» needs «payout:whole»")
    if g["allocation"]:
        raise Rejected("recipient", "Genesis: nothing may be allocated, every BYTE is minted by the round reward")
    s = reward.schedule(units.scale(decimals(g)), supply(g))   # the constants in the units and rule of the block (task 44bc)
    rs_ok = g.get("round_s") == s["round_s"] or (g.get("dev") is True and type(g.get("round_s")) is int
                                                 and g["round_s"] > 0)
    if g.get("tail_reward") != (s["tail_reward"] if s["total"] is None else None):
        raise Rejected("format", "Genesis: reward constants differ from this node's rule")
    if g.get("units_per_byte") != s["units_per_byte"] or g.get("round_reward") != s["round_reward"] \
            or g.get("halving_rounds") != s["halving_rounds"] or g.get("max_supply") != s["total"] or not rs_ok:
        raise Rejected("format", "Genesis: reward constants differ from this node's rule")
    return g


def save(g: dict, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(g, f, indent=1, ensure_ascii=False)


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return check(json.load(f))


def _main(argv):
    if len(argv) >= 3 and argv[0] == "new":
        headline, out, start, thanks, rs, dev, payout = argv[1], None, reward.START, THANKS, None, False, "whole"
        fees_tag = "work"
        cmt = "body"   # task 0d72: the committee of a round certificate is the set of places its body names (§40)
        price = "fee"  # task 0d96: receiver 100 %, relays their fee only (docs/PRICING.md); «--price wage» = the blocks before 0.197
        lot, seed, stake, dec, sp, cm, pay = "place", "chip", "live", units.DECIMALS_NEW, units.SUPPLY_HALVING, "node", "traffic"   # the command line cuts a block with all nine main-network rules unless told otherwise
        rest = argv[2:]
        while rest:
            if rest[0] == "--dev":
                dev, rest = True, rest[1:]
                continue
            flag, val, rest = rest[0], rest[1] if len(rest) > 1 else None, rest[2:]
            if flag == "--out":
                out = val
            elif flag == "--round-s":
                rs = int(val)
            elif flag == "--start":
                start = int(_dt.datetime.now(_dt.timezone.utc).timestamp()) if val == "now" else _parse_iso(val)
            elif flag == "--thanks":
                thanks = val
            elif flag == "--payout" and val in ("whole", "fold"):   # whole round paid out (task 4de8, §17); «fold» = before GP6
                payout = val if val == "whole" else None
            elif flag == "--lot" and val in ("place", "none"):   # place lot (task a2db, §18); «none» = the rule before 0.90
                lot = val if val == "place" else None
            elif flag == "--seed" and val in ("chip", "all"):   # seed from chip places only (task 5194, §20); «all» = before 0.108
                seed = val if val == "chip" else None
            elif flag == "--stake" and val in ("live", "forever"):   # fresh stakes only (task 4616, §25); «forever» = before 0.112
                stake = val if val == "live" else None
            elif flag == "--units" and val in ("8", "2"):   # eight decimals (task 44bc, docs/UNITS.md); «2» = the rule before 0.122
                dec = int(val)
            elif flag == "--supply" and val in ("halving", "2^80", "2^82", "pow2", "legacy"):   # «halving» = the fine halving, eras of 20,000 rounds of 1000 s paying 32, 16, 8 EB to exactly 1 YB, then 1 EB for ever (tasks 2b49 + 8990, REWARD.md §34);   # 2^80 units / 2^16 rounds (task 0a10, REWARD.md §29); «2^82» = «pow2» = the rule of 0.122-0.124 (task 44bc, §26); «legacy» = 50 EB / 210,000 / 21 YB
                sp = units.SUPPLY_2_82 if val == "pow2" else val
            elif flag == "--commit" and val in ("node", "net"):   # commitment binds the account (task 3812, §32); «net» = the form before 0.132
                cm = val if val == "node" else None
            elif flag == "--fees" and val in ("work", "pot"):   # fees by work apart from the issuance (task e5bb, §36); «pot» = one pot with the issuance (every block before)
                fees_tag = val if val == "work" else None
            elif flag == "--pay" and val in ("traffic", "place"):   # relay pot by receipted traffic (task b4d1, §32); «place» = the place lot of 0.90-0.131
                pay = val if val == "traffic" else None
            elif flag == "--committee" and val in ("body", "seen"):   # the places the body names certify (task 0d72, §40); «seen» = the places each node saw (0.74-0.179)
                cmt = val if val == "body" else None
            elif flag == "--price" and val in ("fee", "wage"):   # relays their fee only (task 0d96, docs/PRICING.md); «wage» = 1:1-based prices of the blocks before 0.197
                price = val if val == "fee" else None
            else:
                print(__doc__)
                return 2
        if not out:
            print(__doc__)
            return 2
        if payout != "whole":   # a lab block with the old payout rule (--payout fold) keeps the old pot too: «fees:work» needs the whole payout, and «pay:traffic» is a rule of 0.133 on top of it
            fees_tag, pay = None, None
        g = make(headline, start, thanks, rs, dev, payout, lot, seed, stake, dec, sp, cm, pay, fees_tag, cmt, price)
        save(g, out)
        print("fair genesis", g["network"], "start", _iso(start), "max supply", g["max_supply"] if g["max_supply"] is not None else "none (no upper bound)", "units per BYTE",
              g["units_per_byte"], "->", out)
        print("name", g["name"])
        missing = [t for t in (WHOLE, PLACE, SEED, LIVE, UNITS, COMMIT, TRAFFIC, FEES_WORK, COMMITTEE, PRICE_FEE) if t not in g["name"]]
        if not any(t in g["name"] for t in units.SUPPLY_TAGS.values()):
            missing.append(SUPPLY)
        if missing and not dev:
            print("WARNING: not the main-network rules, the name lacks", ", ".join(missing))
        return 0
    if len(argv) == 2 and argv[0] == "check":
        g = load(argv[1])
        print("ok", g["network"], g["name"], "rule account", reward.RULE_ACCOUNT)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
