"""The unit of every amount (owner 14.12.2026, task 9914; 25.12.2026 14:27, task 44bc: eight decimals like Bitcoin).

- The ledger, every receipt, every API field and every stored amount is a whole number of **units**. How many units one
  BYTE has is a MONEY RULE OF THE NETWORK, bound to the genesis name like every money rule (place-lot rule, task a2db):
  a block whose name carries the tag «units:8» has 1 BYTE = 100,000,000 units (eight decimals, like satoshi and bitcoin,
  DECIMALS_NEW); a block without the tag keeps 1 BYTE = 100 units (two decimals, DECIMALS_OLD: every network made before
  0.122, generalprobe 7 and older). Nodes of different versions on one network therefore count the same, and an old
  network is never changed under its users. owner 25.12.2026 14:27 («Ok mach 8 stellen», analysis 22fb/0f65): the
  issuance of 50 EB a round is about 300x the traffic of the world; more decimals let the amount shrink later or the relay
  price become a fraction of a BYTE without a second rebuild. The amounts are the
  ISSUANCE rule (SUPPLY_* below), a tag of its own.
- One process serves one network: the ledger (balance.Ledger, node.Node) calls `apply(genesis)` when it opens its
  network, which sets UNITS_PER_BYTE, DECIMALS, MIN_RECEIPT here and re-derives every constant that follows from them
  (reward.TOTAL, lottery.PLACE_LOT, notary.MIN_STAKE, pricing.RATE_BASE, shares.PRICE_STEPS, contacts.MB, …: those modules
  register with `on_change`). Read the constants from the module (`units.UNITS_PER_BYTE`), never copy them at import.
  Before any network is known the module stands at the new rule (eight decimals).
- No float ever enters a receipt; the relay rate (pricing.RATE_BASE = UNITS_PER_BYTE units per relayed byte at 1:1) is
  the same unit, so a relay count is an amount without any rounding.
- Smallest amount of one receipt: MIN_RECEIPT = 1.00 BYTE in both rules (dust guard, SECURITY_REVIEW a4: a receipt is
  ~344 B binary / 1.2 kB JSON and lives in every list forever). Relay invoices wait below 1 BYTE, a payment or price
  under 1 BYTE is refused.
- Width: 21 YB x 10^8 = 2.1 x 10^33 units = 111 bits: fits u128 (Rust) and Python int; a JSON number is exact in
  JavaScript only up to 2^53 (JS_SAFE, about 90 MB BYTE at eight decimals): every amount field of the API that can pass
  it comes with a text twin (`amount_text`, `balance_text`, …), and the app counts in BigInt / digit strings.
- Test network 3 (mesh/testnet.py, developer option) keeps its block of 10 yottabyte = 10^25 BYTE = 10^27 units (two
  decimals, no tag).
"""

TAG = "units:8"              # rule tag in the genesis NAME (= in the network id): eight decimals (fairnet.name_for)
DECIMALS_NEW = 8             # the rule of every block made since 0.122 (owner 25.12.2026 14:27)
DECIMALS_OLD = 2             # every block without the tag (14.12.2026, task 9914)
# The ISSUANCE rule rides along here (read from the same genesis name, applied by the same call). FOUR rules:
# - «supply:halving:32EB/20000/1YB/1EB/1000s» (tasks 2b49 + 8990, owner 26.12.2026 20:11, FINAL, the default of every block made since 0.133; it replaces the flat rule
#   of 18:12, the straight line of 18:51, the 1-2-5 rule of 19:05, the digit staircase of 19:22 and two drafts of this rule, no network was ever cut with those): the
#   «fine halving», rounds of 1000 s, an era of 2 x 10^7 s = 20,000 rounds (231 days): a round pays 32 EB, 16 EB, 8 EB (halving per era), until exactly 1 YB = 10^24 BYTE
#   is minted (after 45,000 rounds = 17.1 months; a round that would pass the line is cut to the rest), then for ever a fixed 1 EB = 10^18 BYTE a round
#   (31.5 ZB a year, about 3 % of 1 YB a year, falling slowly), never 0, NO upper bound of the total (the circulation grows for good).
# - «supply:2^80/2^16» (task 0a10, owner 25.12.2026 23:29, the default of every block made since 0.125): 2^80 units a
#   round (12.09 PB at eight decimals), halved every 2^16 = 65,536 rounds (455 days, about yearly) by an integer shift, so
#   every halving is exact and after 80 halvings the reward is 1 unit, then 0: 81 eras (main payout about 10 years, 40/89/99.6 % after 1/4/10 years,
#   then a very long tail of minimal remainders down to the last unit after about 101 years), total
#   2^16 x (2^81 - 1) = 2^97 - 2^16 = 158,456,325,028,528,675,187,087,835,136 units = 1.585 ZB (mesh/reward.py schedule).
# - «supply:2^82/2^16» (task 44bc, owner 25.12.2026 14:49-14:51, blocks of 0.122-0.124): the same rule with 2^82 units a
#   round (48 PB), total 2^16 x (2^83 - 1) units = 6.34 ZB, four times the 2^80 rule. No real network was cut with it.
# - no tag: the Bitcoin homage of 16.12.2026: 50 EB a round, halved every 210,000 rounds, 21 YB in all.
SUPPLY_HALVING = "halving"   # the rule of every block made since 0.133 (owner 26.12.2026 19:55, tasks 2b49 + 8990): eras of 30,000 rounds pay
#                              16, 8, 4, 2 EB a round, then 100 PB for ever (the fine halving with a tail)
SUPPLY_2_80 = "2^80"         # the rule of every block made since 0.125 (owner 25.12.2026 23:29): 2^80 units a round
SUPPLY_2_82 = "2^82"         # the rule of every block made with 0.122-0.124: 2^82 units a round
SUPPLY_POW2 = SUPPLY_2_82    # the older name of the 2^82 rule (task 44bc)
SUPPLY_LEGACY = "legacy"     # every block without a supply tag (generalprobe 7 and older)
SUPPLY_TAGS = {SUPPLY_HALVING: "supply:halving:32EB/20000/1YB/1EB/1000s", SUPPLY_2_80: "supply:2^80/2^16",
               SUPPLY_2_82: "supply:2^82/2^16"}   # rule -> tag in the genesis name
SUPPLY_TAG = SUPPLY_TAGS[SUPPLY_HALVING]   # the tag of the default rule (fairnet.SUPPLY)
# Price rule (owner 1.1.2027 19:12/19:13, task 0d96, HART: «the core idea of BYTE»): the RECEIVER of a payment or the host of
# a site gets 100 %, every relay on the way gets ONLY its fee, a percentage of what it passes on (bytes, or the amount of a
# payment), paid by the sender on top. A block whose name carries the tag «price:fee» follows this rule (PRICE_FEE: the
# default of every block cut since 0.197, mesh/pricing.py); a block without it keeps the rule of 11.12.-17.12.2026
# (PRICE_WAGE: a relay's wage of 100 % = one BYTE per relayed byte by default, the gateway 1:1 plus a markup, a payment a
# flat packet of one byte per relay). A price rule changes what every relay may ask and what a receiver checks, so it is
# bound to the network like the unit: it never changes under a running network, only with a new block (the reset).
PRICE_TAG = "price:fee"
PRICE_FEE = "fee"            # receiver 100 %, relays only their fee (tag «price:fee»)
PRICE_WAGE = "wage"          # every block without the tag: wage 1:1 by default, gateway 1:1 + markup, flat payments
SUPPLY_TAG_2_80 = SUPPLY_TAGS[SUPPLY_2_80]
SUPPLY_TAG_2_82 = SUPPLY_TAGS[SUPPLY_2_82]
JS_SAFE = 2 ** 53 - 1        # above this a JSON number is not exact in JavaScript: send text too
GENESIS_SUPPLY_BYTE = 10 ** 25                       # test network 3: 10 yottabyte (variant B of 14.12.)
GENESIS_SUPPLY = GENESIS_SUPPLY_BYTE * 10 ** DECIMALS_OLD   # 10^27 units: the block is cut, its scale never changes
SIZES = ("B", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB")

_listeners = []


def scale(decimals: int) -> int:
    """Units per BYTE of a rule with `decimals` decimals (10^2 or 10^8)."""
    return 10 ** int(decimals)


def decimals_of(genesis) -> int:
    """The decimals rule of a network, from its genesis NAME only: «units:8» in the name = eight, else two. Any block
    (a fair block, a lab block, a test genesis) may carry the tag."""
    name = genesis.get("name") if isinstance(genesis, dict) else genesis
    return DECIMALS_NEW if isinstance(name, str) and f" | {TAG}" in name else DECIMALS_OLD


def on_change(fn):
    """Modules whose constants follow from the unit (reward, lottery, pricing, …) register a re-derivation; it is called
    at once and on every configure()."""
    _listeners.append(fn)
    fn()
    return fn


def supply_of(genesis) -> str:
    """The issuance rule of a network, from its genesis NAME only: «supply:2^80/2^16» in the name = SUPPLY_2_80,
    «supply:2^82/2^16» = SUPPLY_2_82, «supply:halving:32EB/20000/1YB/1EB/1000s» = SUPPLY_HALVING, else SUPPLY_LEGACY (50 EB a round, 210,000 rounds, 21 YB)."""
    name = genesis.get("name") if isinstance(genesis, dict) else genesis
    if isinstance(name, str):
        for rule, tag in SUPPLY_TAGS.items():
            if f" | {tag}" in name:
                return rule
    return SUPPLY_LEGACY


def supply_tag(rule: str) -> str | None:
    """The genesis-name tag of an issuance rule; None for the legacy rule (no tag)."""
    return SUPPLY_TAGS.get(rule)


def price_of(genesis) -> str:
    """The price rule of a network, from its genesis NAME only: «price:fee» in the name = PRICE_FEE (receiver 100 %, relays
    only their fee, task 0d96), else PRICE_WAGE (the rule of every block before 0.197)."""
    name = genesis.get("name") if isinstance(genesis, dict) else genesis
    return PRICE_FEE if isinstance(name, str) and f" | {PRICE_TAG}" in name else PRICE_WAGE


def configure(decimals: int, supply: str | None = None, price: str | None = None) -> int:
    """Sets the money rules of this process: 1 BYTE = 10^decimals units, the issuance rule (`supply`: SUPPLY_HALVING, SUPPLY_2_80,
    SUPPLY_2_82 or SUPPLY_LEGACY; None keeps the current one) and the price rule (`price`: PRICE_FEE or PRICE_WAGE; None
    keeps the current one). Returns the decimals."""
    global UNITS_PER_BYTE, DECIMALS, MIN_RECEIPT, SUPPLY, PRICE
    d = int(decimals)
    if d not in (DECIMALS_OLD, DECIMALS_NEW):
        raise ValueError(f"unknown unit rule: {d} decimals")
    s = SUPPLY if supply is None else supply
    if s not in SUPPLY_TAGS and s != SUPPLY_LEGACY:
        raise ValueError(f"unknown supply rule: {s}")
    pr = PRICE if price is None else price
    if pr not in (PRICE_FEE, PRICE_WAGE):
        raise ValueError(f"unknown price rule: {pr}")
    changed = DECIMALS != d or SUPPLY != s or PRICE != pr
    DECIMALS, UNITS_PER_BYTE, SUPPLY, PRICE = d, scale(d), s, pr
    MIN_RECEIPT = 1 * UNITS_PER_BYTE                 # 1.00 BYTE in both rules
    if changed:
        for fn in list(_listeners):
            fn()
    return d


def apply(genesis) -> int:
    """The money rules of the network of `genesis` (by its name tags) become the rules of this process."""
    return configure(decimals_of(genesis), supply_of(genesis), price_of(genesis))


def fee_only() -> bool:
    """Does the network this process serves pay relays their fee only (PRICE_FEE, tag «price:fee»)?"""
    return PRICE == PRICE_FEE


DECIMALS = DECIMALS_NEW
UNITS_PER_BYTE = scale(DECIMALS)
MIN_RECEIPT = 1 * UNITS_PER_BYTE
SUPPLY = SUPPLY_HALVING
PRICE = PRICE_WAGE   # before a network is known: the price rule of the blocks before 0.197 (the tests of that rule pin nothing);
#                      the node takes the rule of its network from the genesis name (apply) before it prices anything


def to_units(byte) -> int:
    """BYTE (int, float or text like "1.50") -> units, rounded to the nearest unit. Only for humans/config, never for receipts."""
    if isinstance(byte, bool):
        raise ValueError("not an amount")
    if isinstance(byte, str):
        s = byte.strip().replace("'", "").replace(",", "")
        if not s or s.count(".") > 1 or not s.replace(".", "", 1).isdigit():
            raise ValueError("not an amount")
        whole, _, frac = s.partition(".")
        frac = (frac + "0" * DECIMALS)[:DECIMALS]
        return int(whole or 0) * UNITS_PER_BYTE + int(frac or 0)
    if isinstance(byte, int):
        return byte * UNITS_PER_BYTE
    if isinstance(byte, float):
        return int(round(byte * UNITS_PER_BYTE))
    raise ValueError("not an amount")


def parse_units(v) -> int:
    """An amount of UNITS from the API: an int, or the exact digit string the app sends above 2^53 («12300000000000000»);
    a bool, a float, a float text or anything else is no amount (ValueError). For receipts, prices and stakes."""
    if isinstance(v, bool) or isinstance(v, float):
        raise ValueError("not an amount")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip().replace("'", "").replace(",", "")
        if s[:1] == "-" and s[1:].isdigit():
            return -int(s[1:])
        if s.isdigit():
            return int(s)
    raise ValueError("not an amount")


def fmt(units) -> str:
    """Units -> exact BYTE text with its decimals ("12.34", "0.00000001"), also for amounts far above 2^53 (pure integer
    arithmetic). Trailing zeros beyond the second decimal are cut («1.50», never «1.50000000»), so the text reads the
    same under both rules; the app parses any number of decimals (ui/unit.js)."""
    u = int(units)
    sign = "-" if u < 0 else ""
    u = abs(u)
    frac = f"{u % UNITS_PER_BYTE:0{DECIMALS}d}"
    frac = frac[:2] + frac[2:].rstrip("0")
    return f"{sign}{u // UNITS_PER_BYTE}.{frac}"


def fmt_amount(units) -> str:
    """Units -> the short byte form the app shows everywhere («860.52 B», «3.2 kB», «4.03 MB», «1.82 ZB»; app 0.65,
    byte-app ui/unit.js fmtAmount): decimal steps of 1000, cut (never rounded up), pure integer arithmetic so amounts
    far above 2^53 stay exact. Below 1 kB the BYTE show every decimal that is not zero («0.00000001 B» at eight
    decimals), from 1 kB on at most two. For event texts people read in the explorer and in History (task 4c8f);
    receipts and API fields stay units."""
    u = int(units)
    sign = "-" if u < 0 else ""
    u = abs(u)
    whole = u // UNITS_PER_BYTE
    idx, div = 0, 1
    while idx < len(SIZES) - 1 and whole >= div * 1000:
        div *= 1000
        idx += 1
    if idx == 0:
        frac = f"{u % UNITS_PER_BYTE:0{DECIMALS}d}".rstrip("0")
        text = f"{whole}" + (f".{frac}" if frac else "")
    else:
        head, rest = whole // div, f"{(whole % div) * 100 // div:02d}".rstrip("0")
        text = f"{head:,}" + (f".{rest}" if rest else "")
    return f"{sign}{text} {SIZES[idx]}"


def to_byte(units) -> float:
    """Units -> BYTE as a float, for displays that already work in BYTE (relay counts, costs). Inexact above 2^53."""
    return round(int(units) / UNITS_PER_BYTE, DECIMALS)


def info() -> dict:
    """What a node tells the app in /api/status (one source for the factor): the unit of ITS network."""
    return {"per_byte": UNITS_PER_BYTE, "decimals": DECIMALS, "min_receipt": MIN_RECEIPT,
            "rule": TAG if DECIMALS == DECIMALS_NEW else "units:2",
            "supply": SUPPLY_TAGS.get(SUPPLY, "supply:legacy"),
            "price": PRICE_TAG if PRICE == PRICE_FEE else "price:wage",   # the price rule (task 0d96): relays fee only, or 1:1-based
            "genesis_byte": str(GENESIS_SUPPLY_BYTE), "genesis": str(GENESIS_SUPPLY)}
