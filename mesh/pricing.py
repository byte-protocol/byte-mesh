"""Relay wage and exit price.

- THE PRICE RULE OF THE NETWORK (owner 1.1.2027 19:12/19:13, task 0d96, HART «the core idea of BYTE, I wanted it this way
  from the start»): the RECEIVER gets 100 % and every relay gets ONLY its fee, paid by the sender on top. A payment of 1000
  BYTE over one relay with a fee of 1 % costs the sender 1010: the receiver gets 1000, the relay 10. A site of 100 MB at the
  host's price of 1:1 over one relay at 1 % costs the visitor 101 MB of BYTE: 100 MB to the host, 1 MB to the relay. The
  fee is a percentage of what passes through the relay: of the bytes for data (1 % = 0.01 BYTE per byte), of the amount
  for a payment (pay_units: a payment counts as as many bytes as it moves whole BYTE). The gateway (Share internet) is a
  relay too and gets only its fee (1 % of the bytes by default). A new device starts at FEE_DEFAULT = 1 %, 0 % = free, at
  most FEE_MAX = 100 % (a fee above the data itself is a toll). This rule is a rule of the network like the unit: a block
  whose name carries «price:fee» (units.PRICE_FEE, the default of every block cut since 0.197) follows it; a block without
  the tag keeps the rule below (units.PRICE_WAGE: wage 100 % = 1:1 by default, gateway 1:1 + markup, flat payments), so a
  running network never changes its prices under its users; the new rule arrives with the reset of the start network.
  `_rescale` reads the rule from mesh/units.py (units.PRICE): DEFAULT_WAGE, MAX_WAGE, GATEWAY_BASE_BP and pay_units follow
  it; a config of an older node (wage 1:1-based, no `price_rule` marker) is mapped once when the node joins a fee network
  (adopt: 1:1 -> 1 %, 1:1 + m % -> m %, 0 stays free; tests/test_fee_rule.py). Why the wrong rule was built, for the record:
  11.12.2026 21:34/21:41 (commit 5fac3ec) the relay price became «1:1 plus a markup», 12.12. 08:52 (bf1a949) the default
  markup 1 % sat on top of 1:1, 17.12. 13:40 (124d53a, decision 12.12. 10:57 read as «100 % = 1:1») the wage model made 1:1
  the default again (14.12. 16:30 a: «1 %» turned into 100 %). The 1:1 base for relays was never the owner's idea.
- Relay wage in the rule of the blocks before 0.197 (owner 12.12.2026 10:57, in the node since 17.12., task 7bad; before only the app spoke it): a freely chosen
  percentage of what the relay passes on, 0 % = free, 100 % = 1:1 (one BYTE per relayed byte), 50 % = half, several
  hundred percent allowed. The app shows it on one slider (marks 0 = Free and 100 % = 1:1) and sends `wage`; the switch
  «Free» (`relay_free`) stays and keeps the chosen wage for later. A new device starts at DEFAULT_WAGE = 100 % (W21,
  decision 14.12. 16:30 a); relaying itself is off until switched on (relayways.DEFAULT_ON). From 11.12. 21:41 to 17.12.
  the node knew only «1:1 plus a markup» with nothing between free and 1:1: an old `markup` m is the same price as a
  wage of 100 + m (pricing.migrate), and an app that still sends `markup` is understood the same way.
  A wage below 100 % never costs the relay BYTE (task 04fa, tests/test_relay_wage_floor.py): the sender promises every
  relay the next hop's price PLUS its wage, a relay refuses a request that leaves less than its wage (node._relay), so its
  margin is wage x bytes >= 0. The floor for the own balance is node._relay too: no BYTE for the next hop = it stops relaying.
- Sharing the internet (exit, the gateway) is never free (owner 11.12.2026 23:17): 1:1 plus a markup, default 1 %,
  put on top (never taken off). The user pays all of it, the gateway and every relay in between, and picks the route
  "fast" or "cheapest" (route_selection.PROFILES). Hosting (cfg "host") asks 1:1 plus its markup the same way.
- One unit in the offer: the rate `price` counts hundredths of a BYTE per relayed byte, so for a relay it IS the wage in
  percent: 0 = free, 50 = 50 %, 100 = 1:1, 110 = 110 %. Whole numbers, so route prices still just add up.
- Wage per way (owner 12.12. 08:19, «Add connection»): the owner may ask another wage per way it relays over
  (cfg `relay_way_wage` {way: percent}, e.g. hotspot 105, bluetooth 0). The offer then carries `way_prices`
  {way: rate} next to `price` (the rate of every other way); a relay is paid by the way the request came in over
  (route_selection.hop_rate, node._relay). Free (`relay_free`) stays free on every way.
- Fine steps (0.182, task ce08, owner 31.12.2026 23:34: «100.05 %», steps of 0.1 / 0.01 %): the wage and the gateway
  markup are kept in BASIS POINTS (1 bp = 0.01 %, BP = 10000 = 1:1) in `wage_bp`, `relay_way_wage_bp` and `exit.markup_bp`;
  the whole-percent fields `wage`, `relay_way_wage`, `exit.markup` stay next to them, rounded, so an app or node before
  0.182 reads the same price to the percent. The rate in the offer is unchanged in kind (a whole number of units per
  byte): under «units:8» 100.05 % is exactly 100,050,000 units, under the two-decimal rule a rate is whole percent and a
  fine wage is rounded to the nearest percent (rate_bp). Upper bound MAX_WAGE_BP = 200 % (before 1100 in the node, 500 in
  the app): twice 1:1 is the most a lone relay may ask; above it a route is a toll, not a service (owner's choice of a
  realistic ceiling), the gateway markup goes up to 100 % on top (the same 200 % in all).
- Hosting, what visitors pay (0.182, owner 1.1.2027 00:42, task ce08): the same model and the same control as the relay
  wage: cfg `host` {wage_bp, wage, free} (host_bp_of / clean_host / host_rate), 1:1 by default (a visitor pays as many
  BYTE as the page sends bytes), 0 = free, up to MAX_WAGE_BP (200 %); an old block {markup, free} (1:1 + markup) is read
  the same way. Not in this version (follow-up, owner 00:43/00:44): a NEGATIVE price (the site pays the visitor), the
  site carrying the relay fees at 0 or below, pay-once-per-content-hash and the bot guards (daily budget, cap per
  visitor and day, payout only to devices with a checked chip).
- Booking: what a node counts for its neighbours (receivable/payable) is rate x bytes, in hundredths. Since 14.12.2026
  (the owner, task 9914) a hundredth of a BYTE IS the ledger unit (mesh/units.py, 1 BYTE = 100 units), so a count is an
  amount without rounding; an invoice asks the whole count once it reaches the smallest receipt (1.00 BYTE,
  units.MIN_RECEIPT), below that it waits for the next invoice.
"""
from . import units

PERCENT = 100          # a wage and a markup in whole percent; 100 % = 1:1 = RATE_BASE units per relayed byte
BP = 10000             # basis points: the fine unit of a wage and a markup since 0.182 (1 bp = 0.01 %, 10000 = 100 % = 1:1)
BP_PER_PERCENT = BP // PERCENT


FEE_DEFAULT = 1        # price:fee (task 0d96): the fee of a new device in percent of what passes through it (1 % = 0.01 BYTE per byte)
FEE_MAX = 100          # price:fee: the most a relay may ask, 100 % of the data itself; above it a route is a toll, not a service
WAGE_DEFAULT_LEGACY = 100   # blocks before 0.197: relay wage of a new device 1:1 (W21, 14.12. 16:30 a)
WAGE_MAX_LEGACY = 200       # blocks before 0.197: twice 1:1 (0.182, task ce08)
RULE_MARK = "price_rule"    # config marker: which price rule the wage in this config is written in ("fee" once adopted)


@units.on_change
def _rescale():
    """RATE_BASE follows the unit of the network (units.apply, task 44bc): 1:1 = one BYTE per relayed byte = UNITS_PER_BYTE
    units. Under the legacy rule (100 units) a rate IS the wage in percent; under «units:8» a rate of 1:1 is 10^8
    units per byte and a wage of 50 % is 5 x 10^7 (relay_rate). Whole numbers in both, so route prices still add up.
    The PRICE RULE follows the network too (units.PRICE, task 0d96): with «price:fee» a new device asks FEE_DEFAULT (1 %),
    at most FEE_MAX (100 %), and the gateway's rate is its fee alone (GATEWAY_BASE_BP 0); without the tag the defaults of
    the blocks before 0.197 stand (1:1, 200 %, the gateway's fee on top of 1:1)."""
    global RATE_BASE, FEE_ONLY, DEFAULT_WAGE, DEFAULT_WAGE_BP, MAX_WAGE, MAX_WAGE_BP, GATEWAY_BASE_BP
    RATE_BASE = units.UNITS_PER_BYTE   # rate of 1:1 = ledger units per relayed byte
    FEE_ONLY = units.fee_only()
    DEFAULT_WAGE = FEE_DEFAULT if FEE_ONLY else WAGE_DEFAULT_LEGACY
    MAX_WAGE = FEE_MAX if FEE_ONLY else WAGE_MAX_LEGACY
    DEFAULT_WAGE_BP, MAX_WAGE_BP = DEFAULT_WAGE * BP_PER_PERCENT, MAX_WAGE * BP_PER_PERCENT
    GATEWAY_BASE_BP = 0 if FEE_ONLY else BP   # what the gateway's markup sits on: nothing (fee only) or 1:1


# Payments (owner 12.12.2026 09:55): no protocol fee, the relays' fee is the only cost, and a payment to a friend must stay far
# below 1 % of the amount. A payment is a small packet (receipt + onion, about 1 kB) and counts as PAY_UNITS bytes for every
# relay instead of its real size: at 1:1 one BYTE per relay, with 1 % on top 1.01, free relays nothing. Measured 12.12.: a
# gift of 1000 over two relays cost 3082 BYTE before (1:1 on 1541 real bytes), 2 BYTE after. The relay checks the size: a
# flat-priced onion may have at most PAY_MAX bytes and ask for a reply of at most PAY_REPLY_MAX; a bigger payment (a TPM purse
# carrying its history) pays by size like everything else.
PAY_UNITS = 1          # bytes a payment counts as, per relay
PAY_MAX = 4096         # largest onion that may travel at the flat payment price
PAY_REPLY_MAX = 1024   # largest reply a flat-priced circuit carries back (a payment answer is about 120 bytes)
MAX_MARKUP = 100       # most a gateway/host markup can be (percent on top of 1:1): 1:1 + 100 % = 200 % in all (0.182; 1000 before)
GATEWAY_MARKUP = 1     # default markup of the gateway (Share internet) in percent, on top of 1:1 (owner 23:17)
GATEWAY_DEFAULT_ON = True   # «Relay for others» › Internet is ON from the factory (owner 21.12.2026 17:36): a new install or a
                            # device without a saved choice shares its internet as soon as it relays; a saved choice (`exit.active`
                            # in the config) is never touched. Replaces «gateway off from the factory» (12.12. 08:11, 09:20).
MAX_MARKUP_BP = MAX_MARKUP * BP_PER_PERCENT   # the gateway/host markup bound in basis points (10000 = 100 % on top)
# DEFAULT_WAGE, DEFAULT_WAGE_BP, MAX_WAGE, MAX_WAGE_BP, GATEWAY_BASE_BP and FEE_ONLY are set by _rescale from the price rule of
# the network (price:fee: 1 %, 100 %, fee only; before 0.197: 100 % = 1:1, 200 %, 1:1 + markup). Read them from the module.
HOST_DEFAULT_BP = BP   # hosting: visitors pay 1:1 by default (owner 1.1.2027 00:42), 0 = free, up to MAX_WAGE_BP like the relay wage


def gateway_default() -> dict:
    """The exit (gateway) of a device that never chose: on (GATEWAY_DEFAULT_ON), a fee of 1 % (price:fee: 1 % of the bytes
    and nothing else; before 0.197: 1:1 + 1 %), never free. The exit only works while the device relays at all
    (node.Node.exit_on: `pause_relay` off), a gateway is always a relay too."""
    return {"active": GATEWAY_DEFAULT_ON, "free": False, "markup": GATEWAY_MARKUP}


def clean_markup(v) -> int:
    try:
        return max(0, min(MAX_MARKUP, int(round(float(v)))))
    except (TypeError, ValueError):
        return 0


def clean_wage(v, default=None) -> int:
    """A relay wage in whole percent, 0 to MAX_WAGE; something unreadable gives `default` (None = DEFAULT_WAGE of the rule)."""
    if default is None:
        default = DEFAULT_WAGE
    try:
        return max(0, min(MAX_WAGE, int(round(float(v)))))
    except (TypeError, ValueError):
        return default


def clean_bp(v, top, default):
    """Basis points from the app or a config: a whole number 0 to `top`; a float or a text with decimals is rounded to the
    nearest point; something unreadable gives `default`."""
    try:
        if isinstance(v, bool):
            return default
        return max(0, min(int(top), int(round(float(v)))))
    except (TypeError, ValueError, OverflowError):
        return default


def clean_wage_bp(v, default=None) -> int:
    """A relay wage in basis points, 0 to MAX_WAGE_BP (100 % under price:fee, 200 % before)."""
    return clean_bp(v, MAX_WAGE_BP, DEFAULT_WAGE_BP if default is None else default)


def clean_markup_bp(v, default=0) -> int:
    """A gateway/host markup in basis points on top of 1:1, 0 to MAX_MARKUP_BP (100 %)."""
    return clean_bp(v, MAX_MARKUP_BP, default)


def percent_to_bp(p) -> int:
    """Whole (or fractional) percent -> basis points, rounded to the nearest point: 100.05 -> 10005."""
    return int(round(float(p) * BP_PER_PERCENT))


def bp_to_percent(bp) -> int:
    """Basis points -> the nearest whole percent, what an app or node before 0.182 reads (10005 -> 100, 10050 -> 101)."""
    return (int(bp) + BP_PER_PERCENT // 2) // BP_PER_PERCENT


def wage_bp_of(cfg: dict) -> int:
    """The wage of a config in basis points: `wage_bp` when it has one (0.182), else its whole percent `wage`."""
    if "wage_bp" in cfg:
        return clean_wage_bp(cfg["wage_bp"])
    return clean_wage_bp(clean_wage(cfg.get("wage", DEFAULT_WAGE)) * BP_PER_PERCENT)


def rate_bp(bp, free=False) -> int:
    """Basis points -> the rate in units per relayed byte, a whole number: exact under «units:8» (10^8 units = 1:1, so
    1 bp = 10^4 units), rounded to the nearest unit under the two-decimal rule (there a unit is a whole percent)."""
    if free:
        return 0
    return (max(0, int(bp)) * RATE_BASE + BP // 2) // BP


def pct_text(bp) -> str:
    """Basis points as percent text: «50 %», «100.05 %», «0.5 %» (no trailing zeros, at most two decimals)."""
    whole, frac = divmod(max(0, int(bp)), BP_PER_PERCENT)
    tail = f".{frac:02d}".rstrip("0") if frac else ""
    return f"{whole}{tail} %"


def bp_text(bp, free=False) -> str:
    """A relay wage for events and logs: «free», «1 %», «50 %», «100.05 %»; «1:1» for 100 % only in a network before 0.197
    (under price:fee 100 % is the highest fee, not a base)."""
    if free or int(bp) <= 0:
        return "free"
    return "1:1" if int(bp) == BP and not FEE_ONLY else pct_text(bp)


def markup_text(markup_bp) -> str:
    """A gateway/host markup on top of 1:1: «1 %», «0.5 %», «0 %»."""
    return pct_text(markup_bp)


def wage_from_markup(m) -> int:
    """The same price in the wage unit: 1:1 + m % = a wage of 100 + m %."""
    return PERCENT + clean_markup(m)


def host_bp_of(h) -> int:
    """The host price (what visitors pay per byte of the own sites) of a config block `host` in basis points: `wage_bp`
    (0.182), else 1:1 plus its old `markup_bp` / `markup`; no block = 1:1."""
    if not isinstance(h, dict):
        return HOST_DEFAULT_BP
    if "wage_bp" in h:
        return clean_wage_bp(h["wage_bp"], HOST_DEFAULT_BP)
    if "markup_bp" in h:
        return clean_wage_bp(BP + clean_markup_bp(h["markup_bp"]))
    return clean_wage_bp(BP + clean_markup(h.get("markup", 0)) * BP_PER_PERCENT)


def host_free(h) -> bool:
    return isinstance(h, dict) and bool(h.get("free"))


def host_rate(h) -> int:
    """What a host takes per byte it delivers from its sites: 0 when free, else its price (1:1 by default) in units per byte."""
    return rate_bp(host_bp_of(h), host_free(h))


def clean_host(h) -> dict:
    """The `host` block as the node keeps and reports it since 0.182: {"wage_bp", "wage" (rounded percent), "free"}."""
    bp = host_bp_of(h)
    return {"wage_bp": bp, "wage": bp_to_percent(bp), "free": host_free(h)}


def rate(markup=0, free=False, markup_bp=None) -> int:
    """The gateway's rate in units per relayed byte: 0 when free, otherwise its fee (`markup`, percent; `markup_bp` in
    basis points since 0.182 wins) on GATEWAY_BASE_BP: nothing under price:fee (the gateway is a relay and gets its fee
    only, task 0d96), 1:1 in a network before 0.197 (1:1 plus the markup)."""
    if free:
        return 0
    bp = clean_markup_bp(markup_bp) if markup_bp is not None else clean_markup(markup) * BP_PER_PERCENT
    return rate_bp(GATEWAY_BASE_BP + bp)


def relay_rate(wage=None, free=False, wage_bp=None) -> int:
    """The relay's announced rate in units per relayed byte: 0 when free, otherwise the wage (percent, or `wage_bp` in
    basis points since 0.182) of 1:1 (RATE_BASE); None = the default of the rule (1 % under price:fee, 1:1 before). Under
    the legacy unit (100 units per BYTE) the rate is the percent itself."""
    if free:
        return 0
    if wage is None and wage_bp is None:
        wage = DEFAULT_WAGE
    return rate_bp(clean_wage_bp(wage_bp) if wage_bp is not None else clean_wage(wage) * BP_PER_PERCENT)


def rate_ok(p) -> bool:
    """A valid rate: a whole number, 0 (free) or more; 1-99 is a wage below 1:1 (10:57). A negative rate would pull every
    route through that node."""
    return type(p) is int and p >= 0


def wage_text(wage, free=False, wage_bp=None) -> str:
    """For events and logs: «free», «1:1», «50 %», «100.05 %» (with `wage_bp`)."""
    return bp_text(clean_wage_bp(wage_bp) if wage_bp is not None else clean_wage(wage) * BP_PER_PERCENT, free)


def flat_ok(size, max_reply, limit=PAY_MAX) -> bool:
    """May an onion of `size` bytes with a reply of at most `max_reply` travel at the flat payment price? Sender and every
    relay check this with their own limit (node.pay_max, normally PAY_MAX)."""
    return int(size) <= int(limit) and int(max_reply) <= PAY_REPLY_MAX


def pay_units(amount=None) -> int:
    """What a payment counts as for every relay, in bytes. Under price:fee (task 0d96) as many bytes as it moves whole BYTE,
    rounded up, at least PAY_UNITS: so each relay's fee is its percentage OF THE AMOUNT (1000 BYTE at 1 % = 10 BYTE), the
    receiver gets the amount in full. The number stands in every layer of the onion (`bytes`), the receiver refuses a
    payment that announces fewer than its amount asks (node._destination), so a sender cannot underpay the relays. In a
    network before 0.197 a payment is a flat packet of PAY_UNITS (1) whatever its amount (owner 12.12.2026 09:55). None
    (no amount known: a contact request, a chat line over relays) = PAY_UNITS in both rules."""
    if not FEE_ONLY or amount is None:
        return PAY_UNITS
    try:
        a = max(0, int(amount))
    except (TypeError, ValueError):
        return PAY_UNITS
    return max(PAY_UNITS, -(-a // units.UNITS_PER_BYTE))


def rule_name() -> str:
    """The price rule this process follows, for /api/status and the app: «fee» (price:fee: receiver 100 %, relays their fee
    only) or «wage» (the blocks before 0.197)."""
    return units.PRICE_FEE if FEE_ONLY else units.PRICE_WAGE


def fee_of_wage_bp(old_bp: int) -> int:
    """A wage written in the rule before 0.197 (1:1-based) as a fee under price:fee: 0 stays free, 1:1 (the old factory
    setting nobody chose as a fee) becomes FEE_DEFAULT, «1:1 + m %» becomes m % (the part on top WAS the fee the owner
    meant), anything below 1:1 (a discount on the data) becomes FEE_DEFAULT; clamped to FEE_MAX."""
    b = max(0, int(old_bp))
    if b == 0:
        return 0
    if b > BP:
        return min(FEE_MAX * BP_PER_PERCENT, b - BP)
    return FEE_DEFAULT * BP_PER_PERCENT


def adopt(cfg: dict) -> bool:
    """Brings a config to the price rule of the network this node serves (called once the genesis is known, node.Node).
    Under price:fee a config written in the old rule (no `price_rule` marker: every config of 0.76-0.196, whose wage was
    1:1-based) gets its wage and its wage per way mapped by fee_of_wage_bp, then the marker; the gateway fee (already «on
    top») and the host price (the host is the receiver, 1:1 stays 1:1) are not touched. In a network without the tag
    nothing changes (the marker is not written either). Returns True if anything changed; the rates follow (sync)."""
    if not FEE_ONLY:
        return False
    changed = False
    if cfg.get(RULE_MARK) != units.PRICE_FEE:
        if "wage_bp" in cfg or "wage" in cfg:
            cfg["wage_bp"] = fee_of_wage_bp(wage_bp_of_raw(cfg))
            cfg["wage"] = bp_to_percent(cfg["wage_bp"])
        wb = way_wage_bp_of_raw(cfg)
        if wb:
            cfg["relay_way_wage_bp"] = {w: fee_of_wage_bp(b) for w, b in wb.items()}
            cfg["relay_way_wage"] = {w: bp_to_percent(b) for w, b in cfg["relay_way_wage_bp"].items()}
        cfg[RULE_MARK] = units.PRICE_FEE
        changed = True
    return sync(cfg) or changed


def wage_bp_of_raw(cfg: dict) -> int:
    """The wage of a config in basis points WITHOUT the ceiling of the current rule (adopt reads an old 1:1-based value)."""
    if "wage_bp" in cfg:
        return clean_bp(cfg["wage_bp"], WAGE_MAX_LEGACY * BP_PER_PERCENT, DEFAULT_WAGE_BP)
    return clean_bp(cfg.get("wage", DEFAULT_WAGE), WAGE_MAX_LEGACY, DEFAULT_WAGE) * BP_PER_PERCENT


def way_wage_bp_of_raw(cfg: dict) -> dict:
    """{way: bp} of the ways with an own wage, without the ceiling of the current rule (adopt)."""
    if isinstance(cfg.get("relay_way_wage_bp"), dict):
        return {w: clean_bp(b, WAGE_MAX_LEGACY * BP_PER_PERCENT, DEFAULT_WAGE_BP) for w, b in cfg["relay_way_wage_bp"].items()}
    return {w: clean_bp(p, WAGE_MAX_LEGACY, DEFAULT_WAGE) * BP_PER_PERCENT for w, p in (cfg.get("relay_way_wage") or {}).items()}


def per_byte(p) -> float:
    """Rate as BYTE per byte (1.0 = 1:1), for display."""
    return round(p / RATE_BASE, 4)


def to_byte(count) -> float:
    """A count in hundredths as BYTE."""
    return round(count / RATE_BASE, 2)


def invoice_units(count) -> int:
    """What can be invoiced of a count: the whole count (it is already in ledger units), but nothing below the smallest
    receipt (1.00 BYTE): dust waits for the next invoice."""
    c = int(count)
    return c if c >= units.MIN_RECEIPT else 0


def whole_byte(count) -> int:
    """Before 14.12.2026: whole BYTE of a count. Kept for displays that count in BYTE; invoices use invoice_units."""
    return int(count) // RATE_BASE


def describe(wage, free, wage_bp=None) -> dict:
    bp = clean_wage_bp(wage_bp) if wage_bp is not None else clean_wage(DEFAULT_WAGE if wage is None else wage) * BP_PER_PERCENT
    return {"free": bool(free), "wage": bp_to_percent(bp), "wage_bp": bp, "price": rate_bp(bp, free)}


def migrate(cfg: dict) -> bool:
    """Brings a config to the wage model. Old configs carry `markup` (1:1 + m %, until 17.12.) or only `price` (the oldest
    app sent percent there, bug W2, meant as a markup): the price stays the same, wage = 100 + m; per way
    `relay_way_markup` becomes `relay_way_wage` the same way. A new config starts at DEFAULT_WAGE. An old exit price 0
    was "share for free" (10.12.) and stays free. Afterwards `price`, `way_prices` and `exit.price` always hold the
    rate derived from wage/markup/free. A new config starts at DEFAULT_WAGE of the rule this process stands at (the node
    calls adopt() again once its network is known). Returns True if changed."""
    changed = False
    if "wage" not in cfg:
        if "markup" in cfg:
            cfg["wage"] = wage_from_markup(cfg["markup"])
        elif "price" in cfg:
            cfg["wage"] = wage_from_markup(cfg["price"])
        else:
            cfg["wage"] = DEFAULT_WAGE
            if FEE_ONLY:   # born under price:fee: written in the fee rule already (adopt maps nothing)
                cfg[RULE_MARK] = units.PRICE_FEE
        cfg.setdefault("relay_free", bool(cfg.get("free")))
        changed = True
    if cfg.pop("markup", None) is not None:
        changed = True
    if "relay_way_markup" in cfg:
        cur = dict(cfg.get("relay_way_wage") or {})
        for w, m in (cfg.pop("relay_way_markup") or {}).items():
            cur.setdefault(w, wage_from_markup(m))
        if cur:
            cfg["relay_way_wage"] = cur
        changed = True
    ex = cfg.get("exit")
    if isinstance(ex, dict) and "markup" not in ex and "markup_bp" not in ex:
        old = ex.get("price", 0)
        ex["markup"] = clean_markup(old)
        ex.setdefault("free", clean_markup(old) == 0)
        changed = True
    # 0.182: the fine fields next to the whole-percent ones (a config of 0.181 has only `wage`, `relay_way_wage`, `exit.markup`)
    if "wage_bp" not in cfg:
        cfg["wage_bp"] = wage_bp_of(cfg)
        changed = True
    if cfg.get("relay_way_wage") and "relay_way_wage_bp" not in cfg:
        cfg["relay_way_wage_bp"] = {w: clean_wage_bp(clean_wage(p) * BP_PER_PERCENT) for w, p in cfg["relay_way_wage"].items()}
        changed = True
    if isinstance(ex, dict) and "markup_bp" not in ex:
        ex["markup_bp"] = clean_markup_bp(clean_markup(ex.get("markup", 0)) * BP_PER_PERCENT)
        changed = True
    return sync(cfg) or changed


def clean_way_wage(d, ways) -> dict:
    """Wage per way from the app: only known way ids, whole percent; None or a non-dict = no wage per way."""
    if not isinstance(d, dict):
        return {}
    return {w: clean_wage(d[w]) for w in ways if w in d and d[w] is not None}


def clean_way_wage_bp(d, ways) -> dict:
    """Wage per way in basis points (0.182): only known way ids; None or a non-dict = no wage per way."""
    if not isinstance(d, dict):
        return {}
    return {w: clean_wage_bp(d[w]) for w in ways if w in d and d[w] is not None}


def way_wage_bp_of(cfg: dict) -> dict:
    """{way: bp} of the ways with an own wage: `relay_way_wage_bp` (0.182), else the whole-percent `relay_way_wage`."""
    if isinstance(cfg.get("relay_way_wage_bp"), dict):
        return {w: clean_wage_bp(b) for w, b in cfg["relay_way_wage_bp"].items()}
    return {w: clean_wage_bp(clean_wage(p) * BP_PER_PERCENT) for w, p in (cfg.get("relay_way_wage") or {}).items()}


def way_rates(cfg: dict) -> dict:
    """{way: rate} of the ways with an own wage that differs from the general one (empty = one price for all)."""
    free, base = cfg.get("relay_free"), rate_bp(wage_bp_of(cfg), cfg.get("relay_free"))
    out = {w: rate_bp(b, free) for w, b in way_wage_bp_of(cfg).items()}
    return {w: r for w, r in out.items() if r != base}


def rate_for_way(cfg: dict, way) -> int:
    """The rate this node asks for a request that came in over `way`."""
    return int((cfg.get("way_prices") or {}).get(way, cfg.get("price", 0)))


def sync(cfg: dict) -> bool:
    """Writes the derived rates into `price` / `exit.price` / `way_prices` (read by offer, relay check and exit check).
    Since 0.182 the basis points are the source: `wage` / `relay_way_wage` / `exit.markup` are written from them, rounded
    to whole percent, so an app or node before 0.182 reads the same price to the percent."""
    changed = False
    bp = wage_bp_of(cfg)
    if cfg.get("wage_bp") != bp or cfg.get("wage") != bp_to_percent(bp):
        cfg["wage_bp"], cfg["wage"], changed = bp, bp_to_percent(bp), True
    wb = way_wage_bp_of(cfg)
    if wb:
        wp_pct = {w: bp_to_percent(b) for w, b in wb.items()}
        if cfg.get("relay_way_wage_bp") != wb or cfg.get("relay_way_wage") != wp_pct:
            cfg["relay_way_wage_bp"], cfg["relay_way_wage"], changed = wb, wp_pct, True
    elif cfg.pop("relay_way_wage_bp", None) is not None or cfg.pop("relay_way_wage", None) is not None:
        changed = True
    p = rate_bp(bp, cfg.get("relay_free"))
    if cfg.get("price") != p:
        cfg["price"], changed = p, True
    wp = way_rates(cfg)
    if (cfg.get("way_prices") or {}) != wp:
        changed = True
        if wp:
            cfg["way_prices"] = wp
        else:
            cfg.pop("way_prices", None)
    if isinstance(cfg.get("host"), dict):   # 0.182: the host block in the wage unit (an old {markup, free} becomes {wage_bp, wage, free})
        h = clean_host(cfg["host"])
        if cfg["host"] != h:
            cfg["host"], changed = h, True
    ex = cfg.get("exit")
    if isinstance(ex, dict):
        mb = clean_markup_bp(ex["markup_bp"]) if "markup_bp" in ex else clean_markup(ex.get("markup", 0)) * BP_PER_PERCENT
        if ex.get("markup_bp") != mb or ex.get("markup") != bp_to_percent(mb):
            ex["markup_bp"], ex["markup"], changed = mb, bp_to_percent(mb), True
        q = rate(free=ex.get("free"), markup_bp=mb)
        if ex.get("price") != q:
            ex["price"], changed = q, True
    return changed
