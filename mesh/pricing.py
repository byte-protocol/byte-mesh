"""Relay wage and exit price.

- Relay wage (owner 12.12.2026 10:57, in the node since 17.12., task 7bad; before only the app spoke it): a freely chosen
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
- Booking: what a node counts for its neighbours (receivable/payable) is rate x bytes, in hundredths. Since 14.12.2026
  (the owner, task 9914) a hundredth of a BYTE IS the ledger unit (mesh/units.py, 1 BYTE = 100 units), so a count is an
  amount without rounding; an invoice asks the whole count once it reaches the smallest receipt (1.00 BYTE,
  units.MIN_RECEIPT), below that it waits for the next invoice.
"""
from . import units

PERCENT = 100          # a wage and a markup are whole percent; 100 % = 1:1 = RATE_BASE units per relayed byte


@units.on_change
def _rescale():
    """RATE_BASE follows the unit of the network (units.apply, task 44bc): 1:1 = one BYTE per relayed byte = UNITS_PER_BYTE
    units. Under the legacy rule (100 units) a rate IS the wage in percent; under «units:8» a rate of 1:1 is 10^8
    units per byte and a wage of 50 % is 5 x 10^7 (relay_rate). Whole numbers in both, so route prices still add up."""
    global RATE_BASE
    RATE_BASE = units.UNITS_PER_BYTE   # rate of 1:1 = ledger units per relayed byte


# Payments (owner 12.12.2026 09:55): no protocol fee, the relays' fee is the only cost, and a payment to a friend must stay far
# below 1 % of the amount. A payment is a small packet (receipt + onion, about 1 kB) and counts as PAY_UNITS bytes for every
# relay instead of its real size: at 1:1 one BYTE per relay, with 1 % on top 1.01, free relays nothing. Measured 12.12.: a
# gift of 1000 over two relays cost 3082 BYTE before (1:1 on 1541 real bytes), 2 BYTE after. The relay checks the size: a
# flat-priced onion may have at most PAY_MAX bytes and ask for a reply of at most PAY_REPLY_MAX; a bigger payment (a TPM purse
# carrying its history) pays by size like everything else.
PAY_UNITS = 1          # bytes a payment counts as, per relay
PAY_MAX = 4096         # largest onion that may travel at the flat payment price
PAY_REPLY_MAX = 1024   # largest reply a flat-priced circuit carries back (a payment answer is about 120 bytes)
MAX_MARKUP = 1000      # most a gateway/host markup can be (percent on top of 1:1)
GATEWAY_MARKUP = 1     # default markup of the gateway (Share internet) in percent, on top of 1:1 (owner 23:17)
GATEWAY_DEFAULT_ON = True   # «Relay for others» › Internet is ON from the factory (owner 21.12.2026 17:36): a new install or a
                            # device without a saved choice shares its internet as soon as it relays; a saved choice (`exit.active`
                            # in the config) is never touched. Replaces «gateway off from the factory» (12.12. 08:11, 09:20).
DEFAULT_WAGE = 100     # relay wage of a new device in percent: 1:1, the mark on the slider (W21, 14.12. 16:30 a)
MAX_WAGE = PERCENT + MAX_MARKUP   # most a relay wage can be, in percent: the highest old price (1:1 + 1000 %) stays the same


def gateway_default() -> dict:
    """The exit (gateway) of a device that never chose: on (GATEWAY_DEFAULT_ON), 1:1 + 1 %, never free. The exit only
    works while the device relays at all (node.Node.exit_on: `pause_relay` off), a gateway is always a relay too."""
    return {"active": GATEWAY_DEFAULT_ON, "free": False, "markup": GATEWAY_MARKUP}


def clean_markup(v) -> int:
    try:
        return max(0, min(MAX_MARKUP, int(round(float(v)))))
    except (TypeError, ValueError):
        return 0


def clean_wage(v, default=DEFAULT_WAGE) -> int:
    """A relay wage in whole percent, 0 to MAX_WAGE; something unreadable gives `default`."""
    try:
        return max(0, min(MAX_WAGE, int(round(float(v)))))
    except (TypeError, ValueError):
        return default


def wage_from_markup(m) -> int:
    """The same price in the wage unit: 1:1 + m % = a wage of 100 + m %."""
    return PERCENT + clean_markup(m)


def rate(markup=0, free=False) -> int:
    """Gateway and host: 0 when free, otherwise 1:1 plus the markup, in units per relayed byte."""
    return 0 if free else (PERCENT + clean_markup(markup)) * RATE_BASE // PERCENT


def relay_rate(wage=DEFAULT_WAGE, free=False) -> int:
    """The relay's announced rate in units per relayed byte: 0 when free, otherwise the wage (percent) of 1:1
    (RATE_BASE). Under the legacy rule (100 units per BYTE) the rate is the percent itself."""
    return 0 if free else clean_wage(wage) * RATE_BASE // PERCENT


def rate_ok(p) -> bool:
    """A valid rate: a whole number, 0 (free) or more; 1-99 is a wage below 1:1 (10:57). A negative rate would pull every
    route through that node."""
    return type(p) is int and p >= 0


def wage_text(wage, free=False) -> str:
    """For events and logs: «free», «1:1», «50 %»."""
    r = relay_rate(wage, free)
    return "free" if r == 0 else "1:1" if r == RATE_BASE else f"{r * PERCENT // RATE_BASE} %"


def flat_ok(size, max_reply, limit=PAY_MAX) -> bool:
    """May an onion of `size` bytes with a reply of at most `max_reply` travel at the flat payment price? Sender and every
    relay check this with their own limit (node.pay_max, normally PAY_MAX)."""
    return int(size) <= int(limit) and int(max_reply) <= PAY_REPLY_MAX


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


def describe(wage, free) -> dict:
    return {"free": bool(free), "wage": clean_wage(wage), "price": relay_rate(wage, free)}


def migrate(cfg: dict) -> bool:
    """Brings a config to the wage model. Old configs carry `markup` (1:1 + m %, until 17.12.) or only `price` (the oldest
    app sent percent there, bug W2, meant as a markup): the price stays the same, wage = 100 + m; per way
    `relay_way_markup` becomes `relay_way_wage` the same way. A new config starts at DEFAULT_WAGE. An old exit price 0
    was "share for free" (10.12.) and stays free. Afterwards `price`, `way_prices` and `exit.price` always hold the
    rate derived from wage/markup/free. Returns True if changed."""
    changed = False
    if "wage" not in cfg:
        if "markup" in cfg:
            cfg["wage"] = wage_from_markup(cfg["markup"])
        elif "price" in cfg:
            cfg["wage"] = wage_from_markup(cfg["price"])
        else:
            cfg["wage"] = DEFAULT_WAGE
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
    if isinstance(ex, dict) and "markup" not in ex:
        old = ex.get("price", 0)
        ex["markup"] = clean_markup(old)
        ex.setdefault("free", clean_markup(old) == 0)
        changed = True
    return sync(cfg) or changed


def clean_way_wage(d, ways) -> dict:
    """Wage per way from the app: only known way ids, whole percent; None or a non-dict = no wage per way."""
    if not isinstance(d, dict):
        return {}
    return {w: clean_wage(d[w]) for w in ways if w in d and d[w] is not None}


def way_rates(cfg: dict) -> dict:
    """{way: rate} of the ways with an own wage that differs from the general one (empty = one price for all)."""
    free, base = cfg.get("relay_free"), relay_rate(cfg.get("wage", DEFAULT_WAGE), cfg.get("relay_free"))
    out = {w: relay_rate(m, free) for w, m in (cfg.get("relay_way_wage") or {}).items()}
    return {w: r for w, r in out.items() if r != base}


def rate_for_way(cfg: dict, way) -> int:
    """The rate this node asks for a request that came in over `way`."""
    return int((cfg.get("way_prices") or {}).get(way, cfg.get("price", 0)))


def sync(cfg: dict) -> bool:
    """Writes the derived rates into `price` / `exit.price` / `way_prices` (read by offer, relay check and exit check)."""
    changed = False
    p = relay_rate(cfg.get("wage", DEFAULT_WAGE), cfg.get("relay_free"))
    if cfg.get("price") != p:
        cfg["price"], changed = p, True
    wp = way_rates(cfg)
    if (cfg.get("way_prices") or {}) != wp:
        changed = True
        if wp:
            cfg["way_prices"] = wp
        else:
            cfg.pop("way_prices", None)
    ex = cfg.get("exit")
    if isinstance(ex, dict):
        q = rate(ex.get("markup", 0), ex.get("free"))
        if ex.get("price") != q:
            ex["price"], changed = q, True
    return changed
