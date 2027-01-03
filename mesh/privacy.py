"""Privacy slider: the sender picks how many relays its connection runs over (owner 11.12.2026 23:52-23:55).

- Setting `privacy` in the node config: {"relays": 0..MAX_RELAYS, "min_mbit": 0, "max_mbit": None (open), "prefer": "fast"|"cheap"}.
  The same number of relays holds for chat, calls, browser, files, payments and internet over a gateway, over every way.
- 0 relays = direct connection as before: the peer sees this device's address. When no direct link to the destination
  exists (NAT, out of range), the shortest route is taken instead and the level shows what really happens (yellow).
- 1 and more relays: every request is an onion (node.request builds one layer per relay): each relay opens only its own
  layer and learns only its predecessor and its successor. Calls send their invitation as an onion along the same chain.
- Speed filter (owner 23:55): a relay is taken only when its measured speed (best link of the relay, Mbit/s) is
  between min_mbit and max_mbit (max open by default). Too few relays left: the route fails with a clear note, the
  rule is never broken silently.
- owner 12.12.2026 07:21/07:22: the slider goes 0-5 (MAX_RELAYS). Online at least ONLINE_MIN = 2 relays: a connection
  that runs over the internet (an internet link on the way, or a web page through a gateway) takes at least 2 relays,
  offline (only direct ways) 0 is allowed and the slider stays free there (a village with many devices).
- owner 14.12.2026 18:19: the DEFAULT is 3 relays (anonymous, onion-encrypted), set ONCE in Settings > Privacy for
  everything. An installation that never chose (no `privacy` in its config, or no `relays` in it) gets 3; whoever chose
  a number keeps it (`chosen` is set as soon as the app or the API sends `relays`). Fewer relays reachable than set
  (a small offline network): never a silent block. `plan` says how many relays ARE possible right now (`possible`, its
  level) and the app offers ONE tap «Continue with X» (the request is repeated with `relays=X`, an override for that
  one connection, node.routes_for) or «Wait».
- owner 22.12.2026 17:49-17:59 (HARD, task gp7-privacy), replacing every owner rule since 11.12.:
  * Relays are drawn AT RANDOM from the whole network for every new connection: no preference by distance, owner, link
    kind, price or speed. Every device at most once in a chain, never the sender, never the destination.
  * No owner information anywhere: the node never says, counts or shows whom a relay belongs to, not even to its owner.
    The LEVEL is the number of relays only: 0 red, 1-2 yellow, 3 and more green, the same for everyone.
  * No special case for own devices: an own device is a destination or a gateway like any other (the former level `own`
    «nothing to hide» and «own gateway direct» are gone); own devices may relay and earn like everybody.
  * Sybil guard = ONE VERIFIED CHIP = ONE ROUND-REWARD PLACE: every relaying device is drawn (owner 16.12.2026 13:52 and
    25.12.2026 23:59, hook CHIP_RELAYS_ONLY = False), the chip decides only the ROUND REWARD (rounds.place_of: TPM binding or
    Android attestation, mesh/places.py, mesh/attest.py). A verified chip counts once however many keys it runs; a device
    without one is a drawn relay or carrier that is paid per hop but holds no place in the round reward.
  * Earnings unchanged: every relayed byte at the relay's own rate (slider), nothing changed in prices.
  * A chain stays for a connection (node: per area and destination) while every relay is still there; a relay that
    falls away (link gone, out of the map, relay off) is replaced by a random draw for EXACTLY that position, no
    abort for browsing (`plan(keep=...)`). The chain is dropped when the destination is gone.
  * Method (0.102, generalprobe 7): a random path, position by position: at every position a uniform draw among the
    not yet used eligible devices REACHABLE from the previous hop (`reach`): over a direct link, or over CARRIERS =
    relaying devices without a verified chip in between (the laptop of a home, a hotspot phone). A carrier forwards the
    bytes and is paid like every hop at its own rate, but counts for nothing in the level: the n relays of a chain are
    n verified chips. Chip devices are stops, never carriers. Backtracking when the path cannot be completed; the last
    relay must reach the destination (over carriers too). Until 0.101 a chain was a path of direct neighbours only:
    a chip phone whose only neighbour was a chipless laptop could never be drawn, and that laptop's owner never got a
    chain at all («Only 1 of 3 relays reachable»). A device with one neighbour has a forced first hop: a draw from a
    set of size 1 (or a carrier), no special case.
  * Line quality: dead nodes are out of the map, too slow ones fall only through the user's speed filter (min_mbit);
    nothing else is weighed. `prefer` (fast/cheap) no longer touches the relays (it may only ever steer the GATEWAY
    choice, node.routes_for `profile` does that today); it stays in the settings for the app.
  * «Too few relays» (`too_few`, `possible`, `options`, `short`) only when no chain of n eligible devices exists.
"""
import random

from . import pricing, route_selection

MAX_RELAYS = 5
# Fitness before chance (owner 1.1.2027 18:44): a request is planned only over legs that measured enough speed for its size,
# then the relays are drawn at random among the fit ones. Tiny requests (a payment, a chat line) take every way, Bluetooth
# included; a page of megabytes never runs over a Bluetooth relay. Only MEASURED legs are excluded (each end measures its own
# link, the map takes the slower report, route_selection._merge); an unmeasured leg stays. No fit chain at all: the plan falls
# back to every way and says so (`fit` False), nobody is excluded from the network (REWARD.md §32).
FIT_SMALL_BYTES = 16 * 1024   # up to this size every way is fit
FIT_SECONDS = 20              # a fit leg moves the request in about this time
FIT_MAX_KBIT = 20000
ONLINE_MIN = 2   # relays at least when the connection runs over the internet (owner 12.12. 07:22)
DEFAULT_RELAYS = 3   # owner 14.12.2026 18:19: anonymous from the factory; before 0 (direct)
DEFAULT = {"relays": DEFAULT_RELAYS, "min_mbit": 0.0, "max_mbit": None, "prefer": "fast", "online_min": ONLINE_MIN,
           "chosen": False}   # chosen: the user (app/API) set `relays` at least once; False = factory default 3
MAX_STEPS = 6000
# owner 16.12.2026 13:52 (HARD): «Every device may relay» - every relaying device is drawn, the chip decides only
# the ROUND REWARD (rounds.place_of), never the chain. 22.12.2026 the chain had been limited to verified chips by a task's
# own assumption (gp7, question 2 without the owner's word); owner 25.12.2026 23:59: «it is still missing that all
# relays are recognised and used at random» (task fed9). The ONE hook: True draws verified chips only (then a chain is
# n chips; the honest limit of False is that many keys on one chipless device could fill a chain - the fee is paid
# per hop in any case, and the round reward stays with the chips).
CHIP_RELAYS_ONLY = False
LEVELS = {
    "red": "Direct: peer sees your address",
    "yellow": "Hidden from peer, relay knows both ends",
    "green": "Anonymous (onion-encrypted)",
}


class TooFew(ValueError):
    """Fewer relays reachable than set: the message is the short note, `info` what the app needs to ask (possible, set)."""

    def __init__(self, info):
        super().__init__(info.get("short") or info.get("note") or "No chain of relays to this device")
        self.info = info


def clean(d, old=None) -> dict:
    """Settings from the app, checked: whole number of relays 0..MAX_RELAYS, speeds >= 0 or open, prefer fast|cheap."""
    old = dict(old or {})
    if "relays" in old and "chosen" not in old:   # a config from before 14.12.: it holds a number, so someone set it
        old["chosen"] = True
    c = dict(DEFAULT, **old)
    d = d or {}
    if "relays" in d:
        try:
            c["relays"] = max(0, min(MAX_RELAYS, int(d["relays"])))
            c["chosen"] = True
        except (TypeError, ValueError):
            pass
    if isinstance(d.get("chosen"), bool):   # tests and migration tools only
        c["chosen"] = d["chosen"]
    if "online_min" in d:   # tests and a later setting; the app does not send it
        try:
            c["online_min"] = max(0, min(MAX_RELAYS, int(d["online_min"])))
        except (TypeError, ValueError):
            pass
    for k in ("min_mbit", "max_mbit"):
        if k in d:
            v = d[k]
            try:
                c[k] = None if v is None or v == "" else max(0.0, round(float(v), 2))
            except (TypeError, ValueError):
                pass
    if c["min_mbit"] is None:
        c["min_mbit"] = 0.0
    if c["max_mbit"] is not None and c["max_mbit"] < c["min_mbit"]:
        c["max_mbit"] = c["min_mbit"]
    if d.get("prefer") in ("fast", "cheap"):
        c["prefer"] = d["prefer"]
    return c


def level(relays: int) -> dict:
    """Colour of a connection by its number of relays, the same for everyone: 0 red, 1-2 yellow, 3+ green."""
    color = "red" if relays <= 0 else "yellow" if relays < 3 else "green"
    return {"color": color, "text": LEVELS[color], "relays": relays}


def relay_mbit(edges, nid):
    """Measured speed of a relay: its best link in Mbit/s (both sides measured), None if nothing is measured."""
    v = [m["kbit"] for (a, _), m in edges.items() if a == nid and m.get("kbit")]
    return round(max(v) / 1000, 2) if v else None


def best_mbit(edges) -> dict:
    """relay_mbit for every node in one pass over the edges (task 3812: `candidates` scanned every edge per node)."""
    best = {}
    for (a, _), m in edges.items():
        if m.get("kbit") and m["kbit"] > best.get(a, 0):
            best[a] = m["kbit"]
    return {a: round(v / 1000, 2) for a, v in best.items()}


def speed_ok(mbit, cfg) -> bool:
    lo, hi = float(cfg.get("min_mbit") or 0), cfg.get("max_mbit")
    if mbit is None:   # nothing measured: only without a lower limit
        return lo <= 0
    return mbit >= lo and (hi is None or mbit <= hi)


def chip_place(a, place_of):
    """The verified chip place of a node (its offer names its account; `place_of(account)` is the round reward's
    answer: T:<TPM name>, an attested phone key, a lab place, or None). None = no verified chip known here.
    The account is the offer's own word: the node trusts it only with the account's signature for that node
    (`account_sig`, node.account_proven) and hands this module a map in which an unproven account is None
    (node._route_map), so such a node is no chip relay candidate (task dc24: a chipless node wrote a public chip
    account into its offer and was drawn as a chip relay). A node of 0.116 or older sends no proof and is no candidate
    until it is updated."""
    if place_of is None:
        return None
    acc = (a or {}).get("account")
    if not acc:
        return None
    try:
        p = place_of(acc)
    except Exception:   # noqa: BLE001  (a broken binding never breaks the route)
        return None
    return str(p) if p else None


def candidates(topo, me, dest, cfg, edges=None, place_of=None) -> dict:
    """Devices that may be drawn as relays, id -> {place, mbit, load, price, name}: relay switch on, valid price, speed
    inside the user's filter, never the sender or the destination itself; with CHIP_RELAYS_ONLY (off since 0.127, task
    fed9: every relaying device is drawn, owner 16.12. 13:52 / 25.12. 23:59) only a known verified chip place. Without the
    hook the «place» of a chipless device is its own id (one device = one link of a chain), a verified chip still counts
    once however many keys it runs. Nothing about owners, lines or distance: the draw among them is uniform.
    `cfg["can_pay"]` (node._relay_can_pay, 1.1.2027): a relay pays the next hop forward from its own balance, so one
    that holds too little BYTE is not drawn (BYTE-FjordBC with 0 BYTE left a payment hanging in a chain of three)."""
    edges = edges if edges is not None else route_selection.edges(topo)
    mbit = best_mbit(edges)
    can_pay = cfg.get("can_pay")   # node._relay_can_pay: a relay advances the next hop's price from its own balance
    out = {}
    for nid, a in topo.items():
        if nid in (me, dest) or not route_selection.relays(a):
            continue
        mb = mbit.get(nid)
        if not speed_ok(mb, cfg):
            continue
        place = chip_place(a, place_of)
        if CHIP_RELAYS_ONLY and not place:
            continue
        if can_pay is not None and not can_pay(nid, a):   # holds too little BYTE to pay the next hop forward (1.1.2027)
            continue
        out[nid] = {"place": place or nid, "mbit": mb, "load": int(a.get("load") or 0),
                    "price": int(a.get("price") or 0), "price_max": price_max(a), "name": a.get("name") or nid[:8]}
    return out


def price_max(a) -> int:
    """The most this device charges per byte over any way: its general price or the highest of its way prices
    (route_selection.hop_rate takes the way the route enters over; the cap must hold whichever way that is)."""
    p = max(0, int((a or {}).get("price") or 0))
    wp = (a or {}).get("way_prices")
    if isinstance(wp, dict):
        for v in wp.values():
            if route_selection.rate_ok(v):
                p = max(p, int(v))
    return p


def fee_cap(cand, n, per_bytes=1) -> int:
    """The guaranteed highest fee of a chain of `n` relays drawn among `cand` (candidates): the n highest prices, for
    `per_bytes` bytes (a payment counts pricing.PAY_UNITS), in ledger units. The draw itself stays blind to the price
    (uniform among every eligible device, owner 1.1.2027 18:40/18:44): every chain of n relays fits under this cap, so
    the cap never steers the choice towards cheap relays; it only guards the shown price against offers that changed since.
    Fewer candidates than n: the sum of all of them."""
    prices = sorted((c.get("price_max", c.get("price", 0)) for c in cand.values()), reverse=True)
    return sum(prices[:max(0, int(n))]) * max(1, int(per_bytes))


def rng_default():
    """The chance of every relay draw: the operating system's cryptographic source (1.1.2027, owner 18:44: «really random,
    not predictable»); before, random.Random() (Mersenne Twister, reproducible from its outputs)."""
    return random.SystemRandom()


def need_kbit(bytes_estimate) -> int:
    """Measured speed a leg needs for a request of this size (kbit/s), 0 for a small one (payment, chat line: every way is
    fit, Bluetooth included). 1 MB asks for about 400 kbit/s, 10 MB for about 4 Mbit/s, never above FIT_MAX_KBIT."""
    b = int(bytes_estimate or 0)
    if b <= FIT_SMALL_BYTES:
        return 0
    return int(min(FIT_MAX_KBIT, max(64, b * 8 / FIT_SECONDS / 1000)))


def leg_fit(m, min_kbit) -> bool:
    """Is this measured leg fit for the request? Unmeasured (no kbit) counts as fit: only a measurement excludes."""
    if not min_kbit:
        return True
    kbit = (m or {}).get("kbit")
    return kbit is None or kbit >= min_kbit


def _graph(topo, allowed, edges=None, min_kbit=0):
    """Edges over the allowed kinds and the neighbour lists (b, kind) per node. `edges` = route_selection.edges(topo)
    when the caller built it already (task 3812: options/plan built the map once per number of relays tried).
    `min_kbit` > 0: only legs that measured at least this speed (need_kbit, fitness before chance)."""
    k = {e: m for e, m in (edges if edges is not None else route_selection.edges(topo)).items()
         if m["kind"] in allowed and leg_fit(m, min_kbit)}
    nxt = {}
    for (a, b), m in k.items():
        nxt.setdefault(a, []).append((b, m["kind"]))
    return k, nxt


def carrier_ok(topo, v, kind, prev=None) -> bool:
    """May `v` CARRY the connection between two drawn relays (or before the first, or to the destination)? Its relay
    switch is on, its price is valid and it relays over this way (route_selection.relays), nothing else. A carrier is
    paid like every hop (it forwards the bytes) but is NOT counted for the level: without a verified chip it is no
    anonymity relay (Sybil guard), with one it is a chain stop and never a carrier (`reach`)."""
    return route_selection.relays(topo.get(v), kind, prev)


def reach(topo, nxt, cand, u, target, used, places, steps=None):
    """Breadth-first from `u` over carriers: {v: [carriers before v]} for every eligible relay v (not in `used`, chip
    place not in `places`) and the carriers to `target` (None when it is out of reach; [] = a direct link). Chip
    relays are chain stops: the search never passes through them. Nothing in `used` (sender, destination, chain
    members, earlier carriers) is entered again: every device at most once in a chain."""
    seen = {u} | set(used)
    seen.discard(target)
    q = [(u, [])]
    found, to_target = {}, None
    while q:
        x, path = q.pop(0)
        for v, kind in nxt.get(x, []):
            if steps is not None:
                steps[0] += 1
            if v == target:
                if to_target is None:
                    to_target = path
                continue
            if v in seen:
                continue
            seen.add(v)
            if v in cand:   # a chip relay: a stop of the chain, drawn or not, never a carrier
                if cand[v]["place"] not in places and route_selection.relays(topo.get(v), kind, x):
                    found[v] = path
                continue
            if carrier_ok(topo, v, kind, x):
                q.append((v, path + [v]))
    return found, to_target


def random_path(topo, k, nxt, cand, start, target, length, used, places, rng, steps=None) -> list | None:
    """`length` relays from `start` to `target`, drawn position by position: at every position a uniform draw among the
    eligible devices reachable from the previous hop over carriers (`reach`; a direct neighbour is a reach without
    carriers) that are not yet in the chain (`used` ids, `places` chip places), with backtracking when the path cannot
    be completed; the last relay must reach `target`. Result: [(relay, carriers before it), ..., (target, carriers)],
    None when no such path exists (or MAX_STEPS extensions were tried). With only direct links it is the plain random
    path in the link graph (22.12.2026 17:54)."""
    steps = steps if steps is not None else [0]

    def go(path, used, places):
        if steps[0] > MAX_STEPS:
            return None
        u = path[-1][0] if path else start
        found, to_t = reach(topo, nxt, cand, u, target, used, places, steps)
        if len(path) == length:
            return path + [(target, to_t)] if to_t is not None else None
        opts = sorted(found)
        rng.shuffle(opts)   # uniform among the reachable eligible devices; backtracking only when a branch cannot be completed
        for v in opts:
            c = found[v]
            r = go(path + [(v, c)], used | {v} | set(c), places | {cand[v]["place"]})
            if r:
                return r
        return None

    return go([], set(used) | {start}, set(places))


def flatten(seq) -> list:
    """[(node, carriers before it), ...] -> the hops of the route (carriers and relays in travel order, destination last)."""
    out = []
    for node, c in seq:
        out.extend(c)
        out.append(node)
    return out


def repair(topo, k, nxt, cand, me, dest, keep, rng) -> list | None:
    """A chain from before (relays only) for the same destination: kept while every relay is still eligible and still
    reachable from the one before it (over carriers, drawn afresh each time); every broken stretch is filled by a fresh
    random draw for EXACTLY those positions (the kept relays before and after stay). Result like `random_path`
    ([(relay, carriers), ..., (dest, carriers)]), None when a stretch cannot be filled (the caller draws a whole new chain)."""
    n = len(keep)
    if len(set(keep)) != n:
        return None
    ok = [h in cand for h in keep]
    if len({cand[h]["place"] for h in keep if h in cand}) != sum(ok):
        return None
    seq, used, places = [], {me, dest} | {h for h in keep if h in cand}, set()
    prev, i, steps = me, 0, [0]
    if ok[-1] and reach(topo, nxt, cand, keep[-1], dest, used, set(), steps)[1] is None:
        ok[-1] = False   # the last relay lost its way to the destination: that position is redrawn
    while i < n:
        if ok[i]:
            h = keep[i]
            found, _ = reach(topo, nxt, cand, prev, None, used - {h}, places, steps)
            if h in found:
                c = found[h]
                seq.append((h, c))
                used |= set(c)
                places.add(cand[h]["place"])
                prev, i = h, i + 1
                continue
            ok[i] = False   # the way from its predecessor is gone: this position is redrawn
        j = i
        while j < n and not ok[j]:
            j += 1
        target = keep[j] if j < n else dest
        seg = random_path(topo, k, nxt, cand, prev, target, j - i, used - {target}, places, rng, steps)
        if seg is None:
            return None
        for node, c in seg[:-1]:
            seq.append((node, c))
            used |= {node} | set(c)
            places.add(cand[node]["place"])
        node, c = seg[-1]
        seq.append((node, c))
        used |= set(c)
        if j < n:
            places.add(cand[node]["place"])
            prev, i = node, j + 1
        else:
            return seq
    found, to_t = reach(topo, nxt, cand, prev, dest, used, places, steps)
    if to_t is None:
        return None
    seq.append((dest, to_t))
    return seq


def possible(topo, me, dest, cfg, allowed=route_selection.KINDS, rng=None, place_of=None, edges=None):
    """How many relays ARE possible to dest right now, below the chosen number (owner 14.12. 18:19: never a silent
    block, the app offers «Continue with X»). The largest m < relays with a chain, 0 when only a direct way exists, None
    when nothing reaches dest at all. Returns {"relays": m, "level": level(m), "hops": [...]} or None."""
    o = options(topo, me, dest, cfg, allowed, rng, place_of, edges)
    return o[0] if o else None


def options(topo, me, dest, cfg, allowed=route_selection.KINDS, rng=None, place_of=None, edges=None) -> list:
    """EVERY number of relays below the setting that has a chain right now, best first (owner 14.12. 18:19 «super
    simple and clear»: the app shows each as its own choice, e.g. «2 relays», «1 relay», «direct», then «Wait»).
    Each entry {"relays": m, "level": level(m), "hops": [...]}; 0 = the direct way. When nothing below the setting
    reaches dest, the smallest number ABOVE it that does (the only way runs over more relays than set, real 21.12.2026).
    Empty when nothing reaches dest with eligible relays."""
    n = int(cfg.get("relays", 0))
    k = edges if edges is not None else route_selection.edges(topo)   # once for every number of relays tried (task 3812)
    out = []
    for m in range(n - 1, 0, -1):
        p = plan(topo, me, dest, dict(cfg, relays=m), allowed, rng, _fallback=False, place_of=place_of, edges=k)
        if p["hops"]:
            out.append({"relays": m, "level": p["level"], "hops": p["hops"]})
    if (me, dest) in k and k[(me, dest)]["kind"] in allowed:
        out.append({"relays": 0, "level": level(0), "hops": [dest]})
    if not out:
        for m in range(n + 1, MAX_RELAYS + 1):
            p = plan(topo, me, dest, dict(cfg, relays=m), allowed, rng, _fallback=False, place_of=place_of, edges=k)
            if p["hops"]:
                out.append({"relays": m, "level": p["level"], "hops": p["hops"]})
                break
    return out


def too_few(res, topo, me, dest, cfg, allowed, rng, place_of, edges=None):
    """Marks a failed plan: `fallback` "too_few", `options` = every reachable number of relays (best first), `possible` =
    the best of them, a short note for the app."""
    n = int(cfg.get("relays", 0))
    res["fallback"] = "too_few"
    opts = options(topo, me, dest, cfg, allowed, rng, place_of, edges)
    res["options"] = opts
    alt = opts[0] if opts else None
    res["possible"] = alt
    if alt is None:
        res["short"] = "No route to this device right now."
    elif alt["relays"] == 0:
        res["short"] = f"No relay available, you set {n}."   # the app's wording since 14.12. 10:49
    elif alt["relays"] > n:   # the only way runs over MORE devices than set: say so, not «2 of 1»
        res["short"] = f"Reachable only over {alt['relays']} relays right now."
    else:
        res["short"] = f"Only {alt['relays']} of {n} relays reachable right now."
    k = res.get("eligible")
    if k is not None and k < n:   # not the moment but the network: fewer relaying devices than relays set
        if CHIP_RELAYS_ONLY:
            res["why"] = (f"Only {k} device{'s' if k != 1 else ''} with a verified chip can relay for you in this network "
                          f"right now; every relay needs its own chip.")   # no date or task in a sentence for the user (owner 24.12.2026 13:59)
        else:
            res["why"] = (f"Only {k} other device{'s' if k != 1 else ''} relay{'s' if k == 1 else ''} for others in this network "
                          f"right now; every relay is one device.")
    return res


def broke_text(res) -> str:
    """The sentence for relays left out for money (plan `broke`), empty when none were."""
    b = int(res.get("broke") or 0)
    if not b:
        return ""
    return (f" {b} more device{'s' if b != 1 else ''} would relay but hold{'s' if b == 1 else ''} too little BYTE to pay "
            f"the next hop forward.")


def plan(topo, me, dest, cfg, allowed=route_selection.KINDS, rng=None, _fallback=True, place_of=None, keep=None,
         edges=None) -> dict:
    """Route with exactly cfg["relays"] relays to dest: eligible devices (`candidates`), drawn at random as a path in the
    link graph (`random_path`). `keep` = the relays of the chain this connection used before: reused while they are all
    still there, broken positions redrawn (`repair`), a whole new chain only when that fails.
    Result: {hops (relays + dest) or None, relays, level, eligible (devices that may be drawn), fallback, note, chain,
    kept (True when the chain from before goes on)}; without a chain and with _fallback: `possible` and `options` (what
    IS reachable, see `options`) and a short note (`short`). `edges` = route_selection.edges(topo) from a caller that
    plans more than once on the same map (task 3812); built once here otherwise."""
    rng = rng or rng_default()
    n = int(cfg.get("relays", 0))
    edges = edges if edges is not None else route_selection.edges(topo)
    min_kbit = int(cfg.get("min_kbit") or 0)   # fitness of the legs for this request's size (need_kbit), 0 = every leg
    k, nxt = _graph(topo, allowed, edges, min_kbit)
    cand = candidates(topo, me, dest, cfg, k, place_of)
    res = {"hops": None, "relays": n, "eligible": len(cand), "fallback": None, "note": None, "kept": False}
    if cfg.get("can_pay") is not None:   # relays that would be drawn but cannot pay the next hop forward (said in the note)
        res["broke"] = len(candidates(topo, me, dest, dict(cfg, can_pay=None), k, place_of)) - len(cand)
    if n == 0:
        if (me, dest) in k:
            res.update(hops=[dest], level=level(0))
        else:   # no direct way (NAT, out of range): the caller takes the shortest route and shows yellow
            res.update(fallback="no_direct", note="No direct connection possible here (NAT or out of range): "
                                                  "the connection runs over a relay.")
        return res
    if len(cand) < n:
        res["note"] = (f"Only {len(cand)} relay{'s' if len(cand) != 1 else ''} match{'es' if len(cand) == 1 else ''} your filter, "
                       f"{n} needed. Lower the number of relays or widen the speed filter." + broke_text(res))
        return too_few(res, topo, me, dest, cfg, allowed, rng, place_of, edges) if _fallback else res
    found = None
    if keep and len(keep) == n and dest not in keep and me not in keep:
        found = repair(topo, k, nxt, cand, me, dest, list(keep), rng)
        res["kept"] = bool(found)   # the chain goes on, repaired positions included
    if not found:
        found = random_path(topo, k, nxt, cand, me, dest, n, {dest}, set(), rng)
    res["fit"] = True
    if not found and min_kbit:   # no chain over fit legs: every way, slowly, and say so (nobody is excluded, §32)
        k, nxt = _graph(topo, allowed, edges)
        found = random_path(topo, k, nxt, cand, me, dest, n, {dest}, set(), rng)
        if found:
            res["fit"] = False
            res["note"] = "No fast enough way for this size right now: it runs over slower devices."
    if not found:
        res["note"] = (f"No chain of {n} relays reaches the destination over the allowed ways right now "
                       f"({len(cand)} relay{'s' if len(cand) != 1 else ''} match)." + broke_text(res))
        return too_few(res, topo, me, dest, cfg, allowed, rng, place_of, edges) if _fallback else res
    relays = [x[0] for x in found[:-1]]
    hops = flatten(found)
    res.update(hops=hops, level=level(n), chain_ids=relays, carriers=len(hops) - n - 1,
               chain=[{"id": h, "name": cand[h]["name"], "mbit": cand[h]["mbit"], "load": cand[h]["load"]} for h in relays])
    return res


def preview(topo, me, cfg, measured=None, place_of=None) -> dict:
    """What the slider shows: per number of relays the level, the extra delay per relay (from the measured links, plus
    what was really measured per level) and the fee per relay. `eligible` = devices that may be drawn right now (relay
    on, verified chip, inside the filter), `eligible_all` the same without the speed filter. `owners` is null since
    22.12.2026 (no owner information, kept as a key so older apps show nothing)."""
    k = route_selection.edges(topo)
    cand = candidates(topo, me, None, cfg, k, place_of)
    rtts = sorted(m["rtt_ms"] for m in k.values() if m.get("rtt_ms"))
    per_relay_ms = round(2 * rtts[len(rtts) // 2]) if rtts else 40
    prices = sorted(c["price"] for c in cand.values())
    rate = prices[len(prices) // 2] if prices else pricing.RATE_BASE   # 1:1 in the units of this network (task 44bc)
    measured = measured or {}
    every = candidates(topo, me, None, {"min_mbit": 0}, k, place_of)   # all relays, for the filter count in the app
    steps = []
    for n in range(0, MAX_RELAYS + 1):
        m = measured.get(n) or []
        steps.append({"relays": n, "level": level(n), "extra_ms": n * per_relay_ms, "fee_rate": n * rate,
                      "measured_ms": round(sorted(m)[len(m) // 2]) if m else None, "measured_n": len(m)})
    return {"eligible": len(cand), "owners": None, "per_relay_ms": per_relay_ms, "relay_rate": rate,
            "steps": steps, "max": MAX_RELAYS, "eligible_all": len(every),
            "speeds": sorted(c["mbit"] for c in every.values() if c["mbit"])}
