"""Route selection by the sender.

- Anonymity is always on: every request and every payment travels as an onion, each relay opens only its own
  layer. "Sender and destination separated" additionally means: at least one relay before the destination, so no
  single node knows both (shown for each route).
- Three profiles: "Cheapest" (default), "Fast" (large amounts of data), "Offline" (no internet as a transport).
- Price (mesh/pricing.py, owner 12.12. 10:57): every relay asks its wage in percent of what it relays (100 = 1:1), or nothing (free).
  Each relay on a route adds at least 1:1, so the cheapest route is also the one over few, nearby relays; at equal
  price the route with fewer hops wins, then the faster one (cheap relays nearby first, owner 11.12. 21:34).
- Node setting `internet_transport` (default on): off removes the kind "internet" for every profile and area.
- Independent of the profile: one checkbox per transport kind (internet, satellite, phone/mobile, Bluetooth,
  Wi-Fi / Wi-Fi Direct). Route selection follows them strictly; a route with a disallowed leg is never considered.
- Fairness: a small share (FAIR_SHARE) of the choices deliberately goes through new or little-used relays, but only
  within price and time limits and only over allowed transports. No obligation, no guarantee.

The topology comes from the signed offers (link state): an edge counts only if both sides report it.
"""
import json
import hashlib
import random

from . import pricing
from .pricing import per_byte, rate_ok

KINDS = ("internet", "satellite", "call", "cellular", "bluetooth", "wifi", "radio", "cable", "nearby")
KIND_TITLES = {"internet": "Internet", "satellite": "Satellite", "call": "Phone call (voice line, no internet)",
               "cellular": "Phone/mobile",
               "bluetooth": "Bluetooth", "wifi": "Wi-Fi / Wi-Fi Direct", "radio": "Radio (LoRa, amateur radio)",
               "cable": "Cable (Ethernet, powerline, USB stick)", "nearby": "Close range (NFC, QR, ultrasound)"}
# Routes per checkbox, parameters and drivers (real/simulated): byte-routes/routes/catalog.py
PROFILES = {
    "cheapest": "Cheapest",
    "fast": "Fast",
    "offline": "Offline",
}
FAIR_SHARE = 0.07
FAIR_PRICE_FACTOR = 1.25   # a fairness route may cost at most 25 % more than the best one
FAIR_TIME_FACTOR = 2.0     # and take at most twice as long
MAX_HOPS = 5
MAX_ROUTES = 200          # candidates per destination; a dense (or forged) map cannot make the search explode
MAX_STEPS = 20000         # path extensions per search
# DoS bounds of the map the route choice reads (security audit 6373 E4, task 3812). Not caps for honest users: an offer
# names one link per open connection, and the busiest honest nodes today (the PC hotspot, the VPS dial-in point) carry
# a dozen; a dial-in point that every device of a town dials would carry a few hundred, and at ~120 bytes a link 256 of
# them are still a 30 kB offer under node.OFFER_MAX_BYTES (64 kB). 1000 links (the bound up to 0.130) was only ever
# reached by a forged offer. An offer above the bound confirms and receives no edge here (node.offer_shape_ok drops
# such an offer at the door once it reads the same number). TOPO_MAX_BYTES bounds the live map in bytes next to
# node.TOPO_MAX (20,000 offers): 20,000 honest offers of 2-3 kB fit, 20,000 forged offers of 64 kB (1.3 GB) do not.
OFFER_LINKS_MAX = 256
TOPO_MAX_BYTES = 64 * 1024 * 1024


def price_ok(offer) -> bool:
    """A relay rate must be a whole number, 0 (free) or more (pricing.rate_ok; 1-99 = a wage below 1:1, owner 12.12.
    10:57): a negative price would pull every route through that node."""
    return rate_ok((offer or {}).get("price", 0))


def relays(offer, kind=None, prev=None) -> bool:
    """May this node be a relay (not the destination) on a route? Valid price and its "Relay" switch not off
    (`relay_paused` in the offer): a paused relay would only answer "not relaying" and the sender would fail.
    `kind` = link kind the route enters it over; an offer with `relay_kinds` relays only for those (docs/RELAY-WAYS.md).
    `prev` = the node the route comes from; an offer with `relay_from` (0.190) relays only for the neighbours listed
    there. The kinds are coarse: «wifi» stands for the ways Wi-Fi, cable and hotspot, and a relay whose owner chose
    only one of them was planned over every Wi-Fi link and answered «does not relay over this way» (release watch
    run 26: phone D, internet switched off, refused the PC's payment twice at 14:59 and 15:00 on 1.1.2027)."""
    o = offer or {}
    rk, rf = o.get("relay_kinds"), o.get("relay_from")
    return (price_ok(offer) and not o.get("relay_paused") and (kind is None or rk is None or kind in rk)
            and (prev is None or not isinstance(rf, list) or prev in rf))


def hop_rate(topo: dict, prev: str, h: str) -> int:
    """Rate of relay h for a route that enters it from prev: its price for the way of that link (offer `way_prices`,
    the way as h itself names its link to prev), else its general `price` (mesh/pricing.py, price per way)."""
    offer = topo.get(h) or {}
    wp = offer.get("way_prices")
    if isinstance(wp, dict) and wp:
        way = next((l.get("way") for l in offer.get("links", []) if l.get("to") == prev), None)
        r = wp.get(way)
        if rate_ok(r):
            return r
    return max(0, int(offer.get("price", 0)))


def relay_rates(topo: dict, start: str, hops: list) -> list:
    """Rate of every relay on the route (the hops without the destination), each by the way it is entered over."""
    path = [start] + list(hops)
    return [hop_rate(topo, path[i], path[i + 1]) for i in range(len(hops) - 1)]


def allowed_kinds(profile: str, checks: dict | None, internet_transport: bool = True) -> tuple:
    """Checkboxes (default: all on) are strict; the "Offline" profile additionally removes the internet.
    internet_transport=False (the node setting "Internet as a transport", owner 11.12.) removes it hard, whatever the
    profile and the checkboxes say: no route ever runs over an edge of kind "internet"."""
    h = {a: True for a in KINDS}
    h.update({a: bool(v) for a, v in (checks or {}).items() if a in h})
    if profile == "offline" or not internet_transport:
        h["internet"] = False
    return tuple(a for a in KINDS if h[a])


def _merge(l: dict, back: dict | None) -> dict | None:
    """One edge a -> b from a's link `l` and b's first link back to a (None = unconfirmed, no edge)."""
    if back is None:
        return None
    kind = l.get("kind")
    if back.get("kind") != kind:
        if {kind, back.get("kind")} != {"internet", "wifi"}:
            return None
        kind = "internet"   # one side dialed over the internet, the other (an older node, 0.87) still says "wifi",
                            # the kind of its TCP listener: the bytes travel over the internet, the link counts (ccd0)
    kbits = [x for x in (l.get("kbit"), back.get("kbit")) if x]
    rtts = [x for x in (l.get("rtt_ms"), back.get("rtt_ms")) if x]
    return {"kind": kind, "kbit": min(kbits) if kbits else None, "rtt_ms": max(rtts) if rtts else None}


def _links(offer) -> list:
    """The links of an offer the route choice reads: none for an offer above OFFER_LINKS_MAX (a forged hub, task 3812)."""
    links = (offer or {}).get("links") or []
    return links if len(links) <= OFFER_LINKS_MAX else []


def edges(topo: dict) -> dict:
    """topo[id] = offer with links [{to, kind, kbit, rtt_ms}]. Result: (a, b) -> {kind, kbit, rtt_ms}; an edge counts
    only if both sides report it. Linear in the links of the map: the back links are indexed once (security audit 6373
    E4, task 3812: before, every link scanned the whole link list of its peer, quadratic, and callers rebuilt it per
    candidate). Same result as before: a's LAST link to b that is confirmed wins, b's FIRST link back confirms."""
    first = {}
    for a, offer in topo.items():
        for l in _links(offer):
            first.setdefault((a, l["to"]), l)
    k = {}
    for a, offer in topo.items():
        for l in _links(offer):
            b = l["to"]
            m = _merge(l, first.get((b, a)))
            if m is not None:
                k[(a, b)] = m
    return k


def edge(topo: dict, a: str, b: str) -> dict | None:
    """The one edge a -> b (as `edges(topo)[(a, b)]`, None if unconfirmed) without building the whole map: cost = the
    links of a and b only, so `evaluate` no longer rebuilds the map per candidate (task 3812)."""
    back = next((x for x in _links(topo.get(b)) if x["to"] == a), None)
    m = None
    for l in _links(topo.get(a)):
        if l["to"] == b:
            m = _merge(l, back) or m
    return m


def map_bytes(topo: dict) -> int:
    """Size of a map in bytes as compact JSON (the bound TOPO_MAX_BYTES is measured in this; the node keeps the sum
    incrementally per offer)."""
    return sum(len(json.dumps(a, separators=(",", ":"))) for a in topo.values())


def routes(topo: dict, start: str, dest: str, allowed=KINDS, k: dict | None = None) -> list:
    """All loop-free routes start -> dest (list of hops without start), only over allowed kinds. Relays with an
    invalid (negative, non-integer, between free and 1:1) price or a paused "Relay" switch are skipped; at most MAX_ROUTES routes, shortest first.
    `k` = edges(topo) built once by a caller that plans several routes on the same map (task 3812)."""
    nxt = {}
    for (a, b), m in (k if k is not None else edges(topo)).items():
        if m["kind"] in allowed:
            nxt.setdefault(a, []).append((b, m["kind"]))
    found, level, steps = [], [(start, [])], 0
    while level and len(found) < MAX_ROUTES and steps < MAX_STEPS:     # breadth first: short routes are never cut off
        nxt_level = []
        for u, path in level:
            for v, kind in nxt.get(u, []):
                steps += 1
                if v == start or v in path:
                    continue
                if v == dest:
                    found.append(path + [v])
                elif len(path) + 1 < MAX_HOPS and relays(topo.get(v), kind, u) and steps < MAX_STEPS:
                    nxt_level.append((v, path + [v]))
                if len(found) >= MAX_ROUTES:
                    return found
        level = nxt_level
    return found


def evaluate(topo: dict, start: str, hops: list, dest_price: int, bytes_estimate: int, k: dict | None = None) -> dict:
    """Rate of the route (relays + destination, hundredths of a BYTE per byte; price_per_byte = the same in BYTE),
    bottleneck bandwidth, estimated duration and cost in BYTE for bytes_estimate. `k` = edges(topo) when the caller
    has it; without it only the legs of this route are looked up (`edge`), never the whole map (task 3812: up to 200
    candidates each rebuilt the quadratic map)."""
    price = max(0, int(dest_price)) + sum(relay_rates(topo, start, hops))
    path = [start] + hops
    legs = [k[(path[i], path[i + 1])] if k is not None else edge(topo, path[i], path[i + 1]) for i in range(len(hops))]
    if any(t is None for t in legs):
        raise KeyError("route over an unconfirmed link")   # as edges(topo)[...] raised before
    kbit = min((t["kbit"] or 1000) for t in legs)
    rtt = sum((t["rtt_ms"] or 50) for t in legs)
    # Every hop receives a frame completely before passing it on: transfer times add up
    transfer_ms = sum(bytes_estimate * 8 / max(t["kbit"] or 1000, 1) for t in legs)
    return {"hops": hops, "names": [topo[h].get("name", h[:8]) for h in hops],
            "kinds": [t["kind"] for t in legs], "rate": price, "price_per_byte": per_byte(price), "bottleneck_kbit": kbit,
            "duration_ms": round(rtt * 2 + transfer_ms), "cost": round(price * bytes_estimate / pricing.RATE_BASE, 2),
            "separate": len(hops) >= 2}


# ---------- the lot decides WHO MAY FORWARD (owner 26.12.2026 17:56-17:59, task b4d1, docs/REWARD.md §32) ----------
# The sender names a speed class as a WISH (text, browse, video), never a rule of the network; the lot draws the route among
# the routes that reach it; with none that does, among ALL routes (a village with only Bluetooth or ESP32 links still gets a
# route, like a slow telephone call at its price). Nobody is excluded from the network: a slow relay is simply not drawn for a
# path that asks for more than its links measured. Every relay keeps its own price (pricing.py): the price decides which
# routes are in the draw (within FAIR_PRICE_FACTOR of the cheapest of the class), the lot decides which of them is used, so the
# sender can not pick the relays of its own devices. The class comes from the links' reported rate (both ends must
# agree, `edges`: the slower report counts); measuring it from receipted throughput is the next step (§32).
SPEED_CLASSES = {"text": 0, "browse": 256, "video": 2000}   # min kbit/s of the slowest leg (delay joins with the measured class, §32)
CLASS_ORDER = ("text", "browse", "video")


def route_class(route: dict) -> str:
    """The best class a candidate route (an `evaluate` result) reaches: its slowest leg and its summed delay decide."""
    kbit = route.get("bottleneck_kbit") or 0
    best = "text"
    for c in CLASS_ORDER:
        if kbit >= SPEED_CLASSES[c]:
            best = c
    return best


def draw_route(candidates: list, seed: bytes, key: str, min_class: str = "text") -> dict:
    """The lot picks the route: {chosen, pool, fallback}. `seed` = the round's public seed (lottery.Beacon.seed), `key` = what
    the sender can not choose freely (the id of the first receipt of the path, so every try costs a signed payment).
    Deterministic: the same candidates, seed and key give the same route for everyone who checks it."""
    if not candidates:
        return {"chosen": None, "pool": [], "fallback": False}
    want = CLASS_ORDER.index(min_class) if min_class in CLASS_ORDER else 0
    fit = [c for c in candidates if CLASS_ORDER.index(route_class(c)) >= want]
    fallback = not fit
    pool = fit or list(candidates)
    best = min(c["rate"] for c in pool)
    pool = [c for c in pool if c["rate"] <= max(best * FAIR_PRICE_FACTOR, best + 1)]
    pool.sort(key=lambda c: (c["rate"], c["hops"]))
    h = int.from_bytes(hashlib.sha256(b"BYTE-route-draw" + seed + key.encode()).digest(), "big")
    return {"chosen": pool[h % len(pool)], "pool": pool, "fallback": fallback}


def choose(candidates: list, profile="cheapest", usage=None, rng=None, lot=None) -> dict:
    """candidates = results of evaluate(), already filtered by allowed kinds.
    lot = (seed, key, min_class): the lot draws the route (draw_route) instead of the sender ranking it; the ranked list stays
    for display. Returns {chosen, list, fair, note}."""
    rng = rng or random.SystemRandom()   # unpredictable, like every relay draw (1.1.2027)
    usage = usage or {}
    ranked = list(candidates)
    if not ranked:
        return {"chosen": None, "list": [], "fair": False,
                "note": "No route over the allowed transports."}

    def sort_key(c):
        if profile == "fast":
            return (c["duration_ms"], c["rate"], len(c["hops"]))
        if profile == "offline":
            # Offline: never internet; a longer route and a somewhat higher price are fine if no single node
            # knows both sender and destination. Separated routes first, then the cheaper one.
            return (not c["separate"], c["rate"], len(c["hops"]), c["duration_ms"])
        # Cheapest: lowest price; at equal price the one with separated sender/destination, then the nearer one
        # (fewer hops), then the faster one
        return (c["rate"], not c["separate"], len(c["hops"]), c["duration_ms"])

    ranked.sort(key=sort_key)
    best = ranked[0]
    if lot is not None:
        d = draw_route(ranked, lot[0], lot[1], lot[2] if len(lot) > 2 else "text")
        return {"chosen": d["chosen"], "list": ranked, "fair": False, "note": "fallback: no route of that class" if d["fallback"] else None,
                "lot": True}
    fair = False
    relays = lambda c: c["hops"][:-1]   # noqa: E731
    if rng.random() < FAIR_SHARE and len(ranked) > 1:
        def least_used(c):
            return min((usage.get(w, 0) for w in relays(c)), default=None)
        within_limits = [c for c in ranked[1:]
                         if c["rate"] <= max(best["rate"] * FAIR_PRICE_FACTOR, best["rate"] + 1)
                         and c["duration_ms"] <= best["duration_ms"] * FAIR_TIME_FACTOR and relays(c)]
        best_used = least_used(best)
        newcomers = [c for c in within_limits if best_used is None or least_used(c) < best_used]
        if newcomers:
            best = rng.choice(newcomers)
            fair = True
    return {"chosen": best, "list": ranked, "fair": fair, "note": None}
