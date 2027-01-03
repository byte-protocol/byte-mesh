"""Ranking protection for BYTE Search: turns signed receipts into a popularity score that is hard to fake.

Pure functions, no network, no clock (callers pass days). Main signal = NET FLOW per node and file: copies a node
delivered (each weighted by the trust of the receiver) minus the one copy it received itself, only exact identical files
count as copies. Popularity = sum over nodes of trust(node) x log2(1 + positive net): chains and rings give net ~0
everywhere, one hub that feeds many gets only log credit, real spreading (many nodes that pass it on to several) adds up.
The trust walk (EigenTrust from old seed nodes) is only the WEIGHT of the nodes against stars of fresh fakes.

A receipt is a dict {"file", "sender", "receiver", "day", "dwell", "group"}:
  dwell  0..1  share of the file really fetched / watched (a click alone is ~0, a complete fetch is 1)
  group  coarse, salted network token of the receiver (not an IP, not stable across nodes) for diversity.

Protections (each one is switchable, see Guard, so the simulation can show what every one brings):
  netflow    popularity = sum of trust(sender) x log2(1 + (weighted copies out - 1 if it received the file itself))
  trust      receiver weight from personalised PageRank (EigenTrust style) over REAL relay work, started from old seed
             nodes; free wallets / sybils that only deal with each other get ~0 weight
  once       one receiver counts at most once per file (repeat downloads add nothing)
  dwell      weight multiplied by completed share, a clicked-away fetch counts nothing
  diversity  receivers of one network group count with the square root of their sum
  burst      the weight a file may gain per day is capped relative to what it already has (no overnight rocket)
  decay      half-life, old fetches fade, a dead file leaves the top
  cluster    perceptual-hash clustering: variants and re-publications add up on the FIRST publisher's file
"""
import math

HALF_LIFE_DAYS = 14.0
BURST_FACTOR = 2.0          # a file may gain at most this times its current weight per day ...
BURST_FLOOR = 3.0           # ... but at least this much (so a new honest file can start)
HAMMING_MAX = 0             # 0 = only IDENTICAL hashes are one content (owner 10.12.: similarity detection comes later, no false alarms)
TRUST_DAMPING = 0.5         # 1-damping of the walk returns to the seed nodes: trust stays near old honest nodes
TRUST_REF = 0.5             # a node at this share of the median trust of well-trusted nodes counts fully

WEAK_BELOW, WEAK_CAP = 0.25, 0.5   # netflow: receivers weaker than this are one crowd, it counts at most this much per sender

ALL = ("netflow", "trust", "once", "dwell", "diversity", "burst", "decay", "cluster")


def hamming(a, b):
    return bin(a ^ b).count("1")


def cluster_files(files, hamming_max=HAMMING_MAX):
    """files: {file_id: (phash, publish_day)}. Returns {file_id: canonical_file_id}: the earliest publication in the
    cluster (ties: smaller id). Single-link by hash distance, so a chain of slightly changed copies stays one cluster."""
    ids = sorted(files, key=lambda f: (files[f][1], f))
    canon = {}
    heads = []                       # canonical ids in order of publication
    for f in ids:
        h = files[f][0]
        hit = None
        for c in heads:
            if hamming(h, files[c][0]) <= hamming_max:
                hit = c
                break
        if hit is None:
            heads.append(f)
            hit = f
        canon[f] = hit
    return canon


def trust(edges, seeds, damping=TRUST_DAMPING, rounds=30):
    """Personalised PageRank: edges {(a, b): weight} = a served b with a signed, paid-for-in-bandwidth receipt.
    Walk goes from the one who gave to the one who received AND back (both took part), restarts at the seeds.
    Returns {node: trust}, max 1. Nodes not connected to the seeds through real work get 0."""
    out = {}
    for (a, b), w in edges.items():
        if a == b or w <= 0:
            continue
        out.setdefault(a, {})[b] = out.get(a, {}).get(b, 0) + w
        out.setdefault(b, {})[a] = out.get(b, {}).get(a, 0) + w
    seeds = list(seeds)
    if not seeds:
        return {}
    p0 = {s: 1.0 / len(seeds) for s in seeds}
    p = dict(p0)
    for _ in range(rounds):
        nxt = {s: (1 - damping) * v for s, v in p0.items()}
        for a, v in p.items():
            nb = out.get(a)
            if not nb:
                nxt[a] = nxt.get(a, 0) + damping * v
                continue
            tot = sum(nb.values())
            for b, w in nb.items():
                nxt[b] = nxt.get(b, 0) + damping * v * w / tot
        p = nxt
    top = max(p.values(), default=0) or 1
    return {n: v / top for n, v in p.items()}


def receiver_weights(t, seeds, edges, ref=TRUST_REF):
    """Trust -> weight 0..1. Scale = median trust of the nodes the seed nodes really served or were served by (their
    direct counterparts are real); NOT the median of all nodes, a flood of fake nodes would drag that down and make
    every fake count fully. A node at `ref` times that median counts fully."""
    seeds = set(seeds)
    nb = sorted(t.get(b if a in seeds else a, 0.0) for (a, b) in edges if (a in seeds) != (b in seeds))
    nb = [v for v in nb if v > 0]
    if not nb:
        return {}
    med = nb[len(nb) // 2]
    return {n: min(1.0, v / (ref * med)) for n, v in t.items()}


class Guard:
    def __init__(self, on=ALL):
        self.on = set(on)

    def scores(self, receipts, files, weights, today):
        """receipts: list as above; files: {file_id: (phash, publish_day)}; weights {node: 0..1} (missing = 0 when
        'trust' is on, else 1). Returns {canonical_file_id: score}, score = log2(1 + weight sum)."""
        on = self.on
        canon = cluster_files(files) if "cluster" in on else {f: f for f in files}
        seen = set()
        per = {}                                     # canonical -> day -> group -> weight
        for r in sorted(receipts, key=lambda r: r["day"]):
            f = canon.get(r["file"])
            if f is None or r["sender"] == r["receiver"]:
                continue
            if "once" in on:
                k = (f, r["receiver"])
                if k in seen:
                    continue
                seen.add(k)
            w = weights.get(r["receiver"], 0.0) if "trust" in on else 1.0
            if "dwell" in on:
                w *= r.get("dwell", 0.0)
            if w <= 0:
                continue
            g = r.get("group", r["receiver"]) if "diversity" in on else r["receiver"]
            d = per.setdefault(f, {}).setdefault(r["day"], {})
            d[g] = d.get(g, 0.0) + w
        if "netflow" in on:
            return self._netflow(receipts, canon, weights, today)
        out = {}
        for f, days in per.items():
            total = 0.0
            for day in sorted(days):
                if "diversity" in on:
                    gain = sum(math.sqrt(v) for v in days[day].values())
                else:
                    gain = sum(days[day].values())
                if "burst" in on:
                    gain = min(gain, max(BURST_FLOOR, BURST_FACTOR * total))
                if "decay" in on:
                    gain *= 0.5 ** (max(0, today - day) / HALF_LIFE_DAYS)
                else:
                    pass
                total += gain
            out[f] = math.log2(1 + total)
        return out

    def _netflow(self, receipts, canon, weights, today):
        on = self.on
        seen, out_w, weak, got = set(), {}, {}, {}
        for r in sorted(receipts, key=lambda r: r["day"]):
            f = canon.get(r["file"])
            if f is None or r["sender"] == r["receiver"]:
                continue
            if "once" in on:
                if (f, r["receiver"]) in seen:
                    continue
                seen.add((f, r["receiver"]))
            w = weights.get(r["receiver"], 0.0) if "trust" in on else 1.0
            if "dwell" in on:
                w *= r.get("dwell", 0.0)
            if "decay" in on:
                w *= 0.5 ** (max(0, today - r["day"]) / HALF_LIFE_DAYS)
            got.setdefault(f, set()).add(r["receiver"])
            if w <= 0:
                continue
            tgt = weak if ("trust" in on and w < WEAK_BELOW) else out_w
            d = tgt.setdefault(f, {})
            d[r["sender"]] = d.get(r["sender"], 0.0) + w
        out = {}
        for f in set(out_w) | set(weak):
            o = dict(out_w.get(f, {}))
            for sd, w in weak.get(f, {}).items():
                o[sd] = o.get(sd, 0.0) + min(w, WEAK_CAP)
            total = 0.0
            for n, v in o.items():
                net = v - (1.0 if n in got.get(f, ()) else 0.0)
                if net > 0:
                    total += (weights.get(n, 0.0) if "trust" in on else 1.0) * math.log2(1 + net)
            if total > 0:
                out[f] = math.log2(1 + total)
        return out
