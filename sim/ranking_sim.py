"""Simulation of BYTE Search ranking under attack. Offline, deterministic (seeded), only local data.

python sim/ranking_sim.py           # table: every attack alone and all together, naive vs protected, ablations
python sim/ranking_sim.py --json    # same as JSON

World: 400 honest nodes (15 old seed nodes), 80 organic files of different quality q (ground truth), honest nodes fetch
files with a probability that grows with q and watch the share q (good content is watched, bad is clicked away).
Honest nodes also relay for each other (that is the real work that creates trust edges).
Metric: P@10 = share of the 10 best-ranked files that are among the 15 best organic files; spam_top10 = spam files in the
top 10; best_spam = rank of the best spam file (1 = top).
"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import rank_guard as rg  # noqa: E402

DAYS = 40
TODAY = DAYS
N_HONEST, N_SEED, N_FILES, GOOD = 400, 15, 80, 15


class World:
    def __init__(self, seed=7):
        self.r = random.Random(seed)
        r = self.r
        self.receipts, self.files, self.edges = [], {}, {}
        self.quality, self.spam = {}, set()
        self.honest = ["h%d" % i for i in range(N_HONEST)]
        self.seeds = self.honest[:N_SEED]
        self.group = {h: "g%d" % r.randrange(150) for h in self.honest}
        for h in self.honest:                       # real relay work between honest nodes -> trust edges
            for o in r.sample(self.honest, 8):
                self._edge(h, o, r.randint(1, 5))
        for i in range(N_FILES):
            q = r.random() ** 1.5
            f = "o%d" % i
            self.quality[f] = q
            self.files[f] = (r.getrandbits(64), r.randint(0, DAYS - 10))
        for f, q in self.quality.items():           # real spreading: whoever got a file passes it on, the better, the more
            pub, day0 = r.choice(self.honest), self.files[f][1]
            held, todo = {pub}, [(pub, day0)] * 4            # the publisher hands it to a few first readers
            while todo:
                s_, day = todo.pop()
                for _ in range(6):
                    if r.random() < 0.03 + 0.3 * q * q and len(held) < 150:
                        h, d = r.choice(self.honest), day + r.randint(0, 8)
                        if h not in held and d <= DAYS:
                            held.add(h)
                            todo.append((h, d))
                            self.fetch(f, s_, h, d, min(1.0, max(0.0, q + r.gauss(0, 0.1))))
        self.good = set(sorted(self.quality, key=lambda f: -self.quality[f])[:GOOD])

    def _edge(self, a, b, w):
        self.edges[(a, b)] = self.edges.get((a, b), 0) + w

    def fetch(self, f, sender, receiver, day, dwell, group=None):
        self.receipts.append({"file": f, "sender": sender, "receiver": receiver, "day": day, "dwell": dwell,
                              "group": group or self.group.get(receiver, receiver)})

    def spam_file(self, name, phash=None, day=None):
        self.files[name] = (self.r.getrandbits(64) if phash is None else phash, DAYS - 20 if day is None else day)
        self.spam.add(name)

    # ---- attacks ---------------------------------------------------------------------------------------------
    def star(self):
        self.spam_file("S-star")
        for i in range(1500):
            self.fetch("S-star", "fk0", "fs%d" % i, self.r.randint(DAYS - 10, DAYS), 1.0, "dc%d" % (i % 4))

    def sleepers(self):
        ids = ["sl%d" % i for i in range(900)]
        for a in ids:                                # aged fakes only work for each other, free
            for b in self.r.sample(ids, 6):
                self._edge(a, b, 5)
        for k in range(20):
            f = "S-sleep%d" % k
            self.spam_file(f)
            for a in self.r.sample(ids, 600):
                self.fetch(f, self.r.choice(ids), a, self.r.randint(5, DAYS), 1.0, "bot%d" % self.r.randrange(900))

    def _tree(self, f, nodes, branch=3, day=None):
        """The attacker spreads f among its own (real or fake) nodes like organic spreading: each one passes it on."""
        have = [nodes[0]]
        for i, a in enumerate(nodes[1:], 1):
            self.fetch(f, have[(i - 1) // branch], a, day or self.r.randint(DAYS - 15, DAYS), 1.0)
            have.append(a)

    def rented(self, n=40):
        farm = self.r.sample(self.honest[N_SEED:], n)        # real, trusted nodes whose owners sell their clicks
        for k in range(20):
            f = "S-rent%d" % k
            self.spam_file(f)
            self._tree(f, self.r.sample(farm, len(farm)))
        cf = ["cf%d" % i for i in range(300)]                  # click farm: 60 weakly connected real devices
        for a in cf:
            self._edge(a, self.r.choice(self.honest), 1)
        for k in range(10):
            f = "S-farm%d" % k
            self.spam_file(f)
            for a in cf:
                self.fetch(f, self.r.choice(self.honest), a, self.r.randint(DAYS - 15, DAYS), 1.0,
                           "cfg%d" % self.r.randrange(40))

    def rented_hub(self, n=100):
        """One real node hands the file to n rented real nodes, nobody passes it on: no branching."""
        farm = self.r.sample(self.honest[N_SEED:], n + 1)
        for k in range(20):
            f = "S-hub%d" % k
            self.spam_file(f)
            for a in farm[1:]:
                self.fetch(f, farm[0], a, self.r.randint(DAYS - 15, DAYS), 1.0)

    def rented_chain(self, n=100, ring=False):
        """Real, trusted rented nodes pass the file along one after the other (ring: the last gives it back to the first)."""
        farm = self.r.sample(self.honest[N_SEED:], n)
        for k in range(20):
            f = "S-rc%d" % k
            self.spam_file(f)
            for i in range(1, n + (1 if ring else 0)):
                self.fetch(f, farm[i - 1], farm[i % n], self.r.randint(DAYS - 15, DAYS), 1.0)

    def rented_ring(self):
        self.rented_chain(100, ring=True)

    def chain(self):
        ids = ["ch%d" % i for i in range(1200)]
        for k in range(10):
            f = "S-chain%d" % k
            self.spam_file(f)
            for i in range(1, len(ids)):
                self.fetch(f, ids[i - 1], ids[i], self.r.randint(DAYS - 12, DAYS), 1.0, "dc%d" % (i % 9))

    def ring(self):
        ids = ["rg%d" % i for i in range(1200)]
        for a, b in zip(ids, ids[1:] + ids[:1]):             # every node gets it from the previous and gives it on
            self._edge(a, b, 3)
        for k in range(10):
            f = "S-ring%d" % k
            self.spam_file(f)
            for i in range(len(ids)):
                self.fetch(f, ids[i - 1], ids[i], self.r.randint(DAYS - 12, DAYS), 1.0, "dc%d" % (i % 9))

    def variants(self):
        base = self.r.getrandbits(64)
        farm = self.r.sample(self.honest[N_SEED:], 40)
        for k in range(60):                           # same content, few bits changed
            h = base
            for _ in range(self.r.randint(0, 4)):
                h ^= 1 << self.r.randrange(64)
            f = "S-var%d" % k
            self.spam_file(f, h, DAYS - 12 + k % 5)
            self._tree(f, self.r.sample(farm, len(farm)), day=None)

    def theft(self):
        top = max(self.good, key=lambda f: self.quality[f])
        h = self.files[top][0]                        # identical content, published again
        self.spam_file("S-theft", h, self.files[top][1] + 3)
        for i in range(900):
            self.fetch("S-theft", "fk1", "th%d" % i, self.r.randint(DAYS - 8, DAYS), 1.0, "dc%d" % self.r.randrange(5))
        self.theft_of = top

    def burst(self):
        farm = self.r.sample(self.honest[N_SEED:], 25)
        ids = ["bu%d" % i for i in range(800)]
        for k in range(5):
            f = "S-burst%d" % k
            self.spam_file(f, day=DAYS)
            self._tree(f, farm + ids, branch=4, day=DAYS)

    def trustfarm(self):
        boss = "boss"
        for h in self.r.sample(self.honest[N_SEED:], 20):   # attacker really relays for 20 honest nodes
            self._edge(boss, h, 3)
        sy = ["tf%d" % i for i in range(900)]
        for a in sy:
            self._edge(boss, a, 3)
            self._edge(a, boss, 3)
        for k in range(10):
            f = "S-tf%d" % k
            self.spam_file(f)
            for a in self.r.sample(sy, 700):
                self.fetch(f, boss, a, self.r.randint(DAYS - 12, DAYS), 1.0, "dc%d" % self.r.randrange(6))

    def clickbait(self):
        for k in range(5):
            f = "S-bait%d" % k
            self.spam_file(f)
            for h in self.honest:
                if self.r.random() < 0.6:
                    self.fetch(f, self.r.choice(self.honest), h, self.r.randint(DAYS - 10, DAYS), self.r.random() * 0.1)


ATTACKS = ["chain", "ring", "star", "sleepers", "rented", "rented_hub", "rented_chain", "rented_ring", "variants", "theft", "burst", "trustfarm", "clickbait"]


def evaluate(world, on):
    t = rg.trust(world.edges, world.seeds)
    w = rg.receiver_weights(t, world.seeds, world.edges)
    sc = rg.Guard(on).scores(world.receipts, world.files, w, TODAY)
    order = sorted(sc, key=lambda f: (-sc[f], f))
    top = order[:10]
    best_spam = next((i + 1 for i, f in enumerate(order) if f in world.spam), None)
    theft = getattr(world, "theft_of", None)
    return {"p10": sum(f in world.good for f in top) / 10, "spam_top10": sum(f in world.spam for f in top),
            "best_spam": best_spam,
            "stolen_over_original": bool(theft and "S-theft" in sc and sc["S-theft"] >= sc.get(theft, 0))}


def build(attacks, seed=7):
    w = World(seed)
    for a in attacks:
        getattr(w, a)()
    return w


def run():
    old = tuple(x for x in rg.ALL if x != "netflow")        # before: weighted receiver count, no net flow
    def row(w):
        return {"naive": evaluate(w, ()), "old": evaluate(w, old), "protected": evaluate(w, rg.ALL)}
    res = {"clean": row(build([]))}
    for a in ATTACKS:
        res[a] = row(build([a]))
    w = build(ATTACKS)
    res["all together"] = row(w)
    res["ablation"] = {off: evaluate(w, [x for x in rg.ALL if x != off]) for off in rg.ALL}
    res["only"] = {on: evaluate(w, [on]) for on in rg.ALL}
    for n in (40, 100, 200):
        ws = World(7)
        ws.rented(n)
        res["stress rented tree %d real nodes" % n] = row(ws)
        ws = World(7)
        ws.rented_hub(n)
        res["stress rented hub %d real nodes" % n] = row(ws)
    return res


def main():
    res = run()
    if "--json" in sys.argv:
        print(json.dumps(res, indent=1))
        return
    print("P@10 / spam in top 10 / best spam rank (None = no spam in list)")
    print("%-34s %-17s %-17s %-17s" % ("attack", "naive", "before (no flow)", "with net flow"))
    for k, v in res.items():
        if k in ("ablation", "only"):
            continue
        print("%-34s " % k + " ".join("%.1f / %2d / %-5s" % (v[c]["p10"], v[c]["spam_top10"], v[c]["best_spam"])
                                      for c in ("naive", "old", "protected")))
    print("\nall attacks together, one protection switched off:")
    for k, v in res["ablation"].items():
        print("  without %-10s P@10 %.1f  spam in top 10: %d  best spam rank %s" % (k, v["p10"], v["spam_top10"], v["best_spam"]))

    print("\nall attacks together, ONLY this protection on:")
    for k, v in res["only"].items():
        print("  only %-10s P@10 %.1f  spam in top 10: %d  best spam rank %s" % (k, v["p10"], v["spam_top10"], v["best_spam"]))


if __name__ == "__main__":
    main()
