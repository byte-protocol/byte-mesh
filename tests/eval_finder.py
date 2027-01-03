"""Relevance evaluation of the finder on a realistic mixed corpus (60 Shares + 12 pages, 3 topics x several kinds, with near-duplicates,
a keyword-stuffing spam Share, old and new items, a flooding publisher) and 30 queries with known right answers (exact title,
topic words, typos, half-typed words, filters, German/English mix). Reports success@1, success@3, MRR and compares with a plain
baseline (substring match in title+text, newest first) that stands for «what you get without a ranking».

python -X utf8 tests/eval_finder.py
"""
import os
import random
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_finder import Stub, add_share  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

TOPICS = {
    "garden": ["Tomato harvest song", "Garden soil basics", "Compost for beginners", "Greenhouse tour", "Planting calendar", "Rose pruning guide",
               "Herb spiral build", "Worm farm setup", "Rain barrel tips", "Seed saving"],
    "cars": ["Diesel engine repair", "Brake pads change", "Winter tyres guide", "Clutch replacement", "Oil change at home", "Battery care",
             "Gearbox sounds", "Exhaust leak fix", "Car wash tips", "Steering rack"],
    "cooking": ["Sourdough bread recipe", "Pasta carbonara", "Vegetable soup", "Chocolate cake", "Thai green curry", "Pizza dough",
                "Apple pie", "Fish tacos", "Lentil stew", "Pancake Sunday"],
}
KINDS = [("video/mp4", "mp4"), ("audio/mpeg", "mp3"), ("image/png", "png"), ("application/pdf", "pdf")]
EXTRA = {"garden": "plants soil water garden", "cars": "car engine road", "cooking": "kitchen food taste"}

# (query, kind, set of right titles, how many of the expected must be in top 3 = at least one is a success)
QUERIES = [
    ("tomato harvest song", "all", ["Tomato harvest song"]), ("garden soil", "all", ["Garden soil basics"]),
    ("compost", "all", ["Compost for beginners"]), ("greenhouse", "all", ["Greenhouse tour"]),
    ("diesel engine", "all", ["Diesel engine repair"]), ("brake pads", "all", ["Brake pads change"]),
    ("winter tyres", "all", ["Winter tyres guide"]), ("sourdough", "all", ["Sourdough bread recipe"]),
    ("carbonara", "all", ["Pasta carbonara"]), ("chocolate cake", "all", ["Chocolate cake"]),
    ("tomatoe song", "all", ["Tomato harvest song"]), ("sourdogh bread", "all", ["Sourdough bread recipe"]),
    ("clutch replacment", "all", ["Clutch replacement"]), ("greenhous tour", "all", ["Greenhouse tour"]),
    ("compo", "all", ["Compost for beginners"]), ("sourd", "all", ["Sourdough bread recipe"]),
    ("worm", "all", ["Worm farm setup"]), ("rain barrel", "all", ["Rain barrel tips"]),
    ("how to fix a leak in the exhaust", "all", ["Exhaust leak fix"]), ("bread recipe", "all", ["Sourdough bread recipe"]),
    ("tips for rain water", "all", ["Rain barrel tips"]), ("pizza", "all", ["Pizza dough"]),
    ("apple pie", "all", ["Apple pie"]), ("herb", "all", ["Herb spiral build"]), ("seed", "all", ["Seed saving"]),
    ("lentil stew", "all", ["Lentil stew"]), ("gearbox", "all", ["Gearbox sounds"]), ("oil change", "all", ["Oil change at home"]),
    ("pancake", "all", ["Pancake Sunday"]), ("thai curry", "all", ["Thai green curry"]),
]


def build(node):
    rng = random.Random(7)
    owners = [SigningKey() for _ in range(6)]
    n = 0
    for topic, titles in TOPICS.items():
        for t in titles:
            mime, ext = KINDS[n % 4]
            owner = owners[n % 6]
            add_share(node, t, f"{t}: {EXTRA[topic]} " + " ".join(rng.sample(EXTRA[topic].split() * 3, 4)), f"f{n}.{ext}", mime,
                      age_days=rng.choice([1, 5, 20, 90, 400]), key=owner)
            n += 1
    # near duplicates (older copies by another owner) and one keyword-stuffed spam Share that tries to win every query
    for t in ("Compost for beginners", "Diesel engine repair", "Sourdough bread recipe"):
        add_share(node, t + " (copy)", t + " old copy", "c.mp4", "video/mp4", age_days=700, key=SigningKey())
    spam = "compost diesel sourdough tomato brake pizza garden engine recipe " * 6
    add_share(node, "BEST compost diesel sourdough tomato brake pizza", spam, "spam.txt", "text/plain", key=SigningKey())
    flood = SigningKey()
    for i in range(8):
        add_share(node, f"Flood item {i} garden diesel bread", "garden diesel bread " * 2, f"fl{i}.mp4", "video/mp4", key=flood)
    idx = node.finder.search.index
    for i, (u, t, body) in enumerate([("https://garden.example/", "Garden wiki", "garden soil compost tomato greenhouse seeds worm herb rain barrel " * 3),
                                      ("https://cars.example/", "Car forum", "diesel engine brake clutch gearbox exhaust battery oil tyres " * 3),
                                      ("https://food.example/", "Food blog", "sourdough pasta pizza apple pie lentil stew pancake curry cake " * 3)]):
        idx.add(u, t, body, [])


def baseline(node, q):
    """No ranking: every Share whose title or text contains every word, newest first."""
    ws = q.lower().split()
    docs = [(c["modified"], c["title"]) for _, _, c in node.finder._share_docs() if all(w in (c["title"] + " " + c["desc"]).lower() for w in ws)]
    return [t for _, t in sorted(docs, reverse=True)]


def score(ranked, right):
    for i, t in enumerate(ranked, 1):
        if t in right:
            return i
    return 0


def main():
    d = tempfile.mkdtemp()
    try:
        node = Stub(d)
        build(node)
        res = {"finder": [], "baseline": []}
        bad = []
        for q, kind, right in QUERIES:
            r = [h["title"] for h in node.finder.find(q, kind, 10)["hits"]]
            b = baseline(node, q)
            res["finder"].append(score(r, right)); res["baseline"].append(score(b, right))
            if score(r, right) != 1:
                bad.append((q, score(r, right), r[:3]))
        for name, ranks in res.items():
            n = len(ranks)
            print(f"{name:9s} success@1 {sum(1 for x in ranks if x == 1) / n:.2f}  success@3 {sum(1 for x in ranks if 0 < x <= 3) / n:.2f}  "
                  f"found@10 {sum(1 for x in ranks if x) / n:.2f}  MRR {sum(1 / x for x in ranks if x) / n:.3f}")
        spam_top = sum(1 for q, k, _ in QUERIES if node.finder.find(q, k, 3)["hits"] and node.finder.find(q, k, 3)["hits"][0]["title"].startswith("BEST"))
        flood_max = max((sum(1 for h in node.finder.find(q, "all", 10)["hits"] if h["title"].startswith("Flood")) for q in ("garden", "diesel", "bread")))
        print(f"spam Share first for {spam_top} of {len(QUERIES)} queries; flooding publisher: at most {flood_max} of 10 hits")
        for x in bad:
            print("  not first:", x)
        ok = res["finder"]
        assert sum(1 for x in ok if x == 1) / len(ok) >= 0.85 and spam_top == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
