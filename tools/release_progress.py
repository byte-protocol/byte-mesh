"""Progress of the release checklist, counted from docs/RELEASE-0.x.md (done = 1, partly = 0.5, missing = 0).

python -I -X utf8 tools/release_progress.py [--json]
"""
import json
import os
import re
import sys

DOC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "RELEASE-0.x.md")
ROW = re.compile(r"^\|\s*(R\d+)\s*\|(.*?)\|\s*(✅|🔧|❌)\s*\|", re.M)


def rows(text=None):
    if text is None:
        with open(DOC, encoding="utf-8") as f:
            text = f.read()
    return [(m.group(1), m.group(2).strip(), m.group(3)) for m in ROW.finditer(text)]


def progress(text=None):
    r = rows(text)
    done = sum(1 for x in r if x[2] == "✅")
    part = sum(1 for x in r if x[2] == "🔧")
    miss = sum(1 for x in r if x[2] == "❌")
    pct = round(100 * (done + 0.5 * part) / len(r), 1) if r else 0.0
    return {"rows": len(r), "done": done, "partly": part, "missing": miss, "percent": pct,
            "open": [x[0] for x in r if x[2] != "✅"], "missing_ids": [x[0] for x in r if x[2] == "❌"]}


if __name__ == "__main__":
    p = progress()
    if "--json" in sys.argv:
        print(json.dumps(p, ensure_ascii=False))
    else:
        print(f"{p['percent']} % ({p['done']} done, {p['partly']} partly, {p['missing']} missing of {p['rows']}); missing: {', '.join(p['missing_ids'])}")
