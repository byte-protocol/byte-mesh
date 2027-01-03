"""Is the revocation snapshot in the build current? (release row R21, run 27)

Compares mesh/roots/android_attestation_status.json with Google's live list (https://android.googleapis.com/attestation/status)
and names every serial the live list has and the snapshot lacks. Serials Google dropped since stay in the snapshot on
purpose (a leaked key stays leaked, mesh/attest.py STATUS_FILE).

  python -I -X utf8 tools/attest_status_check.py            # exit 0 = current, 1 = serials missing, 2 = list not readable
  python -I -X utf8 tools/attest_status_check.py --live FILE  # a list fetched before (no network here)
  python -I -X utf8 tools/attest_status_check.py --merge      # write the missing serials into the snapshot
"""
import argparse
import json
import os
import sys
import urllib.request

URL = "https://android.googleapis.com/attestation/status"
SNAPSHOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mesh", "roots", "android_attestation_status.json")


def norm(serial: str) -> str:
    """Google writes serials in lower-case hex, some with leading zeros: compare without them."""
    return str(serial).strip().lower().lstrip("0") or "0"


def entries(doc) -> dict:
    e = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(e, dict):
        raise ValueError("no «entries» object")
    return e


def compare(snapshot: dict, live: dict) -> dict:
    have = {norm(k) for k in entries(snapshot)}
    got = entries(live)
    missing = {k: v for k, v in got.items() if norm(k) not in have}
    dropped = len(have - {norm(k) for k in got})
    return {"snapshot": len(have), "live": len(got), "missing": missing, "dropped_by_google": dropped}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--live", help="a fetched copy of the live list instead of the network")
    ap.add_argument("--merge", action="store_true", help="add the missing serials to the snapshot")
    a = ap.parse_args(argv)
    try:
        if a.live:
            live = json.load(open(a.live, encoding="utf-8"))
        else:
            with urllib.request.urlopen(URL, timeout=30) as r:
                live = json.loads(r.read())
        snap = json.load(open(SNAPSHOT, encoding="utf-8"))
        r = compare(snap, live)
    except (OSError, ValueError) as e:
        print(f"list not readable: {e}")
        return 2
    print(f"snapshot {r['snapshot']} serials, live {r['live']}, missing here {len(r['missing'])}, "
          f"dropped by Google since (kept here) {r['dropped_by_google']}")
    for k, v in sorted(r["missing"].items()):
        print(f"  missing {k}: {v.get('status', '')} {v.get('reason', '')}")
    if r["missing"] and a.merge:
        entries(snap).update(r["missing"])
        with open(SNAPSHOT, "w", encoding="utf-8") as f:
            json.dump(snap, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"merged {len(r['missing'])} serials into {os.path.relpath(SNAPSHOT)}")
        return 0
    return 1 if r["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
