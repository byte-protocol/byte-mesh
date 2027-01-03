"""Fleet sweep: collect the round rewards of the owner's relay devices onto ONE main account (task c5a4, 22.12.2026).

Why: a place is per chip and the Book/lottery are per ACCOUNT, so every device runs its own account (its own 12 words)
with its own chip. Rewards land on the device accounts. This tool, run on the PC over the WireGuard device net, asks
every device for its balance and pays everything above a float to the main account with a normal payment
(POST /api/pay, confirmed by the committee like any payment). It never touches places, chips or stakes.

    python tools/fleet/fleet_sweep.py --fleet fleet.json              # dry run: table only, nothing paid
    python tools/fleet/fleet_sweep.py --fleet fleet.json --pay        # pay

fleet.json: {"main": "<device id of the main node, 64 hex>", "float": "<BYTE to leave on each device, e.g. 1 MB>",
             "devices": [{"name": "pi-01", "api": "http://10.20.0.211:8480", "token": "<X-Byte-Token of that node>"}, ...]}
The float is needed because a relay fronts the next hop out of its own balance (12.12.2026: «own balance does not
cover the relaying»). Amounts are in units (1 BYTE = 100 units, mesh/units.py); `float` accepts «1 MB», «250 kB», «1000».
UNTESTED against a fleet (no device yet); the dry run was checked against the PC's own node.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from mesh import units  # noqa: E402

MIN_PAY = 100 * units.UNITS_PER_BYTE   # never sweep less than 100 BYTE (a payment that small is not worth a receipt)


def api(base, token, path, body=None, timeout=20):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Byte-Token": token, "Content-Type": "application/json"},
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as f:
        return json.loads(f.read().decode())


def parse_amount(text) -> int:
    """«1 MB» -> units; a bare number = units."""
    if isinstance(text, int):
        return text
    t = str(text).strip().replace("'", "").replace(",", "")
    for suffix, k in (("YB", 24), ("ZB", 21), ("EB", 18), ("PB", 15), ("TB", 12), ("GB", 9), ("MB", 6), ("kB", 3), ("KB", 3), ("B", 0)):
        if t.endswith(suffix):
            return int(float(t[:-len(suffix)].strip()) * 10 ** k) * units.UNITS_PER_BYTE
    return int(t)


def sweep(fleet: dict, pay: bool) -> list:
    main = fleet["main"]
    keep = parse_amount(fleet.get("float", "1 MB"))
    rows = []
    for d in fleet.get("devices", []):
        row = {"name": d.get("name", "?"), "api": d.get("api"), "balance": None, "sweep": 0, "state": ""}
        try:
            st = api(d["api"], d["token"], "/api/status")
            bal = int(st.get("balance") or 0)
            row.update(balance=bal, node=st.get("id"), account=st.get("account"),
                       place=((st.get("rounds") or {}).get("closing_list")), online=st.get("online"))
            amount = bal - keep
            if amount < MIN_PAY:
                row["state"] = "below float"
            elif st.get("id") and str(st.get("id")).startswith(main[:12]):
                row["state"] = "is the main node"
            elif not pay:
                row.update(sweep=amount, state="would pay (dry run)")
            else:
                r = api(d["api"], d["token"], "/api/pay", {"to": main, "amount": amount})
                row.update(sweep=amount, state="paid: " + json.dumps(r)[:120])
        except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
            row["state"] = f"error: {str(e)[:80]}"
        rows.append(row)
    return rows


def fmt(u):
    return units.fmt(u) if u is not None else "-"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fleet", required=True, help="fleet.json")
    ap.add_argument("--pay", action="store_true", help="really pay (default: dry run)")
    a = ap.parse_args()
    with open(a.fleet, encoding="utf-8") as f:
        fleet = json.load(f)
    rows = sweep(fleet, a.pay)
    print(f"{'device':10} {'balance':>26} {'sweep':>26}  state")
    for r in rows:
        print(f"{r['name']:10} {fmt(r['balance']):>26} {fmt(r['sweep']):>26}  {r['state']}")
    print("total swept:", fmt(sum(r["sweep"] for r in rows)), "(dry run)" if not a.pay else "")


if __name__ == "__main__":
    main()
