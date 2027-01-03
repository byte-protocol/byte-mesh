"""Follow-up 2026-12-10: sending in the Offline profile with route choice on the Phone D (visible), separate timing
of sending vs. relaying, fairness distribution from the real topology.

python measurement.py --report FILE --images FOLDER   (Python of the project's virtual environment)

The demo command keys and the route dictionaries are documented in docs/INTERFACE.md.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import devices as g  # noqa: E402

LOG = {}


def screenshot(folder, name):
    target = os.path.join(folder, f"phone_d_{name}.png")
    with open(target, "wb") as f:
        subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "exec-out", "screencap", "-p"], stdout=f, timeout=30)
    return target


def series(xs):
    return {"n": len(xs), "median": round(statistics.median(xs), 2), "min": round(min(xs), 2), "max": round(max(xs), 2)}


def routes(target, area, b):
    return g.api("Phone D", "/api/routes", {"area": area, "target": target, "bytes": b})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--images", required=True)
    ap.add_argument("-n", type=int, default=10)
    a = ap.parse_args()
    g.tunnel()
    subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "shell", "input", "keyevent", "KEYCODE_WAKEUP"])
    subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "shell", "am", "start", "-n", "org.bytenet.mesh/.MainActivity",
                    "--es", "token", g.secrets_file()["token"]], capture_output=True)
    time.sleep(40)   # wait for two measuring rounds of the connections
    pc = g.api("PC", "/api/info")["id"]
    LOG["links"] = {n: [(l["name"], l["kind"], l["kbit"], l["rtt_ms"]) for l in g.api(n, "/api/status")["links"]]
                    for n in g.PORTS}

    # 1) Offline profile: routes to the PC with price and duration, visible on the Phone D
    g.api("Phone D", "/api/settings", {"profile": "offline"})
    time.sleep(2)
    w = routes({"type": "payment", "node": pc}, "send", 1500)
    LOG["offline_routes"] = {"allowed": w["allowed"], "chosen": w["chosen"]["names"],
                             "list": [{k: c[k] for k in ("names", "kinds", "price_per_byte", "duration_ms", "separate")}
                                      | {"network_cost_1500B": c["price_per_byte"] * 1500} for c in w["list"]]}
    g.api("Phone D", "/api/demo", {"page": "send", "to": "PC", "amount": 1000, "gift": False})
    time.sleep(5)
    LOG["image_routes"] = screenshot(a.images, "11_offline_route_choice")
    # The person picks the longer route (via the Ultrabook) and sends
    g.api("Phone D", "/api/demo", {"page": "send", "to": "PC", "route": "Ultrabook>PC", "action": "send"})
    time.sleep(8)
    LOG["image_sent"] = screenshot(a.images, "12_offline_sent_detour")

    # 2) Timing of sending (receipt through the onion until the recipient accepts it), per route
    before = {n: g.api(n, "/api/status")["balance"] for n in g.PORTS}
    for c in w["list"]:
        sig, total = [], []
        for _ in range(a.n):
            r = g.api("Phone D", "/api/pay", {"to": pc, "amount": 100, "hops": c["hops"]})
            assert r["head"]["accepted"], r
            sig.append(r["stat"]["signature_ms"])
            total.append(r["stat"]["duration_ms"])
        LOG.setdefault("send_ms", {})[" > ".join(["Phone D"] + c["names"])] = {
            "kinds": c["kinds"], "signing": series(sig), "until_accepted": series(total)}
    time.sleep(3)
    after = {n: g.api(n, "/api/status")["balance"] for n in g.PORTS}
    LOG["send_balances"] = {"before": before, "after": after, "difference": {n: after[n] - before[n] for n in before},
                            "total": sum(after.values())}
    g.api("Phone D", "/api/settings", {"profile": "cheapest"})

    # 3) Timing of relaying: data through the Ultrabook (Bluetooth -> Wi-Fi) compared with direct
    target = {"type": "web"}
    ws = routes(target, "browse", 1500)
    for c in ws["list"]:
        if c["names"][-1] != "PC":
            continue
        ms, by = [], []
        for _ in range(a.n):
            r = g.api("Phone D", "/api/browser", {"target": dict(target, max_antwort=20000, bytes=1500),
                                                "address": "https://example.com/",
                                                "form": "reader_mode", "hops": c["hops"]})
            ms.append(r["stat"]["duration_ms"])
            by.append(r["stat"]["bytes"])
        LOG.setdefault("relay_ms", {})[" > ".join(["Phone D"] + c["names"])] = {
            "kinds": c["kinds"], "bytes_per_fetch": by[0], "round_trip": series(ms)}
    # larger fetch over the Bluetooth hop (Wikipedia, reader mode, reply from the exit's cache)
    via = next(c for c in ws["list"] if c["names"] == ["Ultrabook", "PC"])
    u = "https://en.wikipedia.org/wiki/Bluetooth"
    size = g.api("Phone D", "/api/browser", {"target": target, "address": u, "form": "size",
                                           "hops": via["hops"]})["head"]["sizes"]["reader_mode"]
    ms = []
    for _ in range(5):
        r = g.api("Phone D", "/api/browser", {"target": dict(target, max_antwort=size * 2 + 4096, bytes=size), "address": u,
                                            "form": "reader_mode", "hops": via["hops"]})
        ms.append(r["stat"]["duration_ms"])
    LOG["relay_ms"]["Phone D > Ultrabook > PC (Wikipedia 38 kB)"] = {"bytes_per_fetch": r["stat"]["bytes"],
                                                                "round_trip": series(ms)}

    # 4) Fairness: 2000 route choices on the real topology (choice only, no traffic)
    counts = Counter()
    fair = 0
    for _ in range(2000):
        r = routes(target, "browse", 1500)
        counts[" > ".join(["Phone D"] + r["chosen"]["names"]) + f" ({r['chosen']['price_per_byte']} per byte)"] += 1
        fair += bool(r.get("fair"))
    LOG["fairness_live"] = {"choices": 2000, "distribution": dict(counts), "fairness_picks": fair,
                            "share_percent": round(fair / 20, 2)}
    g.api("Phone D", "/api/demo", {"page": "start", "scroll": 0})
    json.dump(LOG, open(a.report, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(LOG, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
