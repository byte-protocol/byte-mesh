"""Real device test with evidence: the Phone D app carries out the steps visibly (like finger taps), plus measurements,
screenshots from the Phone D and a capture of the Bluetooth link on the Ultrabook.

With the project's virtual environment:  python demo.py --report FILE --images FOLDER

The demo command keys (page, action, ...) are read by ui/app.html (docs/INTERFACE.md).
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import devices as g  # noqa: E402

LOG = []


def note(step, **kw):
    e = {"time": time.strftime("%H:%M:%S"), "step": step, **kw}
    LOG.append(e)
    print(json.dumps(e, ensure_ascii=False)[:400], flush=True)
    return e


def screenshot(folder, name):
    target = os.path.join(folder, f"phone_d_{name}.png")
    with open(target, "wb") as f:
        subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "exec-out", "screencap", "-p"], stdout=f, timeout=30)
    note("image", file=target)


def step(command, wait):
    g.api("Phone D", "/api/demo", command)
    time.sleep(wait)


def balances():
    return {n: g.api(n, "/api/status")["balance"] for n in g.PORTS}


def last_events(name, type_):
    st = g.api(name, "/api/status")
    return [e for e in st["events"] if e["type"] == type_]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--images", required=True)
    a = ap.parse_args()
    os.makedirs(a.images, exist_ok=True)
    g.tunnel()
    subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "shell", "input", "keyevent", "KEYCODE_WAKEUP"])
    subprocess.run([g.ADB, "-s", g.PHONE_D_ADB, "shell", "am", "start", "-n", "org.bytenet.mesh/.MainActivity",
                    "--es", "token", g.secrets_file()["token"]], capture_output=True)
    time.sleep(4)
    for n in g.PORTS:
        g.api(n, "/api/settings", {"profile": "cheapest", "free": False})
    st = {n: g.api(n, "/api/status") for n in g.PORTS}
    note("start", balances={n: s["balance"] for n, s in st.items()},
         links={n: [(l["name"], l["kind"], l["kbit"], l["rtt_ms"]) for l in s["links"]] for n, s in st.items()},
         prices={n: {"relay": s["price"], "exit": (s["exit"] or {}).get("price")} for n, s in st.items()})
    screenshot(a.images, "01_start")

    # 1) Internet via PC -> Ultrabook (Wi-Fi) -> Phone D (Bluetooth), profile Cheapest, with a capture on the Ultrabook
    g.mac("sudo pkill -f '[t]cpdump -i enxaabbcc000001'; sudo setsid -f timeout 120 tcpdump -i enxaabbcc000001 -s 0 "
          "-w /tmp/byte_bt.pcap tcp port 8482 > /tmp/byte_tcpdump.log 2>&1 < /dev/null; sleep 1; pgrep -f '[t]cpdump -i enx'")
    before = balances()
    step({"page": "browser", "target": "Internet", "url": "https://en.wikipedia.org/wiki/Bluetooth",
          "action": "check"}, 12)
    screenshot(a.images, "02_preview_cost")
    step({"page": "browser", "action": "reader_mode"}, 10)
    screenshot(a.images, "03_page_reader_mode")
    time.sleep(3)
    after = balances()
    m = [x for x in g.api("Phone D", "/api/measurements") if x.get("page")]
    note("internet_reader_mode", measurement=m[-1] if m else None, balance_before=before, balance_after=after,
         difference={n: after[n] - before[n] for n in before}, total=sum(after.values()))
    pc = g.mac("sudo pkill -INT -f '[t]cpdump -i enxaabbcc000001'; sleep 2; ls -la /tmp/byte_bt.pcap; "
               "sudo tcpdump -r /tmp/byte_bt.pcap 2>/dev/null | wc -l; "
               "for w in Bluetooth Wikipedia wireless radio html; do printf \"$w: \"; sudo cat /tmp/byte_bt.pcap | grep -a -c \"$w\"; done")
    note("bluetooth_capture_laptop", result=pc)
    st_mac = g.api("Ultrabook", "/api/status")
    note("laptop_sees", events=[e["text"] for e in st_mac["events"] if e["type"] in ("relayed", "earned", "invoice_out")][-6:])

    # 2) Internal BYTE page on the Ultrabook, without internet, picked from the list
    before = balances()
    step({"page": "browser", "target": "Ultrabook workshop", "action": "check"}, 8)
    step({"page": "browser", "action": "full"}, 8)
    screenshot(a.images, "04_internal_page_laptop")
    after = balances()
    m = [x for x in g.api("Phone D", "/api/measurements") if x.get("page")]
    note("internal_page", measurement=m[-1] if m else None, difference={n: after[n] - before[n] for n in before})

    # 3) Share for free: the PC releases the internet for free (the Ultrabook still charges its relay price, 1:1)
    g.api("PC", "/api/settings", {"free": True})
    time.sleep(6)
    before = balances()
    step({"page": "browser", "target": "Internet", "url": "https://example.com/", "action": "check"}, 8)
    step({"page": "browser", "action": "reader_mode"}, 6)
    screenshot(a.images, "05_free_internet")
    time.sleep(2)
    after = balances()
    note("free_internet_pc", difference={n: after[n] - before[n] for n in before},
         browser=[e["text"] for e in last_events("Phone D", "browser")][-1:])
    g.api("PC", "/api/settings", {"free": False})

    # 4) Gift in the Offline profile (no internet as a transport): Phone D -> Ultrabook -> PC
    g.api("Phone D", "/api/settings", {"profile": "offline"})
    time.sleep(1)
    before = balances()
    step({"page": "send", "to": "PC", "amount": 10000, "gift": True, "action": "send"}, 7)
    screenshot(a.images, "06_gift_offline")
    after = balances()
    note("gift_offline", difference={n: after[n] - before[n] for n in before},
         phone_d=[e["text"] for e in last_events("Phone D", "gift_out")][-1:],
         pc=[e["text"] for e in last_events("PC", "gift_in")][-1:])
    g.api("Phone D", "/api/settings", {"profile": "cheapest"})

    # 5) Chat Phone D -> Ultrabook -> PC, then store and forward while the PC is away
    step({"page": "chat", "to": "PC", "action": "chat", "text": "Hello PC, this is the Phone D over Bluetooth"}, 6)
    note("chat_direct", pc=[c for c in g.api("PC", "/api/status")["chat"]][-1:])
    g.pc_stop()
    time.sleep(8)
    step({"page": "chat", "to": "PC", "action": "chat", "text": "The PC is off right now: this message waits at the Ultrabook"}, 8)
    screenshot(a.images, "07_chat_stored")
    note("chat_while_pc_off", phone_d=g.api("Phone D", "/api/status")["chat"][-1:],
         laptop=[e["text"] for e in last_events("Ultrabook", "zwischen")][-1:])
    g.pc_start()
    for _ in range(30):
        time.sleep(2)
        try:
            if g.api("Phone D", "/api/status")["chat"][-1]["state"] == "delivered":
                break
        except Exception:   # noqa: BLE001
            pass
    time.sleep(2)
    screenshot(a.images, "08_chat_delivered")
    note("chat_after_pc_back", phone_d=g.api("Phone D", "/api/status")["chat"][-2:],
         pc=g.api("PC", "/api/status")["chat"][-1:])

    # 6) Measurements of all devices
    for n in g.PORTS:
        note("measurements", device=n, values=g.api(n, "/api/measurements")[-12:])
    end = {n: g.api(n, "/api/status") for n in g.PORTS}
    note("end", balances={n: s["balance"] for n, s in end.items()}, total=sum(s["balance"] for s in end.values()),
         counters={n: s["counters"] for n, s in end.items()})
    step({"page": "start", "scroll": 0}, 2)
    screenshot(a.images, "09_end_start")
    json.dump(LOG, open(a.report, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
