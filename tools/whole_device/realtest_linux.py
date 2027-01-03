"""Real test of «Whole device over BYTE» on Linux (docs/WHOLE-DEVICE.md, «Tests»). Runs on the client device as the user,
needs the installed helper (install_linux.sh) and a node with a gateway in reach; uses sudo -n only for tcpdump.

    python3 realtest_linux.py --app 18621 --token T --iface wlp3s0 --lan 192.168.137.0/24 --out result.json

Round 1: switch on (position «Whole device»), do NOT confirm -> it must switch back by itself after 60 s.
Round 2: switch on, confirm, switch off by hand. While on: route and DNS checks, a download, and tcpdump on the
physical interface counts every packet that leaves for the internet outside the BYTE link (must be 0) and every DNS
packet (must be 0). After each round: default route, DNS and a download over the own internet work again.
"""
import argparse
import json
import subprocess
import time
import urllib.request

A = None


def api(path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{A.app}/api/{path}", data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Byte-Token": A.token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())


def sh(cmd, timeout=60):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() + (("\n" + r.stderr.strip()) if r.returncode and r.stderr.strip() else "")


def curl(url, timeout=90):
    out = sh(f"curl -s -o /dev/null -m {timeout} -w '%{{http_code}} %{{size_download}} %{{time_total}} %{{speed_download}}' '{url}'", timeout + 5)
    try:
        code, size, t, speed = out.split()[:4]
        return {"http": int(code), "bytes": int(size), "s": round(float(t), 2), "mbit": round(float(speed) * 8 / 1e6, 1)}
    except ValueError:
        return {"error": out[:200]}


def net():
    return {"default": sh("ip route show default"), "tunnel_routes": sh("ip route show 0.0.0.0/1; ip route show 128.0.0.0/1"),
            "route_1111": sh("ip route get 1.1.1.1"), "dns": sh("resolvectl query example.com 2>&1 | head -1"),
            "byte0": sh("ip -br addr show byte0 2>&1")}


def wait_phase(want, s=40):
    t0 = time.time()
    while time.time() - t0 < s:
        st = api("whole_device")
        if (want == "on" and st.get("on") and st.get("phase") == "on") or (want == "off" and not st.get("on")):
            return round(time.time() - t0, 1), st
        time.sleep(0.3)
    return None, api("whole_device")


def leak_capture_start(name, keep):
    flt = (f"not net {A.lan} and not net 224.0.0.0/4 and not host 255.255.255.255 and not net fe80::/10 "
           f"and not net ff00::/8")
    for k in keep:
        flt += f" and not host {k}"
    dns = f"port 53 or port 853"
    sh(f"sudo -n pkill -f 'tcpdump -i {A.iface}' ; true")
    p1 = subprocess.Popen(f"sudo -n tcpdump -i {A.iface} -n -l '{flt}' > /tmp/b88b-{name}-leak.txt 2>/dev/null", shell=True)
    p2 = subprocess.Popen(f"sudo -n tcpdump -i {A.iface} -n -l '{dns}' > /tmp/b88b-{name}-dns.txt 2>/dev/null", shell=True)
    time.sleep(1.5)
    return p1, p2, flt


def leak_capture_stop(name, procs):
    sh(f"sudo -n pkill -f 'tcpdump -i {A.iface}'")
    time.sleep(1)
    leak = open(f"/tmp/b88b-{name}-leak.txt").read().splitlines()
    dns = open(f"/tmp/b88b-{name}-dns.txt").read().splitlines()
    return {"filter": procs[2], "leak_packets": len(leak), "leak_sample": leak[:5], "dns_packets": len(dns), "dns_sample": dns[:5]}


def main():
    global A
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", type=int, required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--iface", required=True)
    ap.add_argument("--lan", required=True)
    ap.add_argument("--keep", default="", help="comma list: management addresses kept out of the test capture")
    ap.add_argument("--big", default="https://speed.cloudflare.com/__down?bytes=20000000")
    ap.add_argument("--out", required=True)
    A = ap.parse_args()
    keep = [k for k in A.keep.split(",") if k]
    R = {"started": time.strftime("%Y-%m-%d %H:%M:%S")}
    R["before"] = {"net": net(), "ip": sh("curl -s -m 10 https://api.ipify.org"), "download": curl(A.big)}
    R["state_before"] = api("whole_device")

    # Round 1: on, not confirmed -> back by itself
    t_on = time.time()
    r = api("whole_device", {"mode": "whole"})
    R["r1_switch"] = {k: r.get(k) for k in ("on", "phase", "gateway", "price_per_byte", "confirm_left_s", "error", "why")}
    up_s, st = wait_phase("on")
    R["r1_up_s"] = up_s
    caps = leak_capture_start("r1", keep)
    R["r1_on"] = {"net": net(), "ip": sh("curl -s -m 20 https://api.ipify.org"), "download": curl(A.big, 120),
                  "small": curl("https://example.com/"),
                  "state": {k: st.get(k) for k in ("on", "phase", "gateway", "route", "way", "kbit", "price_per_byte",
                                                   "confirm_left_s", "adapter", "effective", "why")}}
    R["r1_capture"] = leak_capture_stop("r1", caps)
    R["r1_counters"] = {k: api("whole_device").get(k) for k in ("bytes_up", "bytes_down", "cost", "streams", "failed")}
    off_s, st = wait_phase("off", 90)
    R["r1_back_after_s"] = round(time.time() - t_on, 1)
    R["r1_reason"] = st.get("reason")
    R["r1_mode_after"] = st.get("mode")
    time.sleep(2)
    R["r1_after"] = {"net": net(), "download": curl("https://speed.cloudflare.com/__down?bytes=5000000")}

    # Round 2: on, confirm, off by hand
    api("whole_device", {"mode": "whole"})
    up_s, st = wait_phase("on")
    R["r2_up_s"] = up_s
    R["r2_confirm"] = {k: api("whole_device", {"confirm": True}).get(k) for k in ("on", "confirm_left_s")}
    time.sleep(65)                                   # past the confirm window: it must stay on
    st = api("whole_device")
    R["r2_still_on_after_65s"] = bool(st.get("on"))
    R["r2_download"] = curl("https://speed.cloudflare.com/__down?bytes=10000000", 120)
    t_off = time.time()
    api("whole_device", {"mode": "app"})
    off_s, st = wait_phase("off")
    R["r2_off_s"] = round(time.time() - t_off, 1)
    R["r2_reason"] = st.get("reason")
    time.sleep(1)
    R["r2_after"] = {"net": net(), "download": curl("https://speed.cloudflare.com/__down?bytes=5000000"),
                     "helper": open("/var/lib/byte-vpn/state.json").read()}
    R["ended"] = time.strftime("%Y-%m-%d %H:%M:%S")
    json.dump(R, open(A.out, "w"), indent=1)
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
