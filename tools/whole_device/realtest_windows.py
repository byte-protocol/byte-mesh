"""Real test of «Whole device over BYTE» on Windows (docs/WHOLE-DEVICE.md, «Tests»). Two steps:

  prep   (as the user)  python realtest_windows.py prep --mesh DIR --work DIR --listen PORT
         writes the node config (the addresses of Assistant' own open connections are kept out of the tunnel for the test:
         processes node/python/ssh/wireguard plus the VPS addresses), starts the test node, waits for a gateway.
  run    (elevated, from realtest_windows.ps1, while pktmon records)   python realtest_windows.py run --work DIR
         round 1: position «Whole device», NOT confirmed -> must switch back by itself after 60 s;
         round 2: on, confirmed, still on after 65 s, off by hand. Route, DNS, NRPT, connections and downloads in
         between, before and after.
  leaks  (as the user)  python realtest_windows.py leaks --work DIR PCAPNG
         counts packets from the PC's own addresses on the physical adapters while it was on: to the internet outside
         the BYTE link and the kept addresses (must be 0) and DNS (must be 0).
"""
import ipaddress
import json
import os
import struct
import subprocess
import sys
import time
import urllib.request

SNAP = bytes([0xAA, 0xAA, 0x03, 0, 0, 0])   # LLC/SNAP header of an 802.11 data frame
KEEP_PROCS = {"node", "python", "pythonw", "ssh", "wireguard", "wg"}
# Addresses whose connections the firewall keeps during the test (the operator's own servers): never in the source tree,
# the caller names them, comma-separated: set BYTE_REALTEST_KEEP=203.0.113.5,203.0.113.6
VPS = [a.strip() for a in os.environ.get("BYTE_REALTEST_KEEP", "").split(",") if a.strip()]
TARGETS = ["speed.cloudflare.com", "example.com", "api.ipify.org", "1.1.1.1"]
TOKEN = "b88b-test"


def ps(script, timeout=60):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "$ProgressPreference='SilentlyContinue'; " + script], capture_output=True, text=True,
                       timeout=timeout, creationflags=0x08000000)
    out = r.stdout.strip()
    try:
        return json.loads(out) if out else None
    except ValueError:
        return out or r.stderr.strip()[:300]


def api(port, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/{path}", data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Byte-Token": TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())


def curl(url, timeout=120):
    r = subprocess.run(["curl.exe", "-s", "-o", "NUL", "-m", str(timeout), "-w",
                        "%{http_code} %{size_download} %{time_total} %{speed_download} %{local_ip} %{remote_ip}", url],
                       capture_output=True, text=True, timeout=timeout + 10, creationflags=0x08000000)
    try:
        code, size, t, speed, lip, rip = r.stdout.split()[:6]
        return {"http": int(code), "bytes": int(size), "s": round(float(t), 2), "mbit": round(float(speed) * 8 / 1e6, 1),
                "local_ip": lip, "remote_ip": rip}
    except ValueError:
        return {"error": (r.stdout + r.stderr)[:200]}


def net():
    return ps("$d = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | ForEach-Object { \"$($_.InterfaceAlias) via $($_.NextHop)\" }; "
              "$t = @(Get-NetRoute -DestinationPrefix 0.0.0.0/1,128.0.0.0/1 -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.DestinationPrefix) $($_.InterfaceAlias)\" }); "
              "$n = @(Get-DnsClientNrptRule | Where-Object Comment -eq 'BYTE-whole-device').Count; "
              "$a = Get-NetAdapter -Name BYTE -ErrorAction SilentlyContinue; "
              "$f = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -First 1; "
              "$ok = $true; try { Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout | Out-Null } catch { $ok = $false }; "
              "$tc = @(Get-NetTCPConnection -State Established -LocalAddress 10.0.0.33 -ErrorAction SilentlyContinue).Count; "
              "[pscustomobject]@{default=@($d); tunnel_routes=$t; nrpt=$n; adapter=$(if ($a) { \"$($a.Name) $($a.Status) $($a.InterfaceDescription)\" } else { $null }); "
              "way_1111=\"$($f.InterfaceAlias) $($f.IPAddress)\"; dns_ok=$ok; tcp_via_tunnel=$tc} | ConvertTo-Json -Compress")


def wait_phase(port, want, s=40):
    t0 = time.time()
    while time.time() - t0 < s:
        st = api(port, "whole_device")
        if (want == "on" and st.get("on") and st.get("phase") == "on") or (want == "off" and not st.get("on")):
            return round(time.time() - t0, 1), st
        time.sleep(0.3)
    return None, api(port, "whole_device")


def prep(a):
    w = a.work
    os.makedirs(w, exist_ok=True)
    conns = ps("Get-NetTCPConnection -State Established | ForEach-Object { [pscustomobject]@{ip=$_.RemoteAddress; "
               "p=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName} } | ConvertTo-Json -Compress") or []
    targets = set()
    for t in TARGETS:
        try:
            targets |= {i[4][0] for i in __import__("socket").getaddrinfo(t, 443)}
        except OSError:
            pass
    keep = list(VPS)
    for h in ("api.anthropic.com", "statsig.anthropic.com", "api.telegram.org"):   # Assistant itself must not drop
        try:
            keep += [i[4][0] for i in __import__("socket").getaddrinfo(h, 443, 2) if i[4][0] not in keep]
        except OSError:
            pass
    for c in conns if isinstance(conns, list) else [conns]:
        ip, p = c.get("ip"), (c.get("p") or "").lower()
        try:
            x = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            continue
        if p in KEEP_PROCS and x.is_global and ip not in keep and ip not in targets:
            keep.append(ip)
    cfg = {"name": "PC-Test", "data_dir": os.path.join(w, "pcnode"), "join_key": "b88b" + "0" * 55 + "b88b0",
           "token": TOKEN, "app_port": a.app, "price": 0, "settings": {"profile": "cheapest"},
           "listen": [{"host": "0.0.0.0", "port": a.listen, "kind": "wifi"}], "whole_device_keep": keep[:200],
           "until": int(time.time()) + 2400}
    json.dump(cfg, open(os.path.join(w, "pc.json"), "w"), indent=1)
    p = subprocess.Popen([sys.executable, "-u", os.path.join(a.mesh, "tools", "whole_device", "test_node.py"), "--config",
                          os.path.join(w, "pc.json")], cwd=a.mesh, stdout=open(os.path.join(w, "pc.log"), "w"),
                         stderr=subprocess.STDOUT, creationflags=0x08000000 | 0x00000200)
    t0 = time.time()
    st = {}
    while time.time() - t0 < 60:
        time.sleep(1)
        try:
            st = api(a.app, "status")
        except OSError:
            continue
        if st.get("targets", {}).get("exits"):
            break
    out = {"pid": p.pid, "keep": len(keep), "links": st.get("links"), "exits": st.get("targets", {}).get("exits"),
           "excluded_targets": sorted(targets)}
    json.dump(out, open(os.path.join(w, "prep.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


def run(a):
    P = a.app
    R = {"started": time.time()}
    R["before"] = {"net": net(), "ip": curl("https://api.ipify.org"), "download": curl("https://speed.cloudflare.com/__down?bytes=20000000")}
    R["state_before"] = api(P, "whole_device")
    marks = []
    # round 1: on, not confirmed
    t_on = time.time()
    r = api(P, "whole_device", {"mode": "whole"})
    R["r1_switch"] = {k: r.get(k) for k in ("on", "phase", "gateway", "price_per_byte", "confirm_left_s", "error", "why", "mode")}
    up_s, st = wait_phase(P, "on")
    R["r1_up_s"] = up_s
    marks.append(["r1_on", time.time()])
    R["r1_state"] = {k: st.get(k) for k in ("on", "phase", "gateway", "route", "way", "kbit", "price_per_byte",
                                             "confirm_left_s", "adapter", "effective", "why")}
    R["r1_on"] = {"net": net(), "small": curl("https://example.com/"), "ip": curl("https://api.ipify.org"),
                  "download": curl("https://speed.cloudflare.com/__down?bytes=20000000", 150)}
    R["r1_counters"] = {k: api(P, "whole_device").get(k) for k in ("bytes_up", "bytes_down", "cost", "streams", "failed")}
    _, st = wait_phase(P, "off", 100)
    marks.append(["r1_off", time.time()])
    R["r1_back_after_s"] = round(time.time() - t_on, 1)
    R["r1_reason"], R["r1_mode_after"] = st.get("reason"), st.get("mode")
    time.sleep(2)
    R["r1_after"] = {"net": net(), "download": curl("https://speed.cloudflare.com/__down?bytes=5000000")}
    # round 2: on, confirmed, off by hand
    api(P, "whole_device", {"mode": "whole"})
    up_s, st = wait_phase(P, "on")
    marks.append(["r2_on", time.time()])
    R["r2_up_s"] = up_s
    c = api(P, "whole_device", {"confirm": True})
    R["r2_confirm"] = {k: c.get(k) for k in ("on", "confirm_left_s")}
    time.sleep(65)
    st = api(P, "whole_device")
    R["r2_still_on_after_65s"] = bool(st.get("on"))
    R["r2_on"] = {"net": net(), "download": curl("https://speed.cloudflare.com/__down?bytes=10000000", 150)}
    R["r2_counters"] = {k: st.get(k) for k in ("bytes_up", "bytes_down", "cost", "streams", "failed", "gateway", "price_per_byte")}
    t_off = time.time()
    marks.append(["r2_off_asked", t_off])
    api(P, "whole_device", {"mode": "app"})
    _, st = wait_phase(P, "off")
    R["r2_off_s"] = round(time.time() - t_off, 1)
    marks.append(["r2_off", time.time()])
    R["r2_reason"] = st.get("reason")
    time.sleep(1)
    R["r2_after"] = {"net": net(), "download": curl("https://speed.cloudflare.com/__down?bytes=5000000")}
    try:
        R["helper_state"] = json.load(open(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "BYTE-VPN", "state.json")))
    except (OSError, ValueError) as e:
        R["helper_state"] = str(e)
    R["marks"] = marks
    R["ended"] = time.time()
    json.dump(R, open(os.path.join(a.work, "run.json"), "w"), indent=1)


def pcapng_packets(path):
    """(timestamp, ip src, ip dst, proto, sport, dport) for every IPv4/IPv6 frame of a pcapng file (Ethernet)."""
    data = open(path, "rb").read()
    i, res, links = 0, [], []
    order = "<"
    while i + 12 <= len(data):
        btype, blen = struct.unpack(order + "II", data[i:i + 8])
        if btype == 0x0A0D0D0A:
            order = "<" if data[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(order + "I", data[i + 4:i + 8])[0]
        elif btype == 1:
            links.append(struct.unpack(order + "H", data[i + 8:i + 10])[0])
        elif btype == 6:
            iid, hi, lo, cap = struct.unpack(order + "IIII", data[i + 8:i + 24])
            pkt = data[i + 28:i + 28 + cap]
            ts = ((hi << 32) | lo) / 1e6
            off = 14 if (links[iid] if iid < len(links) else 1) == 1 else 0
            if off and len(pkt) > 14:
                et = struct.unpack(">H", pkt[12:14])[0]
                if et == 0x8100 and len(pkt) > 18:
                    et, off = struct.unpack(">H", pkt[16:18])[0], 18
                if et not in (0x0800, 0x86DD):   # Wi-Fi at pktmon's NIC level: native 802.11 + LLC/SNAP, not Ethernet
                    for h in (24, 26, 30, 32):
                        if pkt[h:h + 6] == SNAP:
                            et, off = struct.unpack(">H", pkt[h + 6:h + 8])[0], h + 8
                            break
            else:
                et = 0x0800 if pkt and pkt[0] >> 4 == 4 else 0x86DD
            ip = pkt[off:]
            if et == 0x0800 and len(ip) >= 20:
                hl = (ip[0] & 15) * 4
                proto, src, dst = ip[9], str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20]))
                l4 = ip[hl:]
            elif et == 0x86DD and len(ip) >= 40:
                proto, src, dst = ip[6], str(ipaddress.ip_address(ip[8:24])), str(ipaddress.ip_address(ip[24:40]))
                l4 = ip[40:]
            else:
                i += blen
                continue
            sp, dp = struct.unpack(">HH", l4[:4]) if proto in (6, 17) and len(l4) >= 4 else (0, 0)
            res.append((ts, src, dst, proto, sp, dp))
        if blen < 12:
            break
        i += blen
    return res


def leaks(a, pcap):
    run_ = json.load(open(os.path.join(a.work, "run.json")))
    cfg = json.load(open(os.path.join(a.work, "pc.json")))
    keep = set(cfg.get("whole_device_keep", []))
    own = set(a.own.split(","))
    lan = [ipaddress.ip_network(n) for n in a.lan.split(",")]
    m = dict((k, t) for k, t in run_["marks"])
    windows = [(m["r1_on"], m["r1_off"]), (m["r2_on"], m["r2_off_asked"])]
    pk = pcapng_packets(pcap)
    out = {"packets_total": len(pk), "first_ts": pk[0][0] if pk else None, "last_ts": pk[-1][0] if pk else None,
           "windows": windows, "own_addresses": sorted(own), "lan": a.lan}
    leak, dns, inwin, byte_link = [], [], 0, 0
    for ts, src, dst, proto, sp, dp in pk:
        if not any(t0 + 1 <= ts <= t1 - 1 for t0, t1 in windows):   # 1 s margin for switching
            continue
        if src not in own:
            continue
        inwin += 1
        d = ipaddress.ip_address(dst)
        if dp in (53, 853) or sp in (53,):
            dns.append((ts, src, dst, proto, dp))
            continue
        if any(d in n for n in lan) or d.is_multicast or dst.endswith(".255") or dst in keep:
            if dp == a.listen or sp == a.listen:
                byte_link += 1
            continue
        leak.append((ts, src, dst, proto, dp))
    out.update(packets_in_windows_from_own=inwin, byte_link_packets=byte_link, leak_packets=len(leak),
               leak_sample=leak[:8], dns_packets=len(dns), dns_sample=dns[:8])
    json.dump(out, open(os.path.join(a.work, "leaks.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["prep", "run", "leaks"])
    ap.add_argument("pcap", nargs="?")
    ap.add_argument("--work", required=True)
    ap.add_argument("--mesh", default=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    ap.add_argument("--app", type=int, default=18622)
    ap.add_argument("--listen", type=int, default=18630)
    ap.add_argument("--own", default="")
    ap.add_argument("--lan", default="192.168.43.0/24,192.168.189.0/24,192.168.137.0/24")
    a = ap.parse_args()
    {"prep": prep, "run": run, "leaks": lambda x: leaks(x, x.pcap)}[a.step](a)
