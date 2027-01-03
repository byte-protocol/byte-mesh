"""BYTE network adapter helper: the only part of «Whole device over BYTE» that runs with admin/root rights
(docs/WHOLE-DEVICE.md). Standard library only, started with -I -S from a folder only administrators can change.

The node (standard user) writes req/on.json and starts this helper (Windows: scheduled task \\BYTE\\VPN-Helper, set up
once with one UAC by install_windows.ps1; Linux: sudo -n for the root-owned wrapper set up by install_linux.sh). It then:
  1. notes every change in journal.json before making it (a crash or power cut is undone on the next start),
  2. starts tun2proxy (Wintun / tun adapter «BYTE» / byte0, 10.0.0.33/24) with the node's SOCKS entry on 127.0.0.1,
  3. keeps the ways of the node's own BYTE links (bypass /32 over the interface they use now),
  4. routes 0.0.0.0/1 + 128.0.0.0/1 (and ::/1 + 8000::/1 if the device has IPv6) into the adapter,
  5. pins DNS to the adapter (Windows: NRPT rule «.», Linux: systemd-resolved «~.» on byte0, other links no default
     route); tun2proxy sends every DNS query over TCP through the tunnel to 1.1.1.1 at the gateway,
  6. watches: req/off.json, req/confirm.json (within confirm_s, else back), the node's lease req/lease.json (older than
     lease_s = node gone, back), the tunnel process (ended = back),
  7. undoes everything in reverse order, checks that the default route and DNS work again, writes state.json, exits.
Nothing stays running when it is off. Routes are never written to the persistent store (a reboot drops them anyway).

state.json  {"phase": off|starting|on|stopping, "reason", "adapter", "since", "error", "restored": {...}}
"""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time

WIN = sys.platform == "win32"
HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get("BYTE_VPN_SPOOL") if "--test-spool" in sys.argv else (
    os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "BYTE-VPN") if WIN else "/var/lib/byte-vpn")
REQ = os.path.join(BASE, "req")
STATE = os.path.join(BASE, "state.json")
JOURNAL = os.path.join(BASE, "journal.json")
LOG = os.path.join(BASE, "helper.log")
TUN = "BYTE" if WIN else "byte0"
TUN_GW = "10.0.0.1"           # tproxy-config TUN_GATEWAY; the adapter itself is 10.0.0.33/24
DNS_UP = "1.1.1.1"            # DNS over TCP through the tunnel, resolved at the gateway's side
NRPT_COMMENT = "BYTE-whole-device"
ON_FRESH_S = 60               # an on request older than this is stale (the node gave up)
MAX_BYPASS = 32
NOWIN = 0x08000000


def log(t):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + t + "\n")
    except OSError:
        pass


def write_json(path, obj):
    tmp = path + f".{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    for i in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.05)
    os.remove(tmp)


def state(**s):
    s.setdefault("t", time.time())
    write_json(STATE, s)


def take(name, max_age=None):
    p = os.path.join(REQ, name + ".json")
    try:
        age = time.time() - os.path.getmtime(p)
        with open(p, encoding="utf-8") as f:
            d = json.loads(f.read(65536))
        os.remove(p)
    except (OSError, ValueError):
        return None
    if max_age is not None and age > max_age:
        return None
    return d if isinstance(d, dict) else {}


def run(cmd, check=False, timeout=30):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=NOWIN if WIN else 0)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {(r.stderr or r.stdout).strip()[:300]}")
    return r


def ps(script, timeout=60):
    """One PowerShell call (Windows). Returns stdout parsed as JSON when possible."""
    r = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " + script], timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[:400])
    out = r.stdout.strip()
    try:
        return json.loads(out) if out else None
    except ValueError:
        return out


class Journal:
    def __init__(self):
        self.d = {"pid": None, "routes": [], "nrpt": False, "links_no_default": []}

    def save(self):
        write_json(JOURNAL, self.d)

    @staticmethod
    def load():
        try:
            with open(JOURNAL, encoding="utf-8") as f:
                j = Journal()
                j.d.update(json.load(f))
                return j
        except (OSError, ValueError):
            return None


# ------------------------------------------------------------------ platform steps

def has_ipv6_default():
    if WIN:
        r = ps("@(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix ::/0 -ErrorAction SilentlyContinue).Count")
        return bool(r)
    return bool(run(["ip", "-6", "route", "show", "default"]).stdout.strip())


def ways_now(ips):
    """For each address: (next hop, interface) of the route it uses now; on-link addresses get no bypass."""
    out = {}
    if not ips:
        return out
    if WIN:
        lst = ",".join(f"'{ip}'" for ip in ips)
        r = ps(f"@({lst} | ForEach-Object {{ $r = Find-NetRoute -RemoteIPAddress $_ | Where-Object NextHop | "
               f"Select-Object -First 1; [pscustomobject]@{{ip=$_; hop=$r.NextHop; if=$r.InterfaceIndex}} }}) "
               f"| ConvertTo-Json -Compress")
        for e in (r if isinstance(r, list) else [r] if r else []):
            if e.get("hop") and e["hop"] not in ("0.0.0.0", "::"):
                out[e["ip"]] = (e["hop"], int(e["if"]))
        return out
    for ip in ips:
        r = run(["ip", "-j", "route", "get", ip])
        try:
            e = json.loads(r.stdout)[0]
        except (ValueError, IndexError):
            continue
        if e.get("gateway"):
            out[ip] = (e["gateway"], e["dev"])
    return out


def add_route(j, prefix, hop, iface, v6=False):
    if WIN:
        net = ipaddress.ip_network(prefix)
        if v6:
            run(["netsh", "interface", "ipv6", "add", "route", prefix, f"interface={iface}", "store=active",
                 "metric=1"] + ([f"nexthop={hop}"] if hop else []), check=True)
        else:
            run(["route", "add", str(net.network_address), "mask", str(net.netmask), hop or TUN_GW, "metric", "1",
                 "if", str(iface)], check=True)
    else:
        run(["ip"] + (["-6"] if v6 else []) + ["route", "add", prefix] + (["via", hop] if hop else [])
            + ["dev", str(iface)], check=True)
    j.d["routes"].append([prefix, hop, iface, v6])
    j.save()


def del_route(prefix, hop, iface, v6):
    if WIN:
        net = ipaddress.ip_network(prefix)
        if v6:
            run(["netsh", "interface", "ipv6", "delete", "route", prefix, f"interface={iface}", "store=active"])
        else:
            run(["route", "delete", str(net.network_address), "mask", str(net.netmask), hop or TUN_GW])
    else:
        run(["ip"] + (["-6"] if v6 else []) + ["route", "del", prefix, "dev", str(iface)])


def tun_gone(timeout=15):
    """The adapter of a previous run must be gone before a new one with the same name is created."""
    t = time.time() + timeout
    while time.time() < t:
        if WIN:
            # @(...): with $ErrorActionPreference Stop, a CIM cmdlet without a match in a pipeline throws (with an empty
            # message) despite SilentlyContinue (Windows test 23:39: «up failed:» right at the start)
            if not ps(f"@(Get-NetAdapter -Name '{TUN}' -ErrorAction SilentlyContinue).Count"):
                return
        elif not os.path.exists(f"/sys/class/net/{TUN}"):
            return
        time.sleep(0.5)


def tun_index(proc=None, timeout=40):
    t = time.time() + timeout
    while time.time() < t:
        if proc is not None and proc.poll() is not None:
            try:
                last = open(os.path.join(BASE, "tun2proxy.log"), errors="replace").read().strip().splitlines()[-3:]
            except OSError:
                last = []
            raise RuntimeError(f"tun2proxy ended at start (exit {proc.returncode}): {' | '.join(last)[:300]}")
        if WIN:
            try:
                r = ps(f"$a = @(Get-NetAdapter -Name '{TUN}' -ErrorAction SilentlyContinue)[0]; "
                       f"if ($a -and (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
                       f"-ErrorAction SilentlyContinue)) {{ $a.ifIndex }}")
                if r:
                    return int(r)
            except RuntimeError:
                pass
        elif os.path.exists(f"/sys/class/net/{TUN}"):
            # tun2proxy without --setup creates the device but leaves it down and without an address on Linux
            if "10.0.0.33" not in run(["ip", "-4", "addr", "show", TUN]).stdout:
                run(["ip", "addr", "add", "10.0.0.33/24", "dev", TUN])
            run(["ip", "link", "set", TUN, "up"])
            if "10.0.0.33" in run(["ip", "-4", "addr", "show", TUN]).stdout:
                return TUN
        time.sleep(0.4)
    raise RuntimeError("the adapter did not come up")


FW_GROUP = "BYTE-whole-device"
NFT_TABLE = "byte_whole_device"
STAYS_LOCAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
               "224.0.0.0/4", "255.255.255.255/32"]


def outside_ranges(keep):
    """IPv4 ranges of the internet minus the local networks and the kept addresses (own BYTE links), as a-b strings."""
    cuts = sorted((int(n.network_address), int(n.broadcast_address)) for n in
                  [ipaddress.ip_network(x) for x in STAYS_LOCAL] + [ipaddress.ip_network(k) for k in keep if ":" not in k])
    out, start = [], 0
    for lo, hi in cuts:
        if lo > start:
            out.append((start, lo - 1))
        start = max(start, hi + 1)
    if start <= 0xFFFFFFFF:
        out.append((start, 0xFFFFFFFF))
    return [f"{ipaddress.ip_address(a)}-{ipaddress.ip_address(b)}" for a, b in out]


def block_own_internet(j, keep):
    """While it is on, nothing may leave over the own internet, also not connections opened before (Windows keeps
    those on their old adapter) or Windows' own per-adapter checks (they ask the router's DNS directly): the
    Windows firewall blocks, on every adapter except the BYTE one, outgoing traffic to the internet (local networks
    and the own BYTE links stay open) and all DNS. Rules live only in group BYTE-whole-device and go with switching off."""
    if not WIN:   # Linux: own nftables table, independent of ufw/firewalld; it goes with switching off
        if not shutil.which("nft"):
            raise RuntimeError("nftables (nft) is missing: staying off, without it DNS could leak past the adapter")
        j.d["nft"] = True
        j.save()
        local4 = ", ".join(STAYS_LOCAL + [k for k in keep if ":" not in k])
        local6 = ", ".join(["fe80::/10", "ff00::/8", "fc00::/7", "::1/128"] + [k for k in keep if ":" in k])
        rules = "\n".join([
            f"table inet {NFT_TABLE} {{",
            " chain out {",
            "  type filter hook output priority 0; policy accept;",
            f'  oifname {{ "lo", "{TUN}" }} accept',
            "  udp dport { 53, 853 } drop",
            "  tcp dport { 53, 853 } drop",
            f"  ip daddr != {{ {local4} }} drop",
            f"  ip6 daddr != {{ {local6} }} drop",
            " }",
            "}", ""])
        r = subprocess.run(["nft", "-f", "-"], input=rules, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise RuntimeError("nft: " + (r.stderr or r.stdout).strip()[:300])
        return
    if ps("@(Get-NetFirewallProfile | Where-Object Enabled -eq $false).Count"):
        raise RuntimeError("the Windows firewall is off: staying off, without it the own internet could leak")
    j.d["fw"] = True
    j.save()
    ranges = ",".join(f"'{r}'" for r in outside_ranges(keep))
    v6 = "'2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'"
    ps(f"$i = @(Get-NetAdapter | Where-Object {{ $_.Name -ne '{TUN}' -and $_.Status -ne 'Not Present' }} | "
       f"Select-Object -ExpandProperty Name); "
       f"New-NetFirewallRule -DisplayName 'BYTE whole device: own internet blocked' -Group '{FW_GROUP}' "
       f"-Direction Outbound -Action Block -InterfaceAlias $i -RemoteAddress @({ranges},{v6}) | Out-Null; "
       f"foreach ($p in 'UDP','TCP') {{ New-NetFirewallRule -DisplayName \"BYTE whole device: DNS outside BYTE blocked ($p)\" "
       f"-Group '{FW_GROUP}' -Direction Outbound -Action Block -InterfaceAlias $i -Protocol $p -RemotePort 53,853 | Out-Null }}",
       timeout=90)


def unblock_own_internet(j=None):
    if not WIN:
        if shutil.which("nft"):
            run(["nft", "delete", "table", "inet", NFT_TABLE])
        return
    if WIN:
        try:
            ps(f"@(Get-NetFirewallRule -Group '{FW_GROUP}' -ErrorAction SilentlyContinue) | Remove-NetFirewallRule")
        except RuntimeError as e:
            log(f"firewall remove: {e}")


def pin_dns(j, iface):
    if WIN:
        run(["netsh", "interface", "ipv4", "set", "dnsservers", f"name={iface}", "source=static", f"address={TUN_GW}",
             "register=none", "validate=no"], check=True)
        j.d["nrpt"] = True
        j.save()
        ps(f"Add-DnsClientNrptRule -Namespace '.' -NameServers '{TUN_GW}' -Comment '{NRPT_COMMENT}'; "
           f"Clear-DnsClientCache")
        return
    if not shutil.which("resolvectl"):
        raise RuntimeError("systemd-resolved is missing: DNS cannot be pinned to the adapter, staying off")
    others, cur = [], None
    for line in run(["resolvectl", "status"]).stdout.splitlines():
        line = line.strip()
        if line.startswith("Link ") and "(" in line:
            cur = line.split("(", 1)[1].rstrip(")")
        elif line.startswith("Protocols:") and "+DefaultRoute" in line and cur != TUN:
            others.append(cur)
    j.d["links_no_default"] = others
    j.save()
    for l in others:
        run(["resolvectl", "default-route", l, "false"])
    run(["resolvectl", "dns", TUN, TUN_GW], check=True)
    run(["resolvectl", "domain", TUN, "~."], check=True)
    run(["resolvectl", "default-route", TUN, "true"])
    run(["resolvectl", "flush-caches"])


def unpin_dns(j):
    if WIN:
        if j.d.get("nrpt"):
            try:
                ps(f"Get-DnsClientNrptRule | Where-Object Comment -eq '{NRPT_COMMENT}' | "
                   f"ForEach-Object {{ Remove-DnsClientNrptRule -Name $_.Name -Force }}; Clear-DnsClientCache")
            except RuntimeError as e:
                log(f"NRPT remove: {e}")
        return
    for l in j.d.get("links_no_default", []):
        run(["resolvectl", "default-route", l, "true"])
    # while on, resolved may have marked the old servers as failing (their port 53 was blocked): start them fresh,
    # otherwise names hang for a while after switching off (Laptop test 22:43: resolvectl query timed out)
    run(["resolvectl", "reset-server-features"])
    run(["resolvectl", "flush-caches"])


def kill_tunnel(j, proc=None):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    elif j.d.get("pid"):   # left over from a crash: only if it is really our tunnel
        if WIN:
            run(["taskkill", "/F", "/FI", f"PID eq {j.d['pid']}", "/FI", "IMAGENAME eq tun2proxy-bin.exe"])
        else:
            try:
                if "tun2proxy" in open(f"/proc/{j.d['pid']}/cmdline").read():
                    os.kill(int(j.d["pid"]), 15)
            except OSError:
                pass


def check_restored():
    """After switching back: is there a default route outside the adapter, and does a name resolve?"""
    out = {}
    try:
        if WIN:
            r = ps("$d = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | "
                   "Sort-Object RouteMetric | Select-Object -First 1; "
                   f"$t = @(Get-NetRoute -DestinationPrefix 0.0.0.0/1 -ErrorAction SilentlyContinue).Count; "
                   f"$n = @(Get-DnsClientNrptRule | Where-Object Comment -eq '{NRPT_COMMENT}').Count; "
                   f"$fw = @(Get-NetFirewallRule -Group '{FW_GROUP}' -ErrorAction SilentlyContinue).Count; "
                   "$ok = $true; try { Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout | Out-Null } "
                   "catch { $ok = $false }; "
                   "[pscustomobject]@{default=\"$($d.InterfaceAlias) via $($d.NextHop)\"; tunnel_routes=$t; "
                   "nrpt=$n; firewall_rules=$fw; dns_ok=$ok} | ConvertTo-Json -Compress")
            out.update(r or {})
        else:
            out["default"] = run(["ip", "route", "show", "default"]).stdout.strip()
            out["tunnel_routes"] = run(["ip", "route", "show", "0.0.0.0/1"]).stdout.count("dev")
            for _ in range(3):   # the first query after switching back may still hit a server being re-probed
                try:
                    out["dns_ok"] = run(["resolvectl", "query", "example.com"], timeout=10).returncode == 0
                except subprocess.TimeoutExpired:
                    out["dns_ok"] = False
                if out["dns_ok"]:
                    break
    except Exception as e:   # noqa: BLE001
        out["error"] = str(e)[:200]
    return out


def tear_down(j, proc=None):
    unblock_own_internet(j)
    unpin_dns(j)
    for prefix, hop, iface, v6 in reversed(j.d.get("routes", [])):
        del_route(prefix, hop, iface, v6)
    kill_tunnel(j, proc)
    try:
        os.remove(JOURNAL)
    except OSError:
        pass


# ------------------------------------------------------------------ the run

def bring_up(on, j):
    port = int(on.get("port", 0))
    if not 1024 <= port < 65536:
        raise RuntimeError("bad SOCKS port")
    bypass = []
    for b in list(on.get("bypass") or [])[:MAX_BYPASS]:
        try:
            bypass.append(str(ipaddress.ip_address(str(b))))
        except ValueError:
            pass
    v6 = has_ipv6_default()
    keep = ways_now(bypass)                       # before any route changes: the way each own link uses now
    exe = os.path.join(HERE, "tun2proxy-bin.exe" if WIN else "tun2proxy-bin")
    cmd = [exe, "--tun", TUN, "--proxy", f"socks5://127.0.0.1:{port}", "--dns", "over-tcp", "--dns-addr", DNS_UP,
           "--max-sessions", "4000", "-v", "warn"] + (["-6"] if v6 else [])
    # no --exit-on-fatal-error: right after switching on every program reconnects at once, and a burst over the session
    # limit must only drop the extra sessions, not end the tunnel (Windows 22:10 test: ended after 12.7 s)
    tun_gone()
    tlog = open(os.path.join(BASE, "tun2proxy.log"), "w")
    proc = subprocess.Popen(cmd, stdout=tlog, stderr=subprocess.STDOUT, cwd=HERE,
                            creationflags=NOWIN if WIN else 0)
    j.d["pid"] = proc.pid
    j.save()
    iface = tun_index(proc)
    for ip, (hop, dev) in keep.items():
        add_route(j, ip + ("/128" if ":" in ip else "/32"), hop, dev, ":" in ip)
    add_route(j, "0.0.0.0/1", TUN_GW if WIN else None, iface)
    add_route(j, "128.0.0.0/1", TUN_GW if WIN else None, iface)
    if v6:
        add_route(j, "::/1", None, iface, True)
        add_route(j, "8000::/1", None, iface, True)
    pin_dns(j, TUN if WIN else iface)
    block_own_internet(j, list(keep) + [b for b in bypass if b not in keep])
    return proc, {"adapter": TUN, "ipv6": v6, "kept": sorted(keep), "dns": f"over TCP through the tunnel ({DNS_UP})"}


def session(on):
    j = Journal()
    j.save()
    state(phase="starting")
    proc = None
    try:
        proc, info = bring_up(on, j)
    except Exception as e:   # noqa: BLE001
        log(f"up failed: {e}")
        tear_down(j, proc)
        state(phase="off", reason="could not switch on", error=str(e)[:300], restored=check_restored())
        return
    since = time.time()
    confirm_s, lease_s = float(on.get("confirm_s", 60)), float(on.get("lease_s", 15))
    deadline = since + confirm_s if confirm_s > 0 else None
    state(phase="on", since=since, confirm_until=deadline, **info)
    log(f"on: {info}")
    reason = None
    lease = os.path.join(REQ, "lease.json")
    while reason is None:
        time.sleep(0.5)
        if take("off") is not None:
            reason = "switched off"
        elif deadline and take("confirm") is not None:
            deadline = None
            state(phase="on", since=since, confirm_until=None, confirmed=True, **info)
        elif deadline and time.time() > deadline:
            reason = f"not confirmed within {int(confirm_s)} s"
        elif proc.poll() is not None:
            reason = "the tunnel ended"
        else:
            try:
                if time.time() - os.path.getmtime(lease) > lease_s:
                    reason = "the app stopped renewing (closed or crashed)"
            except OSError:
                reason = "the app stopped renewing (closed or crashed)"
    state(phase="stopping", reason=reason)
    tear_down(j, proc)
    restored = check_restored()
    state(phase="off", reason=reason, restored=restored, on_s=round(time.time() - since, 1))
    log(f"off: {reason}; restored {restored}")


def main():
    os.makedirs(REQ, exist_ok=True)
    old = Journal.load()
    if old:                                       # a previous run did not finish: undo first
        log("journal found: undoing a run that did not finish")
        tear_down(old)
    unblock_own_internet()                        # firewall rules of a run that did not finish (also without journal)
    if "--cleanup" in sys.argv:
        state(phase="off", reason="cleaned up", restored=check_restored())
        return
    while True:
        on = take("on", ON_FRESH_S)
        if on is None:
            break
        session(on)                               # a new on request during the switch-off is served right away
    if not os.path.exists(STATE):
        state(phase="off")


if __name__ == "__main__":
    if not WIN:                                   # Linux: sudo returns at once, the helper goes on alone
        if os.fork():
            sys.exit(0)
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
    main()
