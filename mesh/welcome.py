"""Welcome page of the own hotspot (owner 11.12. 19:45): whoever joins this device's hotspot finds a small local page
"Get BYTE" with the app to download straight from this device. Nothing online: the server listens only on the
hotspot's own address (Windows Mobile Hotspot 192.168.137.1, Linux hostapd 192.168.72.1, NetworkManager 10.42.0.1),
never on 0.0.0.0, and only while the own hotspot is open. See docs/WELCOME.md.

- Files: the app files in the welcome folder (node config `welcome_dir`, default <data_dir>/welcome) and the node's own
  checked files of the signed release (mesh/update.py), only the newest per platform (Android, Windows, Linux, Linux
  ARM; version from the file name), served by exact name only. GET and HEAD only, no token, nothing written.
- Look (owner 12.12. 08:15): glass, round, slightly 3D, icons, very little text; one big button for the visitor's
  device, the others small below, three points. Everything inline (no fonts or files from outside): works offline.
- Captive portal (owner 11.12. 21:51; 31.12. 22:02 for every BYTE hotspot and the PCs): whoever joins without the
  app gets this page and no free internet. While a BYTE hotspot runs here (open, or «BYTE @name 12345678» with the
  password in its name), a tiny DNS server (UDP 53 on the hotspot address only, class CaptiveDns) answers every A query
  with the hotspot address; the probes (/generate_204, /hotspot-detect.html, /connecttest.txt, /ncsi.txt, ...) get a
  302 to the page, so Android (no 204), iPhone/Mac (no "Success" page), Windows (no "Microsoft Connect Test") and
  Linux (no X-NetworkManager-Status header) open it by themselves. On Windows the system's ICS holds 0.0.0.0:53; a
  socket bound to the hotspot address itself takes the guests' queries first (measured 31.12.2026 on the PC), so the
  portal runs there too. Where the port cannot be bound (Linux without CAP_NET_BIND_SERVICE, dnsmasq on the address)
  `captive` is false with the honest reason; the page is then reached by its address or the QR code in the app.
- The owner's own hotspot that BYTE does not switch (the Windows Mobile Hotspot "Hotspot-24"): the page always, the
  portal only with the switch `captive_foreign` (hotspot.json, POST /api/hotspot). Devices with the app that are linked
  to this node keep their names there: their queries are forwarded to this device's own DNS servers (`system_dns`,
  `CaptiveDns(forward_ok=…)`); every other guest sees the portal.
- Node config `welcome: false` switches it off; `welcome_dns_port` (default 53) and `welcome_dns_upstream` only for tests.
"""
import html
import os
import re
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from . import guestweb, relayways, update

ADDRS = ("192.168.137.1", "192.168.72.1", "10.42.0.1")   # own-hotspot gateway addresses per platform
PORTS = (80, 8480)
PROBE_PORT = 80            # where the systems' probes go: the page must answer there, itself or through a forwarder
PORT80_CACHE_S = 20.0      # the look at port 80 of the hotspot address is repeated at most this often
PORTAL_HEADER = "X-BYTE-Welcome"   # on every probe answer: the look at port 80 knows its own page by it
DNS_FALLBACK_PORT = 8453   # Android (the node runs as the app, no port 53): the app's firewall sends UDP 53 of the guests here
PROBES = ("/generate_204", "/gen_204", "/generate204", "/hotspot-detect.html", "/library/test/success.html",
          "/connecttest.txt", "/ncsi.txt", "/redirect", "/canonical.html", "/success.txt", "/check_network_status.txt",
          "/nm", "/mobile/status.php", "/connectivity-check", "/connectivity-check.html")
# Android/MIUI/phone E: connectivitycheck.gstatic.com, connect.rom.miui.com, connectivitycheck.platform.hicloud.com (all
# /generate_204); Apple: captive.apple.com/hotspot-detect.html; Windows: msftconnecttest.com/connecttest.txt, msftncsi.com
# /ncsi.txt; Firefox: detectportal.firefox.com/success.txt, /canonical.html; NetworkManager: connectivity-check.ubuntu.com/
# (expects the header X-NetworkManager-Status: online, which no page here sends). Every other name lands on the page too.
FORWARD_TIMEOUT_S = 1.5   # one upstream DNS server's time to answer a forwarded query
FORWARD_MAX = 24          # forwarded queries in flight at once; above that a known device's query is answered like a guest's
UPSTREAM_REFRESH_S = 300  # how long the device's own DNS servers are kept before they are read again
KINDS = (  # part of the file name -> (platform hint matched against the User-Agent, label); first match wins
    (".apk", "android", "Android"),
    ("armv7", "arm", "Linux ARM"),
    ("windows", "windows", "Windows"),
    (".exe", "windows", "Windows"),
    ("x86_64", "linux", "Linux"),
    ("linux", "linux", "Linux"),
)
ORDER = ("android", "windows", "linux", "arm")
UPDATE_KINDS = {"android": ("android", "Android"), "windows": ("windows", "Windows"), "linux": ("linux", "Linux"),
                "linux-armv7": ("arm", "Linux ARM")}   # mesh/update.py PLATFORMS
VERSION = re.compile(r"(?<![\d.])(\d+)\.(\d+)(?!\d|\.\d)")


def kind_of(name):
    """(label, hint) of an app file by its name; ("", "") for anything else (not offered)."""
    low = name.lower()
    for part, hint, label in KINDS:
        if part in low:
            return label, hint
    return "", ""


def version_of(name):
    """"0.10" from "byte-app-0.10-windows.exe", "" without a version in the name."""
    m = VERSION.search(name)
    return f"{int(m.group(1))}.{int(m.group(2))}" if m else ""


def _vkey(v):
    return tuple(int(x) for x in v.split(".")) if v else (-1, -1)


def files_in(folder):
    """[(name, size, label, hint, version, path)] of the app files in the folder, sorted; hidden and other files left out."""
    try:
        names = sorted(n for n in os.listdir(folder) if not n.startswith(".") and os.path.isfile(os.path.join(folder, n)))
    except OSError:
        return []
    out = []
    for n in names:
        label, hint = kind_of(n)
        if hint:
            full = os.path.join(folder, n)
            out.append((n, os.path.getsize(full), label, hint, version_of(n), full))
    return out


def update_files(updates):
    """The node's own checked files of the signed releases (mesh/update.py local_file), as files_in entries: per platform
    the newest version this node really HOLDS. The target release first; when its file is not here yet (the node has not
    downloaded the new release, a phone has not installed it: phone B right after the 0.114 release said «No app on this
    device yet» with byte-android-113.apk lying there, task 5b74) the newest older version with a checked file."""
    out = []
    body = getattr(updates, "body", None)
    if not body:
        return out
    versions = getattr(updates, "versions", None) or {}
    target = getattr(updates, "target", None)
    older = sorted((vid for vid in versions if vid != target and versions[vid].get("b")), reverse=True)
    held = held_files(updates)
    for platform, (hint, label) in UPDATE_KINDS.items():
        found = False
        for vid in [None] + older:   # None = the target (local_file's default)
            try:
                path = updates.local_file(platform) if vid is None else updates.local_file(platform, vid)
            except Exception:   # noqa: BLE001
                path = None
            if path and os.path.isfile(path):
                v = update.version_name((body if vid is None else versions[vid]["b"])["latest_app"])
                out.append((os.path.basename(path), os.path.getsize(path), label, hint, v, path))
                found = True
                break
        if not found and platform in held:
            out.append(held[platform])
    return out


HELD_NAME = re.compile(r"byte-(android|windows|linux|linux-armv7)-(\d+)\.(apk|zip)")


def held_files(updates):
    """Checked files this node holds whose manifest it no longer keeps (mesh/update.py keeps only the newest manifest per
    publisher, `_forget`, so `local_file` cannot verify an older version any more): the complete downloads in
    <data_dir>/update (the final name `byte-<platform>-<code>.<apk|zip>` is written only after the SHA check against the
    signed manifest, `os.replace` of the `.mesh.part`) and, on Android, the APK this app runs (installed by the owner,
    the version this app reports). {platform: files_in entry}, the highest version code per platform. Phone B right after
    the 0.114 release (task 5b74): manifest 114 known, byte-android-113.apk lying there -> offer 0.113."""
    best = {}
    d = getattr(updates, "data_dir", None)
    if d:
        folder = os.path.join(d, "update")
        try:
            names = os.listdir(folder)
        except OSError:
            names = []
        for n in names:
            m = HELD_NAME.fullmatch(n)
            if not m or m.group(1) not in UPDATE_KINDS:
                continue
            platform, code = m.group(1), int(m.group(2))
            if (platform == "android") != (m.group(3) == "apk"):
                continue
            full = os.path.join(folder, n)
            if os.path.isfile(full) and (platform not in best or code > best[platform][0]):
                best[platform] = (code, full)
    if getattr(updates, "platform", None) == "android":
        apk = update.installed_apk()
        if apk and os.path.isfile(apk) and ("android" not in best or update.APP_VERSION > best["android"][0]):
            best["android"] = (update.APP_VERSION, apk)
    out = {}
    for platform, (code, full) in best.items():
        hint, label = UPDATE_KINDS[platform]
        name = os.path.basename(full)
        if name == "base.apk":
            name = f"byte-android-{update.APP_VERSION_NAME}.apk"   # the running app, under a telling name
        out[platform] = (name, os.path.getsize(full), label, hint, update.version_name(code), full)
    return out


def newest(files):
    """Only the newest file per platform (version in the name, then the newer file), in the fixed order of ORDER."""
    best = {}
    for f in files:
        k = (_vkey(f[4]), os.path.getmtime(f[5]) if os.path.exists(f[5]) else 0)
        if f[3] not in best or k > best[f[3]][0]:
            best[f[3]] = (k, f)
    return [best[h][1] for h in ORDER if h in best]


def visitor(agent):
    """Platform hint of the visitor's device from the User-Agent ("" = unknown)."""
    a = (agent or "").lower()
    if "iphone" in a or "ipad" in a:
        return "ios"
    if "android" in a:
        return "android"
    if "windows" in a:
        return "windows"
    if "linux" in a:
        return "arm" if ("arm" in a or "aarch64" in a) else "linux"
    return ""


ICONS = {  # inline SVG, 24x24: nothing from outside, the page works offline
    "android": '<path d="M5 16a7 7 0 0 1 14 0z" fill="currentColor"/><path d="M8 6.5 6.6 4.2M16 6.5l1.4-2.3"/>'
               '<circle cx="9.3" cy="12.4" r="1" fill="#4a63e8" stroke="none"/><circle cx="14.7" cy="12.4" r="1" fill="#4a63e8" stroke="none"/>',
    "windows": '<path d="M4 5.5 11 4.5v7H4zM13 4.2 20 3v8.5h-7zM4 12.5h7v7L4 18.5zM13 12.5h7V21l-7-1.2z" fill="currentColor" stroke="none"/>',
    "linux": '<rect x="3" y="4" width="18" height="16" rx="4"/><path d="m7.5 10 3 2.5-3 2.5M12.5 15.5h4"/>',
    "arm": '<rect x="6.5" y="6.5" width="11" height="11" rx="3"/><path d="M9.5 3v3.5M14.5 3v3.5M9.5 17.5V21M14.5 17.5V21M3 9.5h3.5M3 14.5h3.5M17.5 9.5H21M17.5 14.5H21"/>',
    "down": '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    "talk": '<path d="M4 6.5A2.5 2.5 0 0 1 6.5 4h11A2.5 2.5 0 0 1 20 6.5v7a2.5 2.5 0 0 1-2.5 2.5H10l-4.5 4v-4A2.5 2.5 0 0 1 4 13.5z"/><path d="M8 9h8M8 12.5h5"/>',
    "switch": '<rect x="2.5" y="7" width="19" height="10" rx="5"/><circle cx="16.5" cy="12" r="3.2" fill="currentColor"/>',
    "lock": '<rect x="4.5" y="10.5" width="15" height="10" rx="3"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/><circle cx="12" cy="15.5" r="1.3" fill="currentColor"/>',
    "globe": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 3 3 14 0 17M12 3.5c-3 3-3 14 0 17"/>',
}
LOGO = ('<svg viewBox="22 24 78 78" width="46" height="46" aria-hidden="true"><g fill="none" stroke="#5B7CFA" stroke-width="6.2" '
        'stroke-linecap="round"><path d="M34 46 Q 60 26 88 42"/><path d="M88 42 Q 90 72 62 88"/><path d="M62 88 Q 34 76 34 46"/></g>'
        '<circle cx="34" cy="46" r="9.5" fill="#fff"/><circle cx="88" cy="42" r="9.5" fill="#fff"/><circle cx="62" cy="88" r="9.5" fill="#fff"/>'
        '<circle cx="34" cy="46" r="6.4" fill="#5B7CFA"/><circle cx="88" cy="42" r="6.4" fill="#4FE3B0"/><circle cx="62" cy="88" r="6.4" fill="#5B7CFA"/></svg>')
# The three points (owner 12.12. 08:15): device to device, control first, private; no internet, prices only in BYTE.
# Relaying: the page says what the code does. relayways.DEFAULT_ON is the factory setting the node uses (owner 12.12.
# 08:31: off until the owner switches it on, built by task 916c); without it relaying runs from the start (pause_relay
# unset, app settings.share true) and the page says that.
# owner 12.12. 08:41: the app asks once at its first start («Pass data on and earn BYTE?», Yes and 1 % chosen); without
# that answer the device never relays.
RELAY_TEXT = {False: "At the first start the app asks if you pass data on and earn BYTE, at a price in BYTE you set. Change it any time.",
              True: "Passing data on for others earns BYTE. On from the start, off with one tap, at your price."}


def relay_default_on():
    return bool(getattr(relayways, "DEFAULT_ON", True))


INTERNET_TEXT = ("This hotspot gives no internet by itself. With the app you reach the internet through BYTE devices "
                 "that share theirs, paid per byte in BYTE.")   # owner 21.12.2026 18:39: guests only through BYTE


def relay_points():
    return (
        ("talk", "Messages, calls, files, pages", "Device to device over Wi-Fi, Bluetooth or cable."),
        ("globe", "Internet through BYTE", INTERNET_TEXT),
        ("switch", "You decide", RELAY_TEXT[relay_default_on()]),
        ("lock", "Private", "Encrypted. Devices in between cannot read it."),
    )


CSS = """*{box-sizing:border-box}html{color-scheme:dark}
body{margin:0;min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;overflow-x:hidden;
font:16px/1.35 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#EEF2FA;background:#101633}
body:before,body:after{content:"";position:fixed;z-index:-1;width:80vmax;height:80vmax;border-radius:50%;pointer-events:none}
body:before{top:-38vmax;left:-30vmax;background:radial-gradient(circle,rgba(91,124,250,.55),transparent 62%)}
body:after{bottom:-42vmax;right:-34vmax;background:radial-gradient(circle,rgba(79,227,176,.32),transparent 62%)}
main{width:100%;max-width:430px;margin:14px;padding:26px 18px 18px;border-radius:34px;text-align:center;
background:linear-gradient(160deg,rgba(255,255,255,.15),rgba(255,255,255,.05));border:1px solid rgba(255,255,255,.18);
box-shadow:0 26px 60px rgba(2,6,18,.55),inset 0 1px 0 rgba(255,255,255,.28);backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px)}
svg.i{width:24px;height:24px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.logo{width:78px;height:78px;margin:0 auto 12px;border-radius:50%;display:grid;place-items:center;
background:radial-gradient(circle at 35% 28%,#34459c,#151d48 72%);
box-shadow:0 12px 26px rgba(0,0,0,.45),inset 0 2px 3px rgba(255,255,255,.28),inset 0 -5px 10px rgba(0,0,0,.4)}
h1{margin:0;font-size:31px;letter-spacing:-.4px}
.sub{margin:4px 0 20px;color:rgba(238,242,250,.66);font-size:15px}
.big{display:flex;align-items:center;gap:14px;padding:14px 22px 14px 14px;border-radius:999px;text-decoration:none;color:#fff;text-align:left;
background:linear-gradient(180deg,#86a0ff 0%,#5B7CFA 52%,#4a63e8 100%);
box-shadow:0 14px 30px rgba(91,124,250,.45),inset 0 2px 0 rgba(255,255,255,.5),inset 0 -4px 0 rgba(16,22,51,.22);transition:transform .12s}
.big:active,.s:active{transform:translateY(2px) scale(.99)}
.big .ic{width:54px;height:54px;flex:none;border-radius:50%;display:grid;place-items:center;background:rgba(255,255,255,.22);
box-shadow:inset 0 1px 0 rgba(255,255,255,.45),0 4px 10px rgba(16,22,51,.25)}
.big .ic svg.i{width:28px;height:28px}
.big b{display:block;font-size:19px}.big small{opacity:.85;font-size:13px}
.big .dl{margin-left:auto;opacity:.9}
.more{display:grid;grid-template-columns:repeat(auto-fit,minmax(88px,1fr));gap:10px;margin-top:12px}
.more.four{grid-template-columns:repeat(2,1fr)}@media (min-width:700px){.more.four{grid-template-columns:repeat(4,1fr)}}
.s{display:flex;flex-direction:column;align-items:center;gap:5px;padding:12px 6px 10px;border-radius:24px;text-decoration:none;color:#EEF2FA;
background:linear-gradient(180deg,rgba(255,255,255,.13),rgba(255,255,255,.04));border:1px solid rgba(255,255,255,.14);
box-shadow:0 8px 18px rgba(2,6,18,.35),inset 0 1px 0 rgba(255,255,255,.22);transition:transform .12s}
.s .ic{width:40px;height:40px;border-radius:50%;display:grid;place-items:center;color:#A9B8FF;background:rgba(91,124,250,.16);
box-shadow:inset 0 1px 0 rgba(255,255,255,.2)}
.s .ic circle[fill="#4a63e8"]{fill:#26357F}
.s b{font-size:13px;font-weight:600}.s small{font-size:11px;color:rgba(238,242,250,.5)}
.none,.ios{color:rgba(238,242,250,.6);font-size:14px;margin:6px 0 0}
ul{list-style:none;margin:22px 0 0;padding:0;display:grid;gap:10px;text-align:left}
li{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:22px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08)}
li .ic{width:42px;height:42px;flex:none;border-radius:50%;display:grid;place-items:center;color:#101633;
background:linear-gradient(180deg,#8ff0cd,#4FE3B0);box-shadow:0 6px 14px rgba(79,227,176,.3),inset 0 2px 0 rgba(255,255,255,.55),inset 0 -3px 0 rgba(16,22,51,.15)}
li b{display:block;font-size:15px}li small{display:block;font-size:13px;color:rgba(238,242,250,.62)}
.find{display:flex;gap:8px;margin:18px 0 0}.find input{flex:1;min-width:0;padding:12px 16px;border-radius:999px;border:1px solid rgba(255,255,255,.18);
background:rgba(255,255,255,.08);color:#EEF2FA;font:inherit;outline:none}.find button{padding:0 18px;border-radius:999px;border:0;color:#fff;font:inherit;font-weight:600;
background:linear-gradient(180deg,#86a0ff,#4a63e8)}
.pages{margin-top:14px;display:grid;gap:8px;text-align:left}.pages h2{margin:8px 0 0;font-size:14px;color:rgba(238,242,250,.6);font-weight:600}
.pages a,.pages .r{display:block;padding:10px 14px;border-radius:20px;text-decoration:none;color:#EEF2FA;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.1)}
.pages b{display:block;font-size:15px}.pages small{display:block;font-size:12px;color:rgba(238,242,250,.55)}.pages .r{opacity:.8}
footer{margin-top:16px;font-size:12px;color:rgba(238,242,250,.42)}
@media (min-width:700px){main{max-width:470px;padding:34px 30px 22px}h1{font-size:34px}}"""


def icon(name):
    return f'<svg class="i" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


def site_link(x):
    sub = html.escape(x["name"] or "BYTE page")
    return f'<a href="/site/{html.escape(x["sid"])}/"><b>{html.escape(x["title"])}</b><small>{sub}</small></a>'


def shell(title, body):
    """A small page in the look of the welcome page (search results, «not on this device»)."""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#101633"><title>{html.escape(title)}</title><style>{CSS}</style></head><body><main>
<div class="logo">{LOGO}</div>{body}<footer><a href="/" style="color:inherit">Get BYTE</a> · from this device</footer></main></body></html>"""


APP_NEEDED = ("This page is not on this device. With the BYTE app it comes over BYTE from the device that has it, "
              "paid per byte in BYTE.")


def search_page(q, hits):
    form = (f'<form class="find" action="/search" method="get"><input name="q" type="search" value="{html.escape(q)}" '
            'maxlength="100" autocomplete="off"><button>Search</button></form>')
    rows = []
    for h in hits:
        if h["site"]:
            rows.append(f'<a href="/site/{html.escape(h["site"]["sid"])}/"><b>{html.escape(h["title"])}</b><small>{html.escape(h["text"])}</small></a>')
        else:
            rows.append(f'<div class="r"><b>{html.escape(h["title"])}</b><small>{html.escape(h["text"])}</small><small>In the app</small></div>')
    if not q.strip():
        note = ""
    elif not hits:
        note = '<p class="none">Nothing found on this device.</p>'
    else:
        note = ""
    foot = f'<p class="none">{html.escape(APP_NEEDED)}</p>' if any(not h["site"] for h in hits) or (q.strip() and not hits) else ""
    return shell("Search", f'<h1>Search</h1>{form}{note}<div class="pages">{"".join(rows)}</div>{foot}')


def page(files, agent="", sites=()):
    """The welcome page as HTML: one big button for the visitor's device, the other platforms small below it, three
    points with icons. Only the newest file per platform; no device or network names on the page."""
    files = newest(files)
    mine = visitor(agent)
    big = next((f for f in files if f[3] == mine), None)

    def meta(f):
        return html.escape(" · ".join(x for x in (f[4], f"{f[1] / 1e6:.1f} MB") if x))

    def href(f):
        return f'/dl/{html.escape(f[0])}'

    top = (f'<a class="big" href="{href(big)}" download><span class="ic">{icon(big[3])}</span><span><b>Get for {html.escape(big[2])}</b>'
           f'<small>{meta(big)}</small></span><span class="dl">{icon("down")}</span></a>') if big else ""
    small = "".join(f'<a class="s" href="{href(f)}" download><span class="ic">{icon(f[3])}</span><b>{html.escape(f[2])}</b>'
                    f'<small>{meta(f)}</small></a>' for f in files if f is not big)
    if not files:
        top = '<p class="none">No app on this device yet.</p>'
    elif mine == "ios":
        top = '<p class="ios">No iPhone app yet.</p>'
    points = "".join(f'<li><span class="ic">{icon(i)}</span><span><b>{t}</b><small>{d}</small></span></li>' for i, t, d in relay_points())
    n = sum(f is not big for f in files)
    find = ('<form class="find" action="/search" method="get"><input name="q" type="search" placeholder="Search BYTE pages" '
            'autocomplete="off" maxlength="100"><button>Search</button></form>')
    here = ('<div class="pages"><h2>Pages on this device</h2>' + "".join(site_link(x) for x in sites) + '</div>') if sites else ""
    more = f'<div class="more{" four" if n == 4 else ""}">{small}</div>' if small else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#101633"><title>Get BYTE</title><style>{CSS}</style></head><body><main>
<div class="logo">{LOGO}</div><h1>Get BYTE</h1><p class="sub">Private, encrypted, device to device.</p>
{top}{more}
{find}{here}
<ul>{points}</ul>
<footer>From this device · no account · no store</footer></main></body></html>"""


# ---------- captive DNS (pure Python, no dnsmasq) ----------
def dns_answer(query: bytes, ip: str):
    """Reply to one DNS query: every A question (class IN) is answered with `ip` (TTL 10 s); any other question type
    gets an empty NOERROR answer (no AAAA: phones then use the IPv4 address). Not a query or malformed: None."""
    if len(query) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", query[:6])
    if flags & 0x8000 or qd < 1 or (flags >> 11) & 0xF != 0:   # a response, no question, or not a standard query
        return None
    i, labels = 12, 0
    while True:
        if i >= len(query):
            return None
        n = query[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or labels > 127:     # no compression in a question
            return None
        i += 1 + n
        labels += 1
    if i + 4 > len(query):
        return None
    qtype, qclass = struct.unpack(">HH", query[i:i + 4])
    question = query[12:i + 4]
    a_answer = qtype == 1 and qclass == 1
    head = struct.pack(">HHHHHH", qid, 0x8480 | (flags & 0x0100), 1, 1 if a_answer else 0, 0, 0)
    body = question
    if a_answer:
        body += struct.pack(">HHHIH", 0xC00C, 1, 1, 10, 4) + socket.inet_aton(ip)
    return head + body


DEAD_ERRORS = 20          # accept()/recvfrom() errors in a row: the bound address is gone (hotspot closed), the socket is dead
ERROR_PAUSE_S = 0.25      # a breath after a failed accept()/recvfrom(): never a hot loop on a dead socket


def addr_present(addr: str) -> bool:
    """Is this address still on the device? A bind to it with port 0 says so (EADDRNOTAVAIL otherwise)."""
    if addr in ("127.0.0.1", "::1"):
        return True
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((addr, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


class _Server(ThreadingHTTPServer):
    """The welcome page server, and it notices when its own address has gone. Task 5194 (24.12.2026): phone B's node
    opened the page on the hotspot address 192.168.200.160; the hotspot closed, the address went, and the kernel reported
    the listening socket as readable-with-error for ever (POLLERR|POLLHUP): socketserver's serve_forever then called
    accept() (EINVAL) in a hot loop, 100 % of one core for 13 hours, measured with strace on the phone (5'600 syscalls a
    second). Now a failed accept() takes a short breath, and DEAD_ERRORS in a row end serve_forever (`dead`); the owner
    (Welcome.sync, every hotspot tick) closes the dead server and opens the page again on an address that exists."""

    allow_reuse_address = True

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.errors, self.dead = 0, False

    def get_request(self):
        try:
            r = super().get_request()
        except OSError:
            self.errors += 1
            time.sleep(ERROR_PAUSE_S)
            raise
        self.errors = 0
        return r

    def service_actions(self):
        if self.errors >= DEAD_ERRORS and not self.dead:
            self.dead = True
            self._BaseServer__shutdown_request = True   # ends serve_forever without another thread


def dns_servfail(query: bytes):
    """SERVFAIL for a query whose forwarding failed (the known device asks again or another server); None for junk."""
    if len(query) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", query[:6])
    return struct.pack(">HHHHHH", qid, 0x8182 | (flags & 0x0100), qd, 0, 0, 0) + query[12:]


def _ipv4(s: str) -> bool:
    try:
        socket.inet_aton(s)
    except OSError:
        return False
    return s.count(".") == 3


def _uplink_ip():
    """The local address this device would send from towards the internet (no packet leaves: a UDP connect only)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 53))   # TEST-NET-1: routed like the internet, never answered, never sent to
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _windows_dns():
    """[(servers, is_the_uplink_interface)] per interface from the registry (locale-free, no ipconfig to parse)."""
    import winreg   # noqa: PLC0415  (Windows only)
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    up = _uplink_ip()
    out = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                with winreg.OpenKey(root, name) as k:
                    vals = {}
                    for v in ("NameServer", "DhcpNameServer", "IPAddress", "DhcpIPAddress"):
                        try:
                            vals[v] = winreg.QueryValueEx(k, v)[0]
                        except OSError:
                            pass
            except OSError:
                continue
            servers = []
            for v in ("NameServer", "DhcpNameServer"):   # the static entry first, then what DHCP gave
                servers += [x for x in re.split(r"[ ,;]+", str(vals.get(v, "") or "").strip()) if x]
            if not servers:
                continue
            own = vals.get("IPAddress") or []
            own = list(own) if isinstance(own, (list, tuple)) else [str(own)]
            own.append(str(vals.get("DhcpIPAddress", "")))
            out.append((servers, bool(up) and up in own))
    return out


def system_dns(exclude=()):
    """The DNS servers this device itself uses, for the forwarded queries of known devices: Windows from the registry (the
    interface towards the internet first), elsewhere /etc/resolv.conf (systemd-resolved's 127.0.0.53 included: it works
    from this device). Never one of `exclude` (the hotspot's own address). IPv4 only, at most four."""
    found = []
    try:
        if sys.platform == "win32":
            per = _windows_dns()
            for servers, uplink in sorted(per, key=lambda t: not t[1]):
                found += servers
        else:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
                for line in f:
                    p = line.split()
                    if len(p) >= 2 and p[0] == "nameserver":
                        found.append(p[1])
    except Exception:   # noqa: BLE001
        pass
    out = []
    for s in found:
        if _ipv4(s) and s not in out and s not in exclude and not s.startswith("0."):
            out.append(s)
    return out[:4]


class CaptiveDns:
    """UDP DNS server on one address: every name points to that address (the welcome page). Never on 0.0.0.0.
    `dead` after DEAD_ERRORS receive errors in a row (the address went away): the owner closes and reopens it.
    forward_ok(src_ip) -> True: this guest is a known device (it has the app and is linked to this node); its query is
    forwarded to one of `upstream` [(host, port)] (this device's own DNS servers), the answer goes back unchanged, so the
    owner's own devices keep their names on the owner's hotspot. Without forward_ok or upstream everybody is a guest."""

    def __init__(self, addr, port=53, answer_ip=None, forward_ok=None, upstream=None):
        if addr in ("0.0.0.0", "", "::"):
            raise ValueError("the captive DNS listens only on the hotspot address")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind((addr, port))     # OSError when the port is taken (dnsmasq, no right to it) or the address is not here
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.5)
        self.addr, self.port = self.sock.getsockname()
        self.ip = answer_ip or addr
        self.forward_ok = forward_ok
        self.upstream = [tuple(u) if isinstance(u, (list, tuple)) else (str(u), 53) for u in (upstream or [])]
        self.running = True
        self.answered, self.forwarded, self.forward_failed = 0, 0, 0
        self.inflight = threading.Semaphore(FORWARD_MAX)
        self.errors, self.dead = 0, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self.running:
            try:
                q, src = self.sock.recvfrom(1500)
            except socket.timeout:
                self.errors = 0
                continue
            except OSError:
                if not self.running:
                    return
                self.errors += 1   # a socket whose address went away fails at once, every time: breathe, then give up
                if self.errors >= DEAD_ERRORS:
                    self.dead = True
                    self.close()
                    return
                time.sleep(ERROR_PAUSE_S)
                continue
            self.errors = 0
            if self.upstream and self.forward_ok is not None and len(q) >= 12 and self._known(src[0]) and self.inflight.acquire(blocking=False):
                threading.Thread(target=self._forward, args=(q, src), daemon=True).start()
                continue
            r = dns_answer(q, self.ip)
            if r:
                try:
                    self.sock.sendto(r, src)
                    self.answered += 1
                except OSError:
                    pass

    def _known(self, ip):
        try:
            return bool(self.forward_ok(ip))
        except Exception:   # noqa: BLE001
            return False

    def _forward(self, q, src):
        """One known device's query to the first upstream server that answers; SERVFAIL when none does."""
        try:
            for server in list(self.upstream):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(FORWARD_TIMEOUT_S)
                try:
                    s.sendto(q, server)
                    while True:
                        r, frm = s.recvfrom(4096)
                        if r[:2] == q[:2]:   # the answer to this very query (same id)
                            break
                except (socket.timeout, OSError):
                    continue
                finally:
                    s.close()
                try:
                    self.sock.sendto(r, src)
                    self.forwarded += 1
                except OSError:
                    pass
                return
            self.forward_failed += 1
            r = dns_servfail(q)
            if r:
                try:
                    self.sock.sendto(r, src)
                except OSError:
                    pass
        finally:
            self.inflight.release()

    def close(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


class Welcome:
    def __init__(self, node):
        self.node = node
        cfg = getattr(node, "cfg", {}) or {}
        self.on_cfg = cfg.get("welcome", True) is not False
        self.folder = cfg.get("welcome_dir") or os.path.join(node.data_dir, "welcome")
        self.addrs = tuple(cfg.get("welcome_addrs") or ADDRS)
        self.ports = tuple(cfg.get("welcome_ports") or PORTS)
        self.dns_port = int(cfg.get("welcome_dns_port", 53))
        self.server, self.url, self.error = None, None, ""
        self.addr = None
        self.dns = None
        self.captive_reason = "The own hotspot is closed."
        self.captive_external = False   # Android with root: the app redirects the guests' DNS and HTTP to the page
        self.hint = None                # the address the app named for its hotspot
        self.forward = None             # known-device test for the owner's hotspot (hotspot.py), None = everybody is a guest
        self.no_captive_reason = None   # the caller's line while the page runs without the portal (Android without root)
        self.upstream_cfg = cfg.get("welcome_dns_upstream")   # tests: [(host, port)] instead of the device's own servers
        self.upstream, self.upstream_t = [], 0.0
        self.probe_port = int(cfg.get("welcome_probe_port", PROBE_PORT))   # tests: a forwarder on a free port instead of 80
        self._port80 = (0.0, False)     # (when looked, port 80 of the hotspot address answers with this page)
        self.lock = threading.Lock()

    def files(self):
        """The offered files: the newest per platform from the welcome folder and the node's checked release files."""
        return newest(files_in(self.folder) + update_files(getattr(self.node, "updates", None)))

    def port(self):
        """The TCP port the page listens on (None while closed)."""
        try:
            return self.server.server_address[1] if self.server is not None else None
        except (AttributeError, IndexError, TypeError):
            return None

    def port80_ours(self):
        """True when port 80 of the hotspot address answers a probe with THIS page: the page sits there itself, or
        another program forwards the port here (the PC 31.12.2026: Windows' portproxy holds 0.0.0.0:80 for another site,
        a second rule sends 192.168.137.1:80 to the page on 8480). Looked at most every PORT80_CACHE_S seconds."""
        if self.server is None or not self.addr:
            return False
        if self.port() == self.probe_port:
            return True
        now = time.time()
        if now - self._port80[0] < PORT80_CACHE_S:
            return self._port80[1]
        ours = False
        try:
            c = socket.create_connection((self.addr, self.probe_port), timeout=1.5)
            try:
                c.settimeout(1.5)
                c.sendall(b"GET " + PROBES[0].encode() + b" HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n")
                data = b""
                while len(data) < 8192 and b"\r\n\r\n" not in data:
                    chunk = c.recv(2048)
                    if not chunk:
                        break
                    data += chunk
            finally:
                c.close()
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            first = head.split("\r\n", 1)[0]
            ours = first.startswith("HTTP/1.") and " 302 " in first + " " and PORTAL_HEADER.lower() + ":" in head.lower()
        except (OSError, ValueError):
            ours = False
        self._port80 = (now, ours)
        return ours

    def state(self):
        captive = self.dns is not None or (self.server is not None and self.captive_external)
        d = self.dns
        port = self.port()
        # self_opening: the page really opens by itself. The probes of Android, iPhone/Mac, Windows and Linux go to PORT 80
        # of the name they ask for, so the captive DNS alone is not enough: the page must sit on port 80 of the hotspot
        # address (or the app's firewall sends port 80 here, Android with root). On the PC 31.12.2026 Caddy and the IP
        # Helper service (http.sys) held 0.0.0.0:80 exclusively: the DNS caught the guests' names, the probe met Caddy's 404.
        # Since 0.182 the node looks for itself: a probe to port 80 of the hotspot address that comes back as this page
        # (its header) counts too, so a forwarder of the system (Windows portproxy 192.168.137.1:80 -> 8480) is enough.
        probe_ok = self.captive_external or self.port80_ours()
        self_opening = bool(captive and probe_ok and self.server is not None)
        reason = "" if self_opening or not captive else (
            f"The names point here, but port 80 on {self.addr} is held by another program (the page sits on {port}); the "
            f"systems' probes go to port 80, so the page does not open by itself here. Free port 80 on that address, "
            f"forward it to port {port}, or guests open {self.url} themselves.")
        return {"on": self.server is not None, "url": self.url, "addr": self.addr, "port": port, "files": len(self.files()), "error": self.error,
                "captive": captive, "captive_reason": reason if captive else self.captive_reason,
                "self_opening": self_opening,
                "probe_port_ours": bool(probe_ok and self.server is not None),   # port 80 of the address reaches the page
                "dns_port": d.port if d is not None else None,
                # the owner's hotspot: known devices (the app, linked here) keep their names through this device's servers
                "forwarding": bool(d is not None and d.forward_ok is not None and d.upstream),
                "upstream": list(d.upstream and [u[0] for u in d.upstream] or []) if d is not None else [],
                "answered": d.answered if d is not None else 0, "forwarded": d.forwarded if d is not None else 0}

    def _upstream(self):
        if self.upstream_cfg:
            return [tuple(u) for u in self.upstream_cfg]
        if time.time() - self.upstream_t > UPSTREAM_REFRESH_S:
            self.upstream = [(s, 53) for s in system_dns(exclude=(self.addr,) + tuple(self.addrs))]
            self.upstream_t = time.time()
        return self.upstream

    def sync(self, own_hotspot_open: bool, captive: bool = False, addr=None, captive_external: bool = False, forward=None, reason=None):
        """Start while the own hotspot is open (and an own-hotspot address exists here), stop when it closes.
        captive = the captive DNS runs too: every BYTE hotspot here (open or with the password in its name), or the
        owner's own hotspot with its portal switch on. addr = the hotspot's address when the app knows it (Android);
        captive_external = the app itself sends the guests' DNS and HTTP here (root); forward(ip) -> bool = known-device
        test on the owner's hotspot: those keep their names (forwarded to this device's DNS servers), guests see the portal.
        reason = the caller's honest line for `captive_reason` while the page runs without the portal (Android without root)."""
        with self.lock:
            want = self.on_cfg and own_hotspot_open
            self.no_captive_reason = reason
            if self.dns is not None and (forward is None) != (self.dns.forward_ok is None):
                self.dns.close()      # the hotspot changed its kind (BYTE's own <-> the owner's): the DNS reopens with the right rule
                self.dns = None
            self.forward = forward
            if addr and addr != self.hint:
                self.hint = addr
                if self.server is not None and self.addr != addr:
                    self._stop()      # the hotspot moved to another address: listen there
            if not own_hotspot_open:
                self.hint = None
            if self.server is not None and (getattr(self.server, "dead", False) or not addr_present(self.addr)):
                # the address the page listens on is gone (the hotspot closed, the phone moved to another network):
                # close it before it spins (task 5194), and open it again below on an address that exists
                self._stop("Welcome page closed: its address is gone")
            if self.dns is not None and getattr(self.dns, "dead", False):
                self.dns = None
                self._event("Captive portal off: its address is gone")
            self.captive_external = bool(captive_external) and want
            if want and self.server is None:
                self._start()
            elif not want and self.server is not None:
                self._stop()
            self._sync_dns(want and self.server is not None and captive, own_hotspot_open)

    def _sync_dns(self, want, own_open):
        if want and self.dns is None:
            ports = (self.dns_port,) + ((DNS_FALLBACK_PORT,) if self.captive_external and self.dns_port != 0 else ())
            err = None
            upstream = self._upstream() if self.forward is not None else []
            for port in ports:
                try:
                    self.dns = CaptiveDns(self.addr, port, forward_ok=self.forward, upstream=upstream)
                    self.captive_reason = ""
                    known = (" · known devices keep their names via " + ", ".join(u[0] for u in upstream)) if self.forward is not None and upstream else \
                            (" · no DNS server of this device found, known devices see the portal too") if self.forward is not None else ""
                    self._event(f"Captive portal on: every name points to {self.addr}" + (f" (DNS on port {self.dns.port})" if self.dns.port != 53 else "") + known)
                    return
                except OSError as e:
                    err = e
            self.captive_reason = (f"Port {self.dns_port} on {self.addr} cannot be bound (another DNS holds it, e.g. dnsmasq, or "
                                   f"this process has no right to a port below 1024: Linux needs CAP_NET_BIND_SERVICE): {err.strerror or err}")
        elif not want:
            if self.dns is not None:
                self.dns.close()
                self.dns = None
                self._event("Captive portal off")
            if not self.on_cfg:
                self.captive_reason = "The welcome page is switched off."
            elif not own_open:
                self.captive_reason = "The own hotspot is closed."
            elif self.server is None:
                self.captive_reason = self.error or "The welcome page is not running."
            else:
                self.captive_reason = self.no_captive_reason or (
                    "Only on a BYTE hotspot, or on this device's own hotspot with «Portal» switched on: "
                    "this hotspot is the device's own and keeps the system's DNS.")

    def _start(self):
        w = self
        addrs = ((self.hint,) if self.hint else ()) + tuple(a for a in self.addrs if a != self.hint)
        for addr in addrs:
            for port in self.ports:
                try:
                    srv = _Server((addr, port), _handler(w))
                except OSError:
                    continue   # address not on this device, or port taken
                srv.daemon_threads = True
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                port = srv.server_address[1]
                self.server, self.url, self.error = srv, f"http://{addr}" + ("" if port == 80 else f":{port}") + "/", ""
                self.addr = addr
                self._event(f"Welcome page open at {self.url}")
                return
        self.error = "No own-hotspot address on this device."

    def _stop(self, text="Welcome page closed"):
        srv, self.server, self.url, self.addr = self.server, None, None, None
        try:
            if not getattr(srv, "dead", False):   # a dead server's serve_forever has ended already (shutdown would wait for ever)
                srv.shutdown()
            srv.server_close()
        except Exception:   # noqa: BLE001
            pass
        self._event(text)

    def _event(self, text):
        try:
            self.node.event("hotspot", text)
        except Exception:   # noqa: BLE001
            pass


def _handler(w):
    class H(BaseHTTPRequestHandler):
        server_version = "BYTE"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = unquote(urlsplit(self.path).path)
            if path in PROBES:   # 302 instead of 204 / "Success" / "Microsoft Connect Test": the system opens the portal
                return self._send(302, extra={"Location": w.url or "/", PORTAL_HEADER: "portal"})
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            if host.lower().endswith(".byte") and host != w.addr:   # word.byte typed by a guest: the captive DNS brought it here
                return self._by_name(host, path)
            if w.addr and host and host != w.addr and not path.startswith("/dl/"):
                return self._send(302, extra={"Location": w.url})   # any name (DNS points here): show our own address
            if path.startswith("/site/"):
                prefix, _, rest = path[6:].partition("/")
                return self._site(guestweb.sid_of(w.node, prefix), rest)
            if path == "/search":
                q = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
                return self._send(200, search_page(q, guestweb.search(w.node, q)).encode("utf-8"))
            if path.startswith("/dl/"):
                name = path[4:]
                ok = {f[0]: f[5] for f in w.files()}
                if name not in ok:   # exact names of the offered files only: no "..", no sub folders
                    return self._send(404, b"not found", "text/plain")
                full = ok[name]
                size = os.path.getsize(full)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.android.package-archive" if name.endswith(".apk") else "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.end_headers()
                if self.command != "HEAD":
                    with open(full, "rb") as f:
                        while True:
                            b = f.read(65536)
                            if not b:
                                break
                            try:
                                self.wfile.write(b)
                            except (ConnectionError, socket.error):
                                return
                return
            if path in ("/", "/index.html"):
                return self._send(200, page(w.files(), self.headers.get("User-Agent", ""), guestweb.readable(w.node)).encode("utf-8"))
            ref = urlsplit(self.headers.get("Referer") or "").path   # a site's root-relative link («/style.css») from /site/<id>/..
            if ref.startswith("/site/"):
                site = guestweb.sid_of(w.node, ref[6:].partition("/")[0])
                if site:
                    return self._site(site, path.lstrip("/"), quiet=True)
            return self._send(302, extra={"Location": w.url or "/"})

        def _site(self, site, path, quiet=False, base=True):
            """One file of a site this device may give to a guest without the app (mesh/guestweb.py)."""
            if site is None:
                return self._send(200, shell("BYTE", f'<h1>BYTE</h1><p class="none">{html.escape(APP_NEEDED)}</p>').encode("utf-8"))
            try:
                ctype, raw = guestweb.read(w.node, site, path)
            except ValueError:
                if quiet:
                    return self._send(302, extra={"Location": w.url or "/"})
                return self._send(404, shell("Not found", '<h1>BYTE</h1><p class="none">No such page on this site.</p>').encode("utf-8"))
            extra = {"Content-Security-Policy": guestweb.CSP, "X-Content-Type-Options": "nosniff"}
            if base and ctype.startswith("text/html"):   # under /site/<id>/ relative links stay inside the site
                tag = f'<base href="/site/{site["sid"]}/">'.encode()
                raw = raw.replace(b"<head>", b"<head>" + tag, 1) if b"<head>" in raw else tag + raw
            return self._send(200, raw, ctype, extra)

        def _by_name(self, host, path):
            t = guestweb.name_target(w.node, host)
            if t is None or not t["known"]:
                return self._send(404, shell("BYTE", f'<h1>{html.escape(host)}</h1><p class="none">This name is not known on this device.</p>').encode("utf-8"))
            sub = path.lstrip("/") or t["path"]
            return self._site(t["site"], sub, base=False)
    return H
