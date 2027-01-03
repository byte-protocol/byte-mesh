# Welcome page of the own hotspot

decision of 11.12.2026: whoever joins a BYTE device's own hotspot gets a small local page «Get BYTE» and downloads
the app straight from that device, BYTE carries messages, calls, files and pages from device to device, private and encrypted.
Since 0.85 (decision of 21.12.2026 18:39) the page also says how the internet comes: *this hotspot gives no internet by
itself; with the app you reach the internet through BYTE devices that share theirs, paid per byte in BYTE* (`INTERNET_TEXT`);
guests never get the host's internet directly (docs/HOTSPOT.md «Guests»).
Nothing is online: no server, no domain, no tunnel. Code `mesh/welcome.py`, tests `tests/test_welcome.py`.

## How it works

- The node starts the page only while the own hotspot is open (BYTE's `BYTE-Mesh-XXXX` or the device's own hotspot
 under another name, e.g. the Windows Mobile Hotspot), and stops it when the hotspot closes. Only in a real node
 process; nodes built by tests never open it.
- It listens only on the hotspot's own address, never on `0.0.0.0`: Windows Mobile Hotspot `192.168.137.1`, Linux
 hostapd (`WpaDriver`) `192.168.72.1`, NetworkManager shared `10.42.0.1`; port 80, else 8480.
- Files: the app files in the welcome folder (node config `welcome_dir`, default `<data_dir>/welcome`) plus the node's
 own checked files of the signed releases (`mesh/update.py` `local_file`), **only the newest per platform** (Android
 `.apk`, Windows, Linux x86_64, Linux ARM; version from the file name, e.g. `byte-app-0.10-windows.exe`), so an older
 file left in the folder is neither shown nor served. By exact name only (`/dl/<name>`), GET/HEAD only, no token,
 nothing written. Other files (notes, unknown types) are not offered. Of the signed releases the page offers the newest
 version this node really **holds** (0.115, task 5b74): right after a release the node has not downloaded the new file
 yet (a phone has not installed it yet, and a phone hands out the APK it runs), so the newest older checked file is
 offered instead of «No app on this device yet» (phone B after the 0.114 release held 0.113; `update_files`,
 `tests/test_welcome.py` `test_release_files_fall_back_to_the_newest_held`). Because the node keeps only the newest
 manifest per publisher (`update._forget`), the older file is found without its manifest (0.116, `held_files`): the
 complete downloads `byte-<platform>-<code>.<apk|zip>` in `<data_dir>/update` (a final name exists only after the SHA
 check against the signed manifest) and, on Android, the APK this app runs; `test_release_files_held_without_a_manifest`.
- Captive-portal probes (`/generate_204`, `/hotspot-detect.html`, `/connecttest.txt`, `/ncsi.txt`, …) get a 302 to the
 page: Android expects 204, iPhone the «Success» page, Windows «Microsoft Connect Test»; none of them comes back, so
 each system opens its portal window. Any other host name is sent to the page's own address.
- Look: glass, round, slightly 3D, icons instead of text, very little text, mobile first.
 One big round button for the visitor's device (User-Agent: Android, Windows, Linux, Linux ARM), the other platforms
 as small round tiles below it with version and size; an iPhone gets «No iPhone app yet» and the small tiles. Three
 points with icons: *Messages, calls, files, pages* (device to device over Wi-Fi, Bluetooth or cable), *You decide*
 (the line follows the code: with `relayways.DEFAULT_ON = False`, the maintainer's decisions 12.12. that relaying
 is off until the owner answers the one question at the app's first start, built by task 916c, it reads «At the first
 start the app asks if you pass data on and earn BYTE, at a price in BYTE you set. Change it any time.»; as long as the node still relays from the start, `pause_relay` unset and
 the app `share: true`, it says «On from the start, off with one tap, at your price»), *Private*
 (encrypted, devices in between cannot read it). No internet talk, no money units, no «free», no device or network
 name on the page. Everything inline (CSS, SVG icons, logo, system font): no request leaves the page, it works offline.
 Screenshots phone/desktop/iPhone: `tests/test_welcome.py` checks the words and that nothing comes from outside.
- The hotspot itself gives no internet.
- `GET /api/hotspot` reports `welcome: {on, url, files, error, captive, captive_reason}`; the app shows the address with a QR code in the
 «You» sheet («Get BYTE here»). Node config `welcome: false` switches it off.

## Captive portal

Whoever joins without the app gets the welcome page and no free internet, like at a hotel: the page opens by itself
(owner's decision of 31.12.2026 22:02, for every BYTE hotspot, and 22:04 for the PCs too). While a BYTE hotspot runs
here, **open or with the password in its name** (`BYTE @name 12345678`, `DIRECT-BYTE @name 12345678`; `Password:dddddddd` until 0.190), a small DNS server in
pure Python (`welcome.CaptiveDns`, UDP 53 on the hotspot address only, never `0.0.0.0`) answers every A query with the
hotspot address (TTL 10 s; AAAA and others: empty answer); the probes of every system get a 302 to the page (`PROBES`:
Android, MIUI and phone E `/generate_204`, Apple `/hotspot-detect.html`, Windows `/connecttest.txt` and `/ncsi.txt`,
Firefox `/success.txt`, GNOME `/check_network_status.txt`; NetworkManager asks `connectivity-check.ubuntu.com/` and
misses its `X-NetworkManager-Status: online` header, so Ubuntu opens the portal window too). Every other name lands on
the page as well. On Android with root the node runs as the app and cannot bind 53: with `captive_external` (the app
redirects the guests' DNS itself) the fallback port `DNS_FALLBACK_PORT` 8453 is used and reported as `welcome.dns_port`.
Where BYTE runs the DHCP (Linux) the hotspot is router and DNS and there is no NAT, so nothing reaches the internet.
Tests use 127.0.0.1 and free ports, never port 53 (`tests/test_welcome.py`, node config `welcome_dns_port`).

**The owner's own hotspot (Windows Mobile Hotspot).** BYTE never opens its own hotspot on Windows (the Mobile Hotspot
is the system's NAT, docs/HOTSPOT.md «Guests»), but the PC's own hotspot («Hotspot-24») carries the welcome page, and
since 0.181 the portal too, behind the switch **BYTE page for whoever joins** in the Hotspot sheet (node `hotspot.json`
`captive_foreign`, `POST /api/hotspot {"captive_foreign": true}`, `own.captive_foreign`; off by default, because that
hotspot usually carries the owner's other devices). Windows' ICS holds `0.0.0.0:53`, yet a socket bound to the hotspot
address itself (`192.168.137.1:53`) gets the guests' queries first (measured on the PC 31.12.2026: ICS on 0.0.0.0:53,
our socket on the address, the query arrived at ours). With the portal on, **known devices keep their names**: a guest
whose address a link of this node stands at (or stood at within `hotspot.KNOWN_FOR`, 10 minutes, links come and go every
minute) has the app, so its queries are forwarded unchanged to this device's own DNS servers (`welcome.system_dns`:
Windows from the registry, the interface towards the internet first; elsewhere `/etc/resolv.conf`; `CaptiveDns
forward_ok`, at most `FORWARD_MAX` in flight, SERVFAIL when no server answers, never the portal address by mistake);
every other guest sees the portal. `/api/hotspot welcome` reports `forwarding`, `upstream`, `answered`, `forwarded`.

**Port 80 is a must.** The probes of every system go to port 80 of the name they ask for, so the captive DNS alone is
not enough: the page must sit on port 80 of the hotspot address (or, Android with root, the app's firewall sends port 80
to the node). `welcome.self_opening` says whether the page really opens by itself (`captive` = the DNS catches the
names, `port` = where the page sits); when the DNS runs and the page is not on 80, `captive_reason` names the port and
the address, and the app's sheet says «the names point here, but port 80 … is held by another program». Measured on
the PC 31.12.2026 22:21-22:26 (Mobile Hotspot «Hotspot-24», the phone B as guest, standalone `welcome.Welcome` on
192.168.137.1 next to the installed node): the DNS answered 32 of the guest's queries with the hotspot address, but
Caddy and the IP Helper service (http.sys) held `0.0.0.0:80` exclusively (bind of `192.168.137.1:80` fails with WSAEACCES
10013), the probe `/generate_204` met Caddy's 404, and Android showed «Connected, no internet» instead of the portal.
Freeing port 80 on the hotspot address is the owner's (administrator's) step.

**A forwarder on port 80 is enough (0.182, task 7078).** The node looks for itself: `Welcome.port80_ours()` sends one
probe (`GET /generate_204`, host `connectivitycheck.gstatic.com`) to port 80 of the hotspot address (`welcome_probe_port`
in tests) at most every 20 s and counts the answer as its own when it is a 302 carrying the header `X-BYTE-Welcome:
portal` (every probe answer of the page carries it). So `self_opening` is true when the page sits on 80 itself, when the
app's firewall sends 80 to it (root), or when the system forwards 80 to the page; `probe_port_ours` says which part is
good. On the PC it turned out 31.12.2026 that neither Caddy nor the node holds `0.0.0.0:80`: a Windows port proxy of the
IP Helper service (`netsh interface portproxy`, `0.0.0.0:80 -> 127.0.0.1:5000`, another site of the owner) does, which
is why the node's bind fails (another user's socket). The owner's fix is a second, more specific rule
`netsh interface portproxy add v4tov4 listenaddress=192.168.137.1 listenport=80 connectaddress=192.168.137.1
connectport=8480` (administrator; the welcome page listens on the hotspot address, `127.0.0.1:8480` is the node's API
and answers foreign names with 403); the rule is persistent, but the service binds it only while the hotspot address
exists, so a periodic administrator task of the owner's PC checks and re-adds it. `captive_reason` names that way
(«forward it to port 8480»).

**Limits, honestly.**
- Android without root (Wi-Fi Direct group `DIRECT-BYTE @name 12345678`, LocalOnlyHotspot): Android's tethering stack runs the
  group's DHCP and DNS forwarder, no app may change them, the app cannot bind port 53, and there is no public API for the
  guests' DNS. So the page does not open by itself there; `captive_reason` says so (`hotspot.NO_ROOT_PORTAL`) and the app
  shows the address and the QR code. With root the portal runs (app firewall, see HOTSPOT.md).
- Windows Mobile Hotspot: names die for guests without the app, but ICS still NATs traffic that goes to an IP address
  directly (an app with hard-coded addresses, a VPN by address); without administrator rights BYTE cannot block that.
- Linux: port 53 needs `CAP_NET_BIND_SERVICE` (or `net.ipv4.ip_unprivileged_port_start=0`) for the node's process;
  otherwise `captive_reason` names it. The Ultrabook's chip (`iw list`: managed and IBSS only) opens no hotspot at all.
- macOS Internet Sharing: no BYTE device runs macOS; not implemented, not tested.
- A device **with** the app on a BYTE hotspot links to the node and uses the internet through BYTE, as before; Android
  still shows its «Sign in to network» notice there (the probe is answered the same for everybody).

## BYTE pages and search for guests (0.104, owner 23.12.2026, task e3d3)

The welcome page does more than hand out the app: a guest **without the app** also reads BYTE pages and searches, from
this device only (`mesh/guestweb.py`, tests `tests/test_guestweb.py`).

- **What a guest without the app sees:** the app download (as before), a search field («Search BYTE pages»), and the
  list «Pages on this device»: the sites this device may give away. `GET /search?q=` answers from the device's own index
  and its Shares (`Finder.find` with wait 0: nobody is asked, nothing is fetched). `GET /site/<first 16 characters of the
  publish id>/<file>` serves one file of a site, `http://word.byte/` too: the captive DNS answers every name with the
  hotspot address (where the node's DNS runs, i.e. Linux hostapd and Android with root), the page resolves the name with
  the device's own name records and serves the site behind it. A root-relative link inside a site (`/style.css`) is
  followed by its Referer; under `/site/<id>/` a `<base>` keeps relative links inside the site.
- **Where the captive DNS does not run** (Android without root, Windows hotspot): the same, reached
  by the address or the QR code; `word.byte` cannot be typed there (the system keeps DNS), the search and the list work.
- **Billing, no free exception.** A guest without the app has no account, so nothing is fetched for him over the mesh
  and nobody pays for him: the page offers only what this device may give away at no cost to anybody: its **own** sites
  (the owner decides what visitors of the owner's hotspot see; reading an own copy was never billed, `crawler.fetch`) and,
  while the host's rate is free (`host.free`), every site it hosts. A copy of somebody else's site that the host sells
  at a rate is not handed out, and a page that is not held here is never fetched over the mesh for the guest: the page
  says «This page is not on this device. With the BYTE app it comes over BYTE from the device that has it, paid per
  byte in BYTE.» Counters `guest_pages`, `guest_bytes` in `/api/status` `counters`.
- **Safety.** A site is somebody else's code: every file comes with `Content-Security-Policy: sandbox allow-scripts
  allow-forms; default-src 'self' data: blob:` (opaque origin: one site cannot read another one through the hotspot's
  address, no request leaves the page) and `nosniff`; a file is found by its exact name in the site's manifest (no
  `..`, no folders outside the site). The page runs only while the own hotspot is open and listens only on the hotspot
  address, as before.
- **A guest WITH the app** uses none of this: he is a link of the node and reads pages over the mesh, `host` rate and
  relay wages paid byte-exactly (test 5: guest paid 2500.00, relay kept 1250.00, host earned 1250.00 for 371 B).
  The hotspot gives him no internet either: only through «Relay for others» (Internet) gateways, paid, no NAT.

## Platforms

| Platform | Own hotspot | Page | Opens by itself (captive portal) |
|---|---|---|---|
| Windows PC | Mobile Hotspot (BYTE name, or the owner's name, which BYTE never switches) | yes, `http://192.168.137.1/` | **no**: Windows keeps its own DNS for the hotspot (ICS on port 53) and NATs it; BYTE starts no DNS there. Windows asks for a WPA2 password of 8+ characters, an open network is not possible; the app shows the password and a `WIFI:` QR code (also for `the PC's hotspot`), visitors then type the address or scan the page's QR code |
| Linux with hostapd (`WpaDriver`) | open `BYTE-Mesh-XXXX` (or the owner's `BYTE-…` name) on `bytemesh0` (phone B: MediaTek `ap0`) | yes, `http://192.168.72.1/` | **yes**, measured on phone B 25.12.2026 (task 5b74): udhcpd gives router + DNS 192.168.72.1, `CaptiveDns` on 192.168.72.1:53 answers every name with 192.168.72.1, the probes `/generate_204` for any host name get a 302 to `http://192.168.72.1/`, the page offers `/dl/byte-android-113.apk`, `FORWARD -i ap0 DROP`, no NAT |
| Linux with NetworkManager | open AP connection `byte-mesh` | yes, `http://10.42.0.1/` | **yes with `dnsmasq` or busybox `udhcpd`** installed (ipv4 manual, BYTE's DHCP + `CaptiveDns`, no NAT); without them NetworkManager's shared mode runs (its dnsmasq holds port 53, NAT gives visitors the internet): `captive` false |
| the laptop (Broadcom `wl`), phone B | cannot host | - | - |
| Android without root | LocalOnlyHotspot (random name and password that no app may set; no upstream by itself) | yes since 0.85: the app posts its hotspot and its address (`POST /api/hotspot/offer {own, addr}`), the node listens there on 8480, `http://<hotspot address>:8480/` (shown as «Get BYTE here» with a QR) | **no**: the system keeps DHCP and DNS |
| Android with root (phone A) | open `BYTE-Mesh-XXXX` soft AP started by the app (`cmd wifi start-softap … open`); Android closes it after 10 idle minutes, the app opens it again (0.114, docs/HOTSPOT.md) | yes, on the hotspot address, port 8480 | **yes**: the node's captive DNS on the fallback port 8453 (53 is the system's), the app's iptables send the guests' UDP 53 and TCP 80 there and forward nothing |

Measured on the PC on 11.12.2026: see byte-app README status table (build and evidence).

## When the address goes away (0.108, task 5194)

Phone B (24.12.2026): the welcome page had opened on the hotspot address 192.168.200.160; the hotspot closed, the address
went, and the kernel reported the listening socket as readable-with-error for ever: `accept()` failed with EINVAL 5'600
times a second for 13 hours (strace on the phone), one whole core, the phone's battery with it. Now `_Server.get_request`
breathes after a failed accept (`ERROR_PAUSE_S`), `DEAD_ERRORS` failures in a row end `serve_forever` (`dead`), and
`Welcome.sync` (every hotspot tick) closes a dead server or one whose address is no longer on the device
(`addr_present`) and opens the page again on an address that exists. The captive DNS does the same
(`CaptiveDns.dead`). Nothing changes while the hotspot is up. `GET /api/debug/threads` (owner) shows every thread with its
top frames, so a spinning thread is found in a minute next time. Tests `tests/test_welcome.py` `DeadAddress`.
