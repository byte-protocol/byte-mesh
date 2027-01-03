# BYTE hotspot

When BYTE devices meet where there is no shared Wi-Fi, one of them opens a Wi-Fi called `BYTE-Mesh-XXXX` and the
others join it. Then the normal surroundings scan (docs/NEARBY.md) finds the nodes on that network and links them.
Code: `mesh/hotspot.py`, tests: `tests/test_hotspot.py`.

## Names

- `ssid = "BYTE-Mesh-" + node_id[:4].upper` (node id = the node's hex key)
- `passphrase = "bytemesh-" + sha256(("BYTE-Mesh-v1|" + ssid).encode).hexdigest[:16]`

Everyone can compute the password from the name: the hotspot is only a meeting point, the BYTE links on top are
encrypted and signed anyway. Since 11.12.2026 BYTE's own hotspot is **open** (no password) wherever the
platform allows it. **Where a password is a must** (Windows Mobile Hotspot, a phone without root) the name carries it.

**Naming since 0.191 (owner 1.1.2027 15:36-15:41):** the name is `BYTE @name 12345678`: first `BYTE`, then the
device's **@name** (the wallet's handle: the free one every wallet gets, or a bought one; `Hotspot.nick()` =
`names.nick_of_wallet` else `node.names_free_name()`), then the **password**, which is the **same for every BYTE
hotspot**: `HOTSPOT_PASSWORD = "12345678"` (15:39: a simple eight-digit number, because guests only reach the BYTE
welcome page anyway, nothing else). `hotspot_name_for(nick, prefix)` builds it within the 32 bytes of an SSID: the @name
is shortened first, `BYTE` and the password are always complete, no @name at all gives `BYTE 12345678`. A phone without
root opens a Wi-Fi Direct group, whose name Android demands to start with `DIRECT-xy` (two characters, **no hyphen after
them**: `WifiP2pConfig.Builder.setNetworkName` checks `^DIRECT-[a-zA-Z0-9]{2}.*`, AOSP android10-release and main), so the
`BY` of `BYTE` are those two characters: `DIRECT-BYTE @glen482913 12345678` (`p2p_name_for`, `P2P_PREFIX = "DIRECT-"`,
32 bytes for a free name; `P2P_PREFIX_OLD = "DIRECT-By-"` is the app's fallback when a chip refuses the short prefix). The
same password everywhere means WPA2 hides nothing from a neighbour who reads the name; BYTE encrypts everything itself.
`/api/hotspot` carries `own.nick` and `own.p2p_name` so the app names its group like the node (`HotspotManager`). A new
handle (claimed or bought while the hotspot runs) renames the hotspot at the next tick (`_name_for_driver`, a running one
closes and reopens; test `test_a_new_handle_renames_a_running_hotspot`). Every reader finds the password anywhere in a
name (`PW_NAME`, `pw_in_name`): the 0.191 form and, for nodes not yet updated, `Password:dddddddd` (0.150-0.190),
`PW:dddddddd` (0.148-0.149), `Passwort:dddddddd` / `Passwort dddddddd` (0.144-0.149), `BYTE pw dddddddd` (0.120-0.143).
The name forms of 0.150 (`pw_form`, `pw_forms`, `POST /api/hotspot {"pw_form"}`, the chips of the Host sheet) are gone;
a POST with `pw_form` alone answers 400. An owner's own `BYTE-…` name keeps the computed passphrase (ESP32, older nodes
too). A joiner uses the offered password, else the digits read from the name, else no password for a network its scan
reports open (`Driver.secure(ssid) is False`), else the computed one. The Android app does the same
(`HotspotManager.pwInName`, `passFor`; an open BYTE network in its scan, capabilities without WPA/WEP/SAE, is joined
without a password). The name goes whole through every place: Windows gets it through the WinRT tethering config and the
profile XML (`<hex>` of the bytes), `nmcli -t` (no colon left to escape; an old `PW\:` is still unescaped), `netsh` and
`wpa_cli` readers, and the Wi-Fi QR text (`S:BYTE @glen482913 12345678`), test `test_name_survives_every_scan_reader`.

| handle | name where a password is a must | Wi-Fi Direct group (Android) |
|---|---|---|
| `@glen482913` (free) | `BYTE @glen482913 12345678` | `DIRECT-BYTE @glen482913 12345678` (32 bytes) |
| `@hanspeterhuberimmergut` (bought) | `BYTE @hanspeterhuberimm 12345678` | `DIRECT-BYTE @hanspeterh 12345678` |
| none yet | `BYTE 12345678` | `DIRECT-BYTE 12345678` |

History: `BYTE pw dddddddd` (0.85-0.143, digits from the node id, `digits_for`), `Passwort dddddddd` (0.144), `PW:dddddddd`
(0.148, owner 30.12.2026 19:09), `Password:dddddddd` with the forms `PW:` / `Passwort:` to pick (0.150, 21:07). Open
hotspots (Linux hostapd on phone B, a rooted Android soft AP on phone A, the ESP32 repeater) keep `BYTE-Mesh-XXXX`: they
have no password to carry.

## Guests: never the host's internet directly (HART, 21.12.2026 18:39)

Whoever joins a BYTE hotspot never gets the host's internet directly: only through BYTE, paid, over a gateway. So:

- A hotspot that *is* the system's NAT (Windows Mobile Hotspot = ICS, NetworkManager shared mode without dnsmasq/udhcpd)
  is **never opened by BYTE**, whatever «Share internet» says (`Hotspot.leaks_internet`, `LEAK_REASON`; before 0.85
  sharing on allowed it). An open one left from an older version is closed. `hotspot_internet_guard: false` in the config
  switches the guard off (tests, special setups). The owner's own Windows Mobile Hotspot still carries the welcome page,
  and since 0.181 the captive portal behind the switch «BYTE page for whoever joins» (`captive_foreign`): guests without
  the app land on the page, devices with the app that are linked here keep their names (docs/WELCOME.md «Captive portal»).
- Every BYTE hotspot this node hosts carries the captive portal (0.181), open or with the password in its name; Android
  without root cannot (the system runs the group's DNS), the sheet says so.
- A Linux hotspot with BYTE's own DHCP (hostapd + udhcpd, NetworkManager + dnsmasq/udhcpd) has no NAT; on top the kernel
  forwards nothing from the hotspot interface: `iptables -I FORWARD -i <ap> -j DROP` on start, removed on stop
  (`guest_firewall`, with the iptables that works on the kernel: `iptables_bin` tries `iptables-legacy` first, because on
  phone B the nf_tables `iptables` fails with «Could not fetch rule set generation id»; measured there 21.12.2026:
  `ip_forward` 0 and `-P FORWARD DROP` anyway). Guests reach only this device: the BYTE node and the welcome page.
- Android with root (phone A): the app starts an **open** soft AP (`cmd wifi start-softap BYTE-Mesh-XXXX open`, Android 11+),
  Android's tethering stack gives the interface its address and DHCP but no NAT (the shell soft AP never shares the
  internet), and the app's firewall sends the guests' UDP 53 and TCP 80 to the node (captive DNS on the fallback port 8453,
  the welcome page on 8480) and drops forwarding (`HotspotManager.firewallRules`). The node learns the hotspot and its
  address over `POST /api/hotspot/offer {"own": true, "addr", "open", "captive"}` (re-posted every 30 s, `closed` on stop).
  **Android closes an empty soft AP by itself after 10 minutes without a guest** (SoftApManager auto shutdown; the shell
  command has no switch for it). Measured on phone A 25.12.2026 (task 5b74): the address went 9-10 min after every start
  while the app kept posting «open» (node log «Welcome page closed: its address is gone», nothing on air, the app's
  iptables rules left behind). Since 0.114 the app watches the interface every 5 s: two ticks without an address =
  gone, it removes its rules (also stale ones of a run that was killed: `dropStaleRules`), tells the node `closed`, and
  opens the hotspot again at once while the own switch is on (`HotspotManager.apGone`, `rootGone`). A hotspot with a
  guest on it is never closed by Android, so a guest is not thrown off.
- Android without root: a LocalOnlyHotspot has no upstream by itself (measured on phone A 21.12.2026: `tetherctrl_FORWARD
  -j DROP`, `tetherctrl_nat_POSTROUTING` empty, the hotspot interface only in the `local_network` table). No app may set its
  name or password (the `SoftApConfiguration` overload of `startLocalOnlyHotspot` is a system API on every Android, also
  11/13), so the app shows them as one big Wi-Fi QR code with the plain reason, and the node serves the welcome page on the
  hotspot's address (`own.addr`, no captive portal: the system keeps DHCP and DNS). The **system hotspot** of the phone would
  hand out the phone's internet and is therefore **not** offered as a way.
  Checked again 25.12.2026 (task 5b74, phone E saw `AndroidShare_8846`, the LocalOnlyHotspot name of Android 10): on a
  phone without root there is no API that opens a hotspot under a chosen name or password. `setWifiApConfiguration` /
  `setSoftApConfiguration` need `OVERRIDE_WIFI_CONFIG` (system apps only since Android 8.1), the `SoftApConfiguration`
  overload of `startLocalOnlyHotspot` is a system API, `ConnectivityManager.startTethering` opens the *system* hotspot
  (NAT to mobile data: forbidden here) with the stored name, Phone A's own hotspot classes are signature-protected, and no
  Settings intent takes a name or password. The one real way left is a **Wi-Fi Direct group** (`WifiP2pManager.createGroup`
  with a `WifiP2pConfig`, public since Android 10): the owner may choose the network name and passphrase, the name must
  start with `DIRECT-xy` (so `DIRECT-BYTE @name 12345678`, since 0.191; `DIRECT-By-PW:48213977` until 0.149, `DIRECT-By-Password:…` 0.150-0.190), legacy Wi-Fi clients join it like any WPA2 network, Android
  gives it DHCP on 192.168.49.1 and no NAT, but no captive portal (ports 53/80 stay the system's without root).
  **Built in 0.120** (the maintainer's «Ja mach» of 25.12.2026 13:21; the 12.12. «no Wi-Fi Direct» was about Wi-Fi Direct
  as a BYTE link with pairing dialogs, this is an ordinary access point): without root the app first makes the group
  `DIRECT-BYTE @name 12345678` (`HotspotManager.p2pNameFor`, passphrase = 12345678; on the channel of the Wi-Fi the phone is on, else 2.4 GHz; not persistent), waits for
  the group interface (`p2p-wlan0-0` / `p2p0`) to get its address, posts it to the node (welcome page on
  `http://192.168.49.1:8480/`), and watches the interface like the root soft AP (gone -> `removeGroup`, `closed`, open
  again). A guest with the app links to the host over the group like over any Wi-Fi: since 0.167 the node counts the group
  interface (`p2p0`, `p2p-wlan0-0`) and every soft-AP interface (`swlan0`, `softap0`, `ap0`) as Wi-Fi and lets a socket on
  the own hotspot's address through whatever the switches say (`nearby.AP_IFACES`, `Hotspot.own_addr`,
  `tests/test_hotspot_guest_way.py`). Measured 31.12.2026 (release watch run 19): the phone B (0.166, mobile data only, no root) opened its BYTE hotspot as the Wi-Fi Direct group `DIRECT-By-Password:88383825` (p2p0, 192.168.49.1, welcome page open 16:10:37), phone B joined with the digits from the name (192.168.49.196, DHCP from the group), read the guest page `Get BYTE` (HTTP 200, 7819 bytes, `nc` from phone B's shell), and the two nodes found each other and never linked: phone B's log shows «handshake over wifi from 192.168.49.1 rejected: connection closed» every 16 s for 7 minutes, in both directions, while the phone B logged nothing. Cause: `nearby.way_of_ip` named the interface p2p0 «lan» (only wl*/wlan*/ap* were Wi-Fi, and an Android app may not read `/sys/class/net/p2p0/wireless`), the phone has no cable switch on, so `node._listen` and the scanner's dial closed every socket without a word. Seen on the same phone B (MediaTek combo chip): twice, 19-30 s after the
  guest joined, the Bluetooth controller reported a hardware error (`bt_hci: Ctlr H/w error`), the Bluetooth stack
  restarted and the group fell with it (`P2P-GROUP-REMOVED reason=UNAVAILABLE`); the app opened it again 38 s later and the
  guest came back by itself, then the group held (a chip matter, noted, not a BYTE rule). One failure (usually BUSY from an old group) -> `removeGroup` and one retry, then the LocalOnlyHotspot with its
  random name as before. **Only while the phone is on no Wi-Fi** (mobile data or nothing): measured on phone A 25.12.2026,
  the group owner next to the station link made the phone's own Wi-Fi stutter (30 s gaps every two minutes, first on
  another channel for minutes), the LocalOnlyHotspot next to it did not, so next to a Wi-Fi the random name stays. Pref `hotspot.host` = `auto` | `root` | `p2p` | `lohs` forces a way (tests). Every reader of names
  finds `PW:dddddddd` (and the older forms) anywhere in a name (`pw_in_name` searches since 0.120), so the PC, the Linux phone and other
  apps join a `DIRECT-By-…` group with the digits, and the app's block shows name, password and the page's address big.
  The 12.12. rule stands for links: BYTE never pairs over Wi-Fi Direct, a guest joins the group like any Wi-Fi.
- Pages and search for guests: a guest without the app also gets BYTE pages of this device (own sites, or all while the
  host rate is free) and a search over the device's own index on the welcome page, never anything fetched over the mesh
  or the internet for him (docs/WELCOME.md «BYTE pages and search for guests»); a guest with the app reads everything over
  the mesh, paid.
- The welcome page says how the internet comes: through BYTE devices that share theirs, paid per byte (docs/WELCOME.md).

The app shows the block «Others join here» in Settings › Ways to connect while the own hotspot is open: the big Wi-Fi QR,
the name (with the password or «open»), the reason in one sentence, and the page every guest should open (`welcome.url`).

**Own name.** `POST /api/hotspot {"share": true, "ssid": "Cafe"}` names the own hotspot; the name always starts with
`BYTE-` (added if missing, at most 32 bytes, kept in `hotspot.json` `name`), so every device sees it is BYTE. A running
BYTE hotspot is reopened under the new name. Every `BYTE-…` name counts as a BYTE network for the rule below (smallest
name wins, join, stay). Test vectors (the Android port must give the same):

| node id | ssid | passphrase |
|---|---|---|
| `e2f1ecae6301` | `BYTE-Mesh-E2F1` | `bytemesh-d8fc843ea4d9d471` |
| `0000aaaa` | `BYTE-Mesh-0000` | `bytemesh-53b6bf222e9efa67` |

## Own hotspot (switch of its own)

decision of 11.12.2026: the hotspot button in the app is THIS device's own hotspot, so others can join it; the Wi-Fi
the device is on belongs to Wi-Fi, not to the hotspot. `share` in `hotspot.json`: `true` = open it now (also while on a
Wi-Fi with BYTE nodes, also with the automatic switched off), `false` = never open one (joining and staying still work),
`null` = automatic (the rule below). A hotspot that runs under another name (the owner's Windows Mobile Hotspot) is shown
as the device's own hotspot but never switched by BYTE. While it is open the node serves the welcome page
(docs/WELCOME.md).

**Lock.** `"lock": "<reason>"` in `hotspot.json` fixes the hotspot of a device on purpose: on the PC
(`"the PC's hotspot is the PC's own hotspot for the laptop: BYTE never switches it"`) and on the laptop (`enabled: false`,
`"the laptop must never join a BYTE network, it would drop off"`). Then `set_enabled`, `set_share` and `set_name` raise
`hotspot.Locked` (`POST /api/hotspot` answers 409 with the state and `error: "Locked on this device: …"`), the automatic
rule never opens a hotspot there (`share` counts as false), and the state carries `locked` (also in `own.locked`, `own.can`
false, `own.line` «Locked on this device: …»). The app's hotspot row says that line, and a tap on either switch answers
with it instead of staying silent. Only the file lifts the lock. Test: `tests/test_hotspot.py`
`test_lock_says_why_and_never_moves`, `Api.test_endpoints` (409); byte-app `tools/connect_test.js`.

**Android (0.44).** The phone's hotspot row now opens the phone's own hotspot (`BYTEHost.setHotspotShare`, preference
`share`, off from the factory), also while the phone is on a Wi-Fi: before, the switch only set «search for BYTE
hotspots», which was on already, and a phone on a Wi-Fi never opens one by the automatic rule, so it stayed off without
a word (15.12.). The answer carries `own {on, share, can, line}` like the node's; a hotspot that cannot open says why
(location needed, the phone's own tethering on, no channel, not allowed, Android code). On phones without Wi-Fi + hotspot
at the same time Android may switch the Wi-Fi off while the hotspot is open; the line says so.

## The rule

`decide(state) -> (action, ssid, reason)` is a pure function, checked every 5 s (re-scan each time):

1. Switched off: close our hotspot if it runs, otherwise do nothing.
2. Hosting a fixed name and a smaller `BYTE-Mesh-*` name is seen: close ours and join that one (if this device can
 join and is not on another Wi-Fi), else just close ours. The smallest name wins, so two hosts converge.
3. On a Wi-Fi that already has BYTE nodes: stay (no join, no hotspot). Same when already on a `BYTE-Mesh-*` network.
4. A BYTE network (or an offered one, below) is seen, this device can join and is on no Wi-Fi: join the strongest
 (equal signal: the smallest name).
5. Nothing seen: wait `rank * 15 + int(node_id[:4], 16) % 10` seconds, then open the hotspot.
 Rank: `fixed_parallel` 0 (fixed name, keeps its own Wi-Fi), `fixed_exclusive` 1 (fixed name, only without Wi-Fi),
 `random` 2 (Android LocalOnlyHotspot). `none` never hosts and keeps looking.

Never leave an existing Wi-Fi to join; `fixed_exclusive` hosts only while not connected. A network that could not be
joined is skipped for 60 s.

## Client and hotspot at the same time (2026-12-15)

decision of 15.12.2026: BYTE finds out on every device whether its Wi-Fi chip can stay on the Wi-Fi it is on **and** open a
hotspot. If it can, the own hotspot opens next to the Wi-Fi; if it cannot, the hotspot switch says why in one plain line
and the device stays on its Wi-Fi. The uplink Wi-Fi is never given up for the own hotspot.

| Platform | How BYTE knows | Next to the Wi-Fi |
|---|---|---|
| Linux (NetworkManager or wpa_supplicant) | `iw list`: `Supported interface modes` has `AP`, and one of the `valid interface combinations` holds `managed` and `AP` together (`parse_iw_list` → `ap`, `ap_with_managed`, `channels`, `no_ap_mhz`). A driver that prints "interface combinations are not supported" can only do one interface. | second interface `bytemesh0` (`iw dev X interface add bytemesh0 type __ap`) on the **channel of the connected Wi-Fi** (`iw dev X link` → `freq`, NetworkManager `802-11-wireless.band a|bg` + `802-11-wireless.channel N`; `nmcli dev wifi hotspot … band … channel …` with a password). Most chips have one radio (`#channels <= 1`), so the hotspot cannot use another channel. On a radar channel (DFS, 5 GHz channels 52-144) or a channel the chip marks `no IR` no access point may open: the switch says so and nothing is touched. |
| Windows | `NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile` (status helper, `cap`): anything but `Enabled` = no hotspot, one line why (`WIN_CAP`, e.g. `DisabledByHardwareLimitation`) | the Mobile Hotspot is a virtual adapter next to the PC's Wi-Fi |
| Android (BYTE app) | Android 11+: `WifiManager.isStaApConcurrencySupported`; older phones: learned (see guard), kept in the app's settings (`sta_ap`) | LocalOnlyHotspot; a phone that cannot do both never opens it while on a Wi-Fi |
| macOS | not supported by the node (`NoDriver`): macOS shares only from a cable or another network, never from the Wi-Fi it is on (`MAC_REASON`) | - |

**Uplink guard (all platforms).** When the own hotspot opens while the device is on a Wi-Fi, BYTE checks the Wi-Fi again
`GUARD_CHECKS` = 3 times, `GUARD_GAP` = 2 s apart (Android app: 15 s). If the Wi-Fi is gone, the hotspot closes at once,
the Wi-Fi is brought back (`Driver.restore`: NetworkManager `nmcli con up id <the uplink's connection>`, `wpa_cli
reconnect`, `netsh wlan connect`; Android turns the Wi-Fi back on by itself) and `hotspot.json` keeps `"no_parallel":
"<reason>"`: the device then counts as `fixed_exclusive` (hotspot only without Wi-Fi) and never tries both again. Delete
the key to let it try again. Events: "Opened the BYTE hotspot X next to the Wi-Fi Y (Wi-Fi kept)" or "Closed the BYTE
hotspot X again: opening it took the Wi-Fi Y away".

**Language.** Outside Windows every tool runs with `LC_ALL=C`: a German `nmcli` printed `ja:the PC's hotspot` instead of
`yes:the PC's hotspot`, so the laptop looked off its Wi-Fi (15.12.2026); a chip that can only host without Wi-Fi would then
have opened its hotspot on its only interface.

The state (`GET /api/hotspot`) carries `parallel` (true = hotspot next to the Wi-Fi works here) and `why` (the chip's
line); `own.line` shows it, also next to a lock. Lines: `NO_AP` "This device's Wi-Fi chip cannot open a hotspot. BYTE
only joins and your Wi-Fi stays as it is.", `NO_PARALLEL` "This device's Wi-Fi chip cannot stay on your Wi-Fi and open
a hotspot at the same time, so BYTE keeps your Wi-Fi."

**Measured.** the laptop (the laptop, Ubuntu, kernel 7.0.0-48): its Broadcom Wi-Fi chip `14ea0`, driver `wl` (Broadcom STA,
dkms): `Supported interface modes` only `IBSS` and `managed`, "interface combinations are not supported", no
`start_ap`/`new_interface` command: it cannot open any hotspot, with or without Wi-Fi (`none`). `brcmfmac` has no alias
for `14ea0`; `b43` lists the core (`bcma:…id0812rev2A`), but its 802.11ac PHY support is experimental (not tried:
swapping the driver on the laptop risks its only network link). The laptop therefore stays a Wi-Fi client; its lock
stays. PC (Windows, Intel/Killer AX1690): client on `phone D` (channel 1) and Mobile Hotspot `the PC's hotspot` (seen by
the laptop on 5745 MHz, channel 149) at the same time, capability `Enabled`. Tests: `tests/test_hotspot.py`
(`Linux.test_parse` with the real the laptop output, `test_channels`, `test_parallel_hotspot_takes_the_wifi_channel`,
`test_radar_channel_keeps_the_wifi`, `test_tools_answer_in_english`, `test_mac_says_why`,
`Windows.test_windows_capability_says_why`, `UplinkGuard`); byte-app `tools/hotspot_test.py`.

## Platforms

| Platform | Host class | Joins | Notes |
|---|---|---|---|
| Windows PC | `fixed_parallel` via the Windows Mobile Hotspot | never | see below |
| Linux with NetworkManager | from `iw list`: AP + managed in one interface combination = `fixed_parallel` (second interface `bytemesh0`), AP only = `fixed_exclusive`, no AP = `none` | yes (`nmcli dev wifi connect`, no password for open networks) | hotspot connection `byte-mesh`: open AP (`nmcli con add … 802-11-wireless.mode ap`, no wifi-sec); with `dnsmasq` or busybox `udhcpd`: `ipv4.method manual` 10.42.0.1/24 + BYTE's DHCP (router and DNS = 10.42.0.1, no NAT); without them `ipv4.method shared` (NetworkManager's DNS and NAT, no captive portal) |
| the laptop (Linux, its Broadcom Wi-Fi chip, driver `wl`) | `none` (chip has only IBSS + managed, no interface combinations; measured 15.12.2026) | yes | |
| Linux without NetworkManager (`WpaDriver`) | from `iw list` like above, but only `fixed_parallel` hosts (hostapd on `bytemesh0`, open: no `wpa=` lines, address 192.168.72.1/24, busybox `udhcpd` with router and DNS = 192.168.72.1, no NAT, channel of the own Wi-Fi); AP without a second interface or no `hostapd` = `none` | yes (`wpa_cli add_network` in the running wpa_supplicant, never saved; `key_mgmt NONE` for open networks) | chosen when `nmcli` is missing and `wpa_cli` exists |
| phone B (Ambio OS / a custom Linux, Alpine) | `none` by default: MediaTek `wmt` (`/dev/wmtWifi`) hosts only with `BYTE_HOTSPOT_MTK_AP=1`: then writing `A` to `/dev/wmtWifi` makes the driver add `ap0` (type AP) next to the station and hostapd runs there (no `iw … type __ap`, which the chip refuses with EINVAL; tried on the phone B 12.12., no oops; no second device has joined yet) | yes, via `WpaDriver` | wpa_supplicant + iw are in the base install, hostapd added 11.12. AP mode on the phone B not tried (risk of kernel oops); the app shows "Cannot open a hotspot here · joins a BYTE hotspot nearby instead". Not yet run on the device. |
| Android (node inside the BYTE app, `BYTE_HOST=android-app`, or a Termux node) | - | - | the BYTE app does the hotspot on Android |

**Windows.** Scan read-only with `netsh wlan show networks mode=bssid`. The PC never joins: it must not leave its own
Wi-Fi. Hosting uses the Mobile Hotspot (WinRT `NetworkOperatorTetheringManager` from a short Windows PowerShell 5.1
helper with timeouts, so it never blocks). Safety: the Mobile Hotspot is used only while it is off or already runs our
`BYTE-Mesh-*` name. If it runs with another name (on the maintainer's PC `the PC's hotspot`, used by other devices) it is not touched:
host class `none`, reason "Mobile hotspot busy (the PC's hotspot)." When we configure it, the owner's name and password are
kept in `hotspot-owner.json` (data dir) and put back on stop. The Intel/Killer AX1690 chip has no second AP: a Wi-Fi
Direct legacy publisher `Start` hung while the PC's hotspot ran, so the Mobile Hotspot is the only way. Windows allows **no
open** Mobile Hotspot (WPA2, 8+ characters): a BYTE hotspot there uses the computed password, and the owner's own
hotspot (the PC's hotspot) is shown with its password, read from `GetCurrentAccessPointConfiguration.Passphrase` by the
status helper (only in the local app interface, never logged or written), plus a QR code, so others can join; `note`
says why. The Wi-Fi list (`GET /api/wifi/scan`) reads `netsh wlan show networks mode=bssid` (English and German
output); `POST /api/wifi/join` adds a profile (`netsh wlan add profile`, connection mode manual, open or WPA2-Personal,
the temporary XML is deleted at once) and connects, only on the user's tap: the automatic still never joins on Windows.

**Android without root** can only open a LocalOnlyHotspot with a random name and password. The app hands them to its
node (`POST /api/hotspot/offer`, since 0.85 with `own: true` and the hotspot's `addr`: the node then serves the welcome page
there and reports it as the own hotspot); other devices learn them over a side channel: QR code on the screen, the BYTE node
link, Bluetooth (planned). A device that can join treats an offered name like a BYTE network (same rules).
Offers are kept locally (hotspot.json, 1 h); they are not yet sent to linked nodes, because the only broadcast with
spare room (the LAN beacon) is plain text, and a password does not belong there. **Android with root** opens an open
`BYTE-Mesh-XXXX` instead (see «Guests» above).

**phone B (MediaTek).** The AP of the `wmt` chip is switched on per node config `"hotspot_mtk_ap": true` (or the
environment `BYTE_HOTSPOT_MTK_AP=1`); a hostapd still running under an older name (an earlier node id) is closed and
reopened under the current name (`Driver.hosting_ssid`, event «ran under an old name»).

## Where it runs

The automatic starts only in a real node process (`python -m mesh.node`); nodes built by tests never touch the Wi-Fi.
State: `hotspot.json` in the data dir (`enabled`, default on, and offers).

## App interface (token as for /api/nearby)

- `GET /api/hotspot` -> `{"enabled", "present", "role", "ssid", "host_ssid", "hosting", "host_class", "can_join",
 "reason", "seen": [{"ssid", "signal"}], "offers": [{"ssid", "passphrase", "from"}], "wait_s"}`;
 role is one of `off | searching | waiting | joined | hosting | staying | unavailable`, `ssid` is the current Wi-Fi,
 `signal` in dBm.
- `own`: `{"on", "byte", "ssid", "name", "can", "share", "line", "open", "passphrase", "qr", "note"}` = this device's own
 hotspot; `name` = the BYTE name it opens under; `open` = no password (closed: whether it would open without one);
 `passphrase` = null when open or closed; `qr` = `WIFI:T:nopass;S:BYTE-Mesh-E2F1;;` or `WIFI:T:WPA;S:…;P:…;;` (null
 while closed); `note` = honest reason (Windows: no open hotspot possible). `welcome`: `{"on", "url", "files", "error",
 "captive", "captive_reason"}` (docs/WELCOME.md).
- `POST /api/hotspot {"share": true|false|null, "ssid"?: "BYTE-…"}` = the own hotspot switch (and its name), `POST /api/hotspot {"enabled": bool}`, `POST /api/hotspot/search {}` (scan + step now),
 `POST /api/hotspot/offer {"ssid", "passphrase", "from"}` (an offer to join) or `{"ssid", "own": true, "addr", "open",
 "passphrase"?, "captive"?}` / `{"ssid", "own": true, "closed": true}` (the app's own hotspot on this device, Android): all
 answer with the same JSON; with an own app hotspot `own` carries `addr` and `app: true`, `welcome` carries `addr` and
 `dns_port` (the captive DNS, 53 or the fallback 8453).
- `GET /api/wifi/scan` -> `{"networks": [{"ssid", "signal" (0-100 %), "secure", "byte", "connected"}]}`; `POST /api/wifi/join
 {"ssid", "passphrase"?}` -> `{"ok", "error"?}` (8-63 characters; none = open network).

## No system internet while «Share internet» is off (2026-12-12)

The Windows Mobile Hotspot always shares the PC's internet connection profile (ICS), and NetworkManager's shared mode
(Linux without dnsmasq/udhcpd) is a NAT to the own uplink: everyone who joins such a hotspot would get the device's
internet outside BYTE, whatever the switch «Share internet» says. decision of 12.12.: off means really no internet traffic
for others. So `Hotspot.leaks_internet`: while the gateway is off (`exit.active` false) a driver with `os_internet`
(WindowsDriver always, LinuxDriver without a DHCP tool) never opens the own hotspot (the device still looks for a BYTE
network to join, reason `LEAK_REASON` in the state), and an open own hotspot closes when sharing goes off. hostapd +
udhcpd (Ambio OS, phone B) and NetworkManager with dnsmasq hand out addresses without NAT and are not affected. Config
`hotspot_internet_guard: false` turns the guard off. Tests `tests/test_share_internet_off.py` (HotspotGuard, 4).
A hotspot the owner opened himself (e.g. «the PC's hotspot») is never touched by BYTE and shares what Windows shares.
