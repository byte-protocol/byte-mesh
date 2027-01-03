# Whole device over BYTE

Since 0.8. In BYTE the own internet is never used for oneself: internet pages come over the BYTE network from
another device that shares its internet (a gateway), paid per relay and gateway in BYTE (default price 0). Until 0.7
that internet stayed inside the BYTE app (Browser). This setting can give it to the whole device, through a virtual
network adapter like a VPN. It is **off by default** and set **per device**.

## The setting

One slider, shown once in the app under Settings > Connection, card «Internet over BYTE» (since app 0.24):

| Slider | Node setting | Meaning |
|---|---|---|
| **Off** | `use: false` | this device takes no internet from BYTE at all (also not in the Browser) |
| **BYTE app only** (default) | `use: true, mode: app` | the Browser gets internet from a gateway, the rest of the device uses its own |
| **Whole device** | `use: true, mode: whole` | every app of the device goes online through a gateway |
| Whole device + «Automatic» (switch in the details sheet) | `use: true, mode: auto` | fast way to the gateway (Wi-Fi / hotspot / cable, every leg ≥ 2 Mbit/s, no slow kind): whole device; slow way (sound, phone line, SMS, radio, weak Bluetooth): BYTE app only. Switches only after the same verdict twice (5 s apart). The slider shows «Whole device · auto» |

Kept in the node config as `"internet_via_byte": {"use": true, "mode": "app"}`. Under the slider one line says which
position acts right now and why (e.g. «Whole device · Automatic: fast way to PC over cable (56 Mbit/s): the whole device»). While the whole device runs over BYTE a strip under
the header on every page says so, with gateway, way, speed, price per byte, cost so far and data, and a big
«Switch off» (byte-app `ui/wholedevice.js`).

Safety rules:
- **Confirm window:** right after choosing «Whole device» the app asks «Keep? switches back in 60 s». Not confirmed =
 the helper switches back by itself and the position returns to «Internet only in BYTE» (like a display dialog).
- **Lease:** the node renews a lease every 3 s; if it stops for 15 s (app closed, crash) the helper restores the
 normal network by itself.
- **No leak:** while on, nothing leaves over the own internet. DNS goes over TCP through the tunnel and is resolved at
 the gateway; other UDP (QUIC …) is not carried, apps fall back to TCP. If the gateway is gone, traffic stops instead
 of falling back to the own internet. On Windows and Linux a firewall block (below) also stops connections that were
 open before switching on and the system's own per-adapter checks.
- No kill switch and no exception list beyond what safety needs: the own BYTE links keep their way (else the tunnel
 would run into itself), local networks stay reachable.

## How it works

```
apps ──> adapter BYTE / byte0 / tun (10.0.0.33/24, routes 0.0.0.0/1 + 128.0.0.0/1)
 └─ tun2proxy (Windows, Linux) / TunBridge (Android)
 └─ SOCKS5 on 127.0.0.1 (node, CONNECT only)
 └─ each TCP stream as onion requests {"kind": "tcp"} over the chosen route (same routes,
 prices and invoices as the Browser's internet exit)
 └─ gateway: StreamExit opens the real connection (public addresses only, port 25 blocked,
 at most 64 streams per requesting link, idle 120 s)
```

Code: byte-mesh `mesh/whole_device.py` (StreamExit, Socks, WholeDevice, Helper, AppHelper), node API
`GET/POST /api/whole_device` (`{"use"}`, `{"mode": "app"|"whole"|"auto"}`, `{"confirm": true}`, Android
`{"helper": {...}}`), privileged helper `tools/whole_device/byte_vpn_helper.py`.

### The privileged helper (Windows, Linux)

The only part with admin/root rights; standard library only, in a folder only administrators can change. The node
(standard user) writes `req/on.json` and starts it; the helper journals every change before making it (a crash or
power cut is undone on the next start), starts tun2proxy, adds the bypass routes for the node's own links, routes
0.0.0.0/1 + 128.0.0.0/1 into the adapter, pins DNS and blocks the own internet, then watches off / confirm / lease /
tunnel and undoes everything in reverse order, checks route and DNS and writes `state.json`.

| | Windows | Linux (the laptop, phone B) |
|---|---|---|
| Adapter | Wintun 0.14.1 (signed WireGuard LLC), adapter «BYTE» | tun `byte0` |
| Setup (once) | `install_windows.ps1`: one UAC; files to `C:\Program Files\BYTE VPN Helper`, spool `C:\ProgramData\BYTE-VPN`, scheduled task `\BYTE\VPN-Helper` (highest, interactive token, no trigger, the user may start it) | `install_linux.sh`: root-owned wrapper in `/usr/local/lib/byte-vpn`, one sudoers line for it |
| DNS pinned | NRPT rule «.» -> 10.0.0.1 | systemd-resolved: `~.` on byte0, other links no default route, server features reset after switching off |
| Own internet blocked while on | firewall group `BYTE-whole-device`: outbound to the internet and DNS (53/853) on every adapter except BYTE (local networks and own BYTE links open); refuses to switch on if the firewall is off | nftables table `inet byte_whole_device` (output: DNS dropped, everything not local dropped unless via lo/byte0); refuses without `nft` |
| Reboot | routes are never persistent; the journal is undone on the next start | same |

### Android

The app's `VpnService` is the helper (`AppHelper` on the node side): it reads `helper_wish` from
`GET /api/whole_device`, opens a TUN with routes 0.0.0.0/0 and ::/0, excludes the BYTE app and Termux, and bridges
TCP and DNS in pure Java to the node's SOCKS entry. Details: byte-app `platforms/android/WHOLE-DEVICE-ANDROID.md`.

## Tests

- `tests/test_whole_device.py` (10 tests): streams, bulk transfer, UDP/BIND refused, no gateway = no stream, helper
 switching back is seen, master switch, Automatic follows the way, Android wish/report/lease, gateway guard. The tests
 never touch a real helper (fake spool).
- Real Linux test, `tools/whole_device/realtest_linux.py` on the laptop (client) -> PC (relay) -> phone B (gateway), Wi-Fi,
 2026-12-11, and 23:48: switched on in 0.6 s, 0.0.0.0/1 + 128.0.0.0/1 on byte0, DNS answered on byte0,
 20 MB download 7.6 / 8.3 / 9.3 Mbit/s through the gateway, not confirmed -> back after 63-72 s with the position
 returned to «Internet only in BYTE», confirmed -> still on after 65 s (10 MB at 8.1-9.8 Mbit/s), off by hand in
 0.6-10 s; after each round default route back on wlp3s0, no byte0, no tunnel routes, helper check `dns_ok: true`.
 tcpdump on wlp3s0 while on, with the nftables block (): 0 outgoing packets to the internet outside the BYTE
 link and the kept management address, 0 outgoing DNS packets (22:37: two incoming SYN-ACKs from 1.1.1. for a
 connection the system opened at the moment of switching on, their answer was dropped). Without the block : DNS PTR queries of the
 system to the router and 1.1.1.1 leaked, which led to the block.
- Real Windows test, `tools/whole_device/realtest_windows.py` + `realtest_windows.ps1` (pktmon on all adapters), PC ->
 phone B (gateway), 2026-12-11: switched on in 6.7 s, adapter BYTE, routes and NRPT set, 11 TCP connections over
 the adapter, 1.2 MB at 3.7 Mbit/s, then the tunnel ended after 13 s (tun2proxy `--exit-on-fatal-error` at the
 reconnect burst; removed); normal network back (default route, no NRPT, DNS ok). Leaks seen: connections opened
 before switching on stayed on Wi-Fi and Windows' own per-adapter DNS checks; the firewall block was built for that.
 The helper with the block failed to switch on (a CIM query without a match aborted under
 `$ErrorActionPreference = Stop`, fixed in `tun_gone` and the firewall removal); it failed safe (state off, routes,
 NRPT and firewall rules 0, DNS ok). **The fixed helper is not installed yet: it needs one more UAC, then the Windows
 leak test can run.**
- Android: `platforms/android/test/run.sh` 36/36 (packets, TCP handshake/echo/close, refused connect, window-limited
 download, DNS over the SOCKS entry). Real on the phone A (Android 11, MIUI 12.5, node inside the app, BYTE 0.8),
 2026-12-12, gateway = a test node on the PC over USB cable (the phone itself had no internet: on a BYTE
 hotspot without internet, DNS failed before): VPN up within 2 s (status bar «VPN», tun0 10.0.0.33, route of other
 apps' uid via tun0), example.com 200 in 0.8-1.2 s, api.ipify.org 200, 2 MB at 4.3 Mbit/s, 5 MB at 3.6 Mbit/s;
 over 8 min 128 MB of the phone's apps went through the gateway (314 connections, 67 failed: the PC's own uplink
 dropped 3 of 15 test connections at the time). Not confirmed: off after 61 s, position back to «BYTE app only», tun0
 gone, route on wlan0 again. Off by hand: 0.6 s. «Automatic» over the cable (56 Mbit/s): whole device after about 6 s
 with the reason shown; slider «Off» (`use: false`): VPN off at once. A 10 MB download ended the adb session (cause
 not found). Leak check on the phone: none possible here, the phone had no own internet; not done.

## Next steps

1. Windows: install the fixed helper (one UAC), rerun `realtest_windows.ps1`, then `realtest_windows.py leaks` on the
 pcapng (must be 0 internet and 0 DNS packets outside the BYTE adapter).
2. Android: the consent dialog by hand (the test granted it with `appops`), a leak check on a phone with its own
 internet, a slow real way for «Automatic» (sound / Bluetooth), Android 14 foreground type.
3. Gateway over the phone B's own mobile data (its SIM had no data link up during the tests; the phone B gateway used its
 Wi-Fi uplink).
4. macOS (not Linux on the laptop) and iPhone: not started.
