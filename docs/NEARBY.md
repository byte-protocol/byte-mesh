# Surroundings scan (Nearby)

The Connect button in the app starts it: the node looks around over **every route the owner allowed** (Settings > Ways to connect),
finds other BYTE nodes of the same network (same join key) and links the best ones. Nobody has to be paired and nothing is typed in.

*Status: ✅ working over Wi-Fi/LAN (real PC and the laptop on 2026-12-10, plus simulated routes in `tests/test_nearby.py`);
✅ classic Bluetooth inside the node (`mesh/bt_rfcomm.py`, channel 23; on Android through the app's `BtLinkBridge`): 31.12.2026 the laptop linked to the PC over Bluetooth alone in 65 s and a 1 BYTE payment took 286 ms (the PC's own dial fails on Windows with WinError 10051, the other side dials);
🔧 sound, radio and ESP32 are scanned by the platform and reported (`/api/nearby/report`), not by a real radio here; 💡 laser/light.*

## Routes (`mesh/nearby.py`)

| Route | Discovery | Cost |
|---|---|---|
| Wi-Fi, LAN | signed UDP beacon + probe (port 8477, only while the scan is on, only answered by nodes with the same join key) | free |
| USB tethering (phone `rndis0` / `usb0`, PC «Ethernet n») | the same beacon: the phone side counts as **cable** (`nearby.way_of_ip`, the Android app allows cable from the start), the PC side is its cable switch (off by default while the PC has Wi-Fi: Settings › Ways to connect › Cable). Since 0.142 `nearby.local_ips` also lists addresses without a default route, so the scanner starts on a phone whose only network is the cable (before, phone B alone on USB never opened its beacon socket and ran as an island next to its own PC for a day, `tests/test_usb_tether.py`); a tunnel subnet is never a beacon target. On Android 11 and newer an app may not run `ip` (SELinux denies the netlink bind), so the interface names come from `if_nameindex` + ioctl SIOCGIFADDR (`nearby._ioctl_addresses`), the route trick sets SO_BROADCAST and tries several targets (the Moto g77 carried its mobile address as /8, so 10.255.255.255 was a broadcast address and the only probe failed: no own address, no scanner, an island on the PC's hotspot, `tests/test_android16_lan.py`), and a cellular interface (`rmnet*`, `ccmni*`, `wwan*`) counts as the internet way: no beacons over the data plan | free |
| Own BYTE hotspot (phone soft AP `ap0` / `swlan0` / `softap0`, Wi-Fi Direct group `p2p0` / `p2p-wlan0-0`, Linux AP) | the same beacon on the hotspot's subnet; the host's side of a guest's link is **Wi-Fi** (`nearby.AP_IFACES` since 0.167), and a socket on the address of the own open hotspot (`Hotspot.own_addr`: the app's posted address or the driver's AP address) is let through whatever the Wi-Fi / cable switches say (`Nearby.allows_way_of_ip`, `allows_sock`, `allows_link`; `tests/test_hotspot_guest_way.py`). Measured 31.12.2026 (release watch run 19): the phone B (0.166, mobile data only, no root) opened its BYTE hotspot as the Wi-Fi Direct group `DIRECT-By-Password:88383825` (p2p0, 192.168.49.1, welcome page open 16:10:37), phone B joined with the digits from the name (192.168.49.196, DHCP from the group), read the guest page `Get BYTE` (HTTP 200, 7819 bytes, `nc` from phone B's shell), and the two nodes found each other and never linked: phone B's log shows «handshake over wifi from 192.168.49.1 rejected: connection closed» every 16 s for 7 minutes, in both directions, while the phone B logged nothing. Cause: `nearby.way_of_ip` named the interface p2p0 «lan» (only wl*/wlan*/ap* were Wi-Fi, and an Android app may not read `/sys/class/net/p2p0/wireless`), the phone has no cable switch on, so `node._listen` and the scanner's dial closed every socket without a word. | free |
| Bluetooth | the node serves and dials RFCOMM channel 23 itself (`mesh/bt_rfcomm.py`; Android: the app holds the sockets); addresses learned over any link (`bt_addr`) | free |
| Sound, radio module, ESP32 | the platform scans and reports through `POST /api/nearby/report` | free |

**Sound is the last way out** (0.50): the sound way searches only when no other way had an open link or
found a BYTE device for 10 minutes (`SOUND_LAST_RESORT_S`), also right after the start; while a link is open at most every
10 minutes as before (`SOUND_QUIET_EVERY`). Test `tests/test_nearby.py` `SoundLastResort`.

| ESP32 as a link (no router) | `python -m mesh.esp32_bridge pc --serial COM24 --to <radio listener>` on the PC with the board, `python -m mesh.esp32_bridge device --listen 127.0.0.1:8491 --api ... --token ...` on a device in the ESP32 hotspot; reports way `esp32` | free |
| Mobile data | internet start nodes from `nearby.bootstrap` in the node config; on from the start since 0.86 (the internet is a full way, the monthly limit guards the plan) | uses the data plan, **always last** |
| Tunnel / VPN (`tun*`, `wg*`, `utun*`, …) | a link that arrives over such an interface is the way **internet** (`nearby.way_of_ip`), governed by the Internet switch, never «cable» (0.86; before, a phone without a cable switch refused it); the dialer's kind names the link on both sides (0.88, `link.handshake`): a fixed address with kind `internet` is `internet` at the listener too | as the tunnel's carrier |
| Laser / light | planned | - |

A beacon is signed with the node key (the id cannot be forged) and carries only name, id and TCP port. A node with its scan off is
invisible and does not answer probes.

## Automatic

- Score 0..1: latency 40 %, bandwidth 25 %, stability 25 %, signal 10 %. Stability falls with failed attempts per route (halved each time, for 5 minutes).
- Up to 3 links (`nearby.target`). Free routes first; mobile data only while no free link is up and let go again after 20 s of a free link.
- A dropped link is replaced at the next 2-second step by the next best route (a route that failed waits 4, 8, 16 … 60 s). Two nodes that see each other: the lower id dials first.
- Scan interval 10 s for the first minute, then calmer; x3 when enough links are stable, x6 in the background (`/api/nearby/background`, the app sets it when hidden) to save battery.
- Battery saver (0.108, task 5194, `POST /api/power {"saver": true, "charging": false, "level": 18}`, the app sets it: its own switch, Android's battery saver, or below 20 % off the charger): scans x2 rarer, beacons x3 rarer, no sound search; nothing is switched off, `status.power` and `nearby.saver` show it.
- Only allowed routes: switching a route off closes the links of that route at once (also incoming ones, also fixed `connect`
 links of the config once the owner has switched routes himself), stops its scanner and forgets what was found over it; the
 listener refuses it (also bridges on 127.0.0.1) and `node._connect` does not redial it. Wi-Fi and cable share the link kind
 "wifi": the own address of the link tells the interface (psutil / `ip addr`), so "Wi-Fi off, cable on" closes the Wi-Fi links.
 The app's "Internet" switch (`internet` in the list) keeps links of kind "internet" (seeds, tunnels) next to "Mobile data". A fixed address whose route runs over a switched-off way is not dialed at all (0.185, `Nearby.allows_route` with `nearby.route_local_ip`: the own address the system would send from, found with a UDP socket that sends nothing; `dial_state` shows `way_off`). Measured 1.1.2027 (release watch run 23): Cable off on the PC closed the link to phone B on USB tethering at once, but until 0.184 the PC kept connecting to phone B's fixed address every 10 s and only then closed the socket, so phone B logged «handshake over wifi from 192.168.71.95 rejected: connection closed» every 10 s for the whole pause (`tests/test_way_off_no_dial.py`).
- Honest state: every link pings every 2 s (`nr: "hb"`, old nodes answer it too; **an internet link every 5 s since task 21c9** (`HEARTBEAT_INTERNET_S`, dead after 15 s = three signs), and its 48 kB throughput probe only every 10 min (`MEASURE_BULK_INTERNET_S`) instead of every 30 s: the phone A phone on mobile data drew 15 kB/s around the clock and lost 12-18 % an hour at night, `Node.internet_way` = kind `internet` or dialed as wifi over a tunnel); no frame for 8 s (Bluetooth 15 s, radio 20 s,
- **Eco beat (task 5ad1, 27.12.2026):** a link over the internet (or whose neighbour said so with `pace {hb, eco}`) does not send offers, list head and heartbeat each on its own clock. They wait and leave as ONE burst every `ECO_S` = 25 s (`Node._eco_beat`: the newest offer of every node, the head every 50 s, an empty burst is a ping), so the radio wakes once. `pace` announces the beat; the neighbour's silence limit is 3 beats + 5 s (a neighbour without `pace` keeps the 5 s beat of 0.134). Offers live `OFFER_LIFE_S` = 100 s. Round-trip ping on such a link every 5 min, own-internet check (1.1.1.1 + name) once a minute while up. Two real nodes: 635 B/s (0.134) -> 97 B/s (`tests/test_akku_5ad1_link.py`). Receipts, certificates, rounds and payments are not held back.
 voice line 90 s; a fresh link that never sent anything 4 s) closes it. On a slow way the limit grows with the measured round
 trip of the heartbeat pongs (`Node.silence_limit`: 4 x (mean + 4 x spread), a fresh link 3 x its handshake time): the phone D
 hotspot with 1-3 s round trip and 40 % loss cut living Wi-Fi links every 10-30 s (15.12.2026, task cab7). `/api/status`
 holds the node lock only for the link snapshot (before: 3 s on the PC, 30 s on the phone B, and every new link waited), the
 own host name lookup is cached (`nearby.host_addresses`, 5 s each without a name server). `GET /api/status`: `links[]` with `kind` and `heard_s`,
 `gone[]` = neighbours whose link closed, `{name, to, kind, ago}` for an hour ("last seen X ago"). `GET /api/nearby`:
 `ways[].status` = off / connected / driver state and `ways[].links`; `nodes[].via` = way it is reachable over now, `last_seen`.
- Manual: `POST /api/nearby/link {key, on}`. A node you disconnected is not dialed again by the automatic for 10 minutes.

## Mobile data limit

- The node counts the bytes (sent + received) of the links it opened over the route **mobile** per calendar month (local time) and keeps the count in `nearby.json`
 (survives restarts, starts at 0 in a new month). Counting runs every 2 s and once more when such a link is closed.
- `POST /api/nearby/ways {allowed, limit_mb}`: `limit_mb` is the monthly limit (0 = no limit, never blocks). `GET /api/nearby` has `mobile: {limit_mb, used_mb, month, paused, until}`.
- At the limit the route is **paused**: its links are closed and it is no longer dialed or scanned; the owner's switch "Mobile data" stays on, Wi-Fi and the other routes are not touched.
 The pause ends in a new month, when the limit is raised, or with limit 0.
- Not counted: links other nodes opened to us, fixed `connect` links, and the traffic of the other routes. The count is BYTE's own payload plus framing, not the operator's bill.

Status: ✅ counter, limit, pause, month reset, no limit, restart tested with `tests/test_mobile_limit.py` (stand-in links). 🟡 not yet measured over real mobile data.

## Firewall

The node must be reachable: UDP 8477 (beacons) and its TCP listen port. On Windows the one rule of "Ways to connect" covers Wi-Fi/LAN.
On Linux with `ufw` allow both from the private networks. A node behind a closed firewall still finds others by probing them
(`nearby.probe`: unicast targets) and dials out; the real test on 2026-12-10 ran this way because `ufw` on the laptop blocks inbound UDP 8477.

## Test

`python -m unittest tests.test_nearby -v`: real UDP discovery between nodes (nobody paired, other network invisible, scan off = invisible),
choice of the best route, failover to Bluetooth when Wi-Fi goes, mobile data only as fallback, manual unlink, route switched off. `tests/test_ways_off.py`: way off -> links closed in < 1 s, way on -> back, silent peer -> last seen.
`python -m unittest tests.test_mobile_limit -v`: mobile data counter, limit, pause, month reset, no limit, restart.

## Classic Bluetooth between computers (`mesh/bt_rfcomm.py`, 11.12.2026)

✅ working on PC (Windows) <-> the laptop (Linux). While the Bluetooth way is allowed the node itself waits on RFCOMM channel 23
and dials every known BYTE device without an open link (lower address dials at once, the higher one after 20 s); the stream
gets a normal link of kind `bluetooth`. Known devices: every neighbour tells its Bluetooth address over any link (message
`bt_addr`), so two devices that met once (hotspot, Wi-Fi, cable) find each other later over Bluetooth alone; also config
`bt_peers`, `POST /api/bluetooth/peer`, paired phones/computers of a Linux host. One line for the app: `GET /api/bluetooth`,
`/api/nearby` `rfcomm`.

**Phones (since 12.12.2026):** the node inside the Android app gets its Bluetooth sockets from the app (byte-app `BtLinkBridge.java`: waits on channel 23, dials channel 23, both through Android's hidden `listenUsingInsecureRfcommOn`/`createInsecureRfcommSocket`, else a service record) over 127.0.0.1:8488 (`bt_rfcomm.AppBackend`, env BYTE_BT_APP, first word the app token). So a phone links over classic Bluetooth with computers and phones like over Wi-Fi and every function runs over it. A phone cannot read its own Bluetooth address (Android gives 02:00:…), it sends no `bt_addr`; its neighbours learn it from its incoming links. real 12.12. (build 2591f5f/43c7cf8, phone A Android 11): Wi-Fi way off on the phone -> the app node dialled the PC (Genesis) on channel 23 by itself in 3.7 s with the address it had learned over the cable link, `connected to Genesis over bluetooth`, ByteSearch «garden» found gartenwelt.byte, the Browser opened it with its picture over Bluetooth (about 120-230 kbit/s, 0.8-1.6 s round trip; «very slow line», pictures on a tap), contact request to Genesis went out with way `bluetooth`; a dropped link came back by itself in 23 s (internal test notes). Phones without a node still use the Bluetooth LE lookups (`ble_auto.py`, `ble_lookup.py`).

**Links that hold (15.12.2026, task 1a02).** Before, Bluetooth links PC <-> phone A / phone E closed every 25-50 s and
carried almost nothing. Cause (PC and phone A logs): at link start each side sent the whole ledger (950 kB) and every
certificate (2 MB) in one message each; over Bluetooth (~20-90 kB/s) that takes 20-60 s, but the receiver only counted a
*whole* message as a sign of life and closed after 15 s (`no sign of life for 15 s`, on the PC then WinError 10053), and the
busy link held the heartbeat of every other link. Now: every received piece counts as a sign of life (`link.receive`), slow
ways (`SLOW_UPD_KINDS`) get ledger/cert pages of 64 entries (`node.SYNC_PAGE_SLOW`), the heartbeat never waits for a busy link
(`Link.send(wait=False)`), a neighbour back within 15 min gets only the newer certificates (`cert_pages(after=)`), RFCOMM keeps
the 15 s send timeout. Real 15.12. (PC + phone A patched, the laptop 0.53 unchanged; (internal test notes):
phone A <-> PC Bluetooth only, 5 min 31 s without a drop, 24/24 operations (chat, 20 kB message, payment «secure», 50 kB
file checked by SHA-256, each both ways; file 68-111 kbit/s); the laptop <-> PC 4 min 24 s without a drop, 14/14. Still open: on a
fresh link (no sync in the last 15 min) the first 2-3 minutes carry the 3 MB initial sync and the first chats wait behind it;
a phone on an older version (phone E 0.50) still drops now and then (its heartbeat still waits), until it is updated.
**0.55 (task c14c):** with 0.54 the heartbeat no longer waited, but the reader threads still did: every reader passed
offers on to all links (`_send_offer`, `_take_offers`) and waited behind the Bluetooth link sending a ledger page, read nothing,
and its Wi-Fi link fell after 8 s (PC : ~80 drops/hour each to phone A, phone B, phone D; py-spy: readers in
`send` from `_send_offer`). Offers now go out with `send(wait=False)` (`Node._gossip`); a busy link gets the next 5 s round.
**Next build after 0.56 (task c14c):** 0.55 still dropped (PC, ~100/10 min): readers also waited in
`shares._broadcast`, `_send_head` and other passes to all links. General fix: while a reader works on a message (`l.busy`)
the heartbeat does not judge its link (the silence is the reader's, not the neighbour's); afterwards the silence counts from
then. A way that really vanished is still closed after 8 s of silence while reading; a stuck send ends at the send timeout.

Fallen: Linux after a restart takes connections only from paired devices («Unacceptable BD_ADDR» in btmon although hciconfig
shows PSCAN): the node runs `btmgmt connectable on` (plain, then `sudo -n`), else the line says so. Windows: sends in 4 kB
pieces (one big send while the other side sends stalled a direction). A first connect right after a failed one can be refused
(EACCES / 10060); the back-off retries after 15 s and it linked by itself within a minute.
Measured 11.12. (build 0cfdeb5/e98ad83): connect 1.2 s, chat 19-137 ms, calls both ways active, delay 190-280 ms.

## ByteSearch over Bluetooth LE for phones without a node (`mesh/ble_lookup.py`, 11.12.2026)

✅ working PC -> phone A (real ). The Android app has no node; until now the Bluetooth LE bridge (`ble_chat.py`) carried
only chat letters, so a phone linked only over Bluetooth saw an empty Browser. Now the bridge also carries
read-only lookups to this node: a phone that says `lookup: true` in its greeting is asked `{"lookup":1,"answers":[...]}`
every second while it searches (else every 3 s) and replies `{"asks":[{"id","path","body"}]}`. Allowed: `/find`,
`/suggest`, `/names/aliases`, `/names/resolve`, the view of a public Share, `/shares/resolve` by id, `/shares/read`
(48 kB per answer). Everything else, private/paid Shares and the owner's folder are refused (`tests/test_ble_lookup.py`).
The node answers with its own view and searches/fetches over all its ways and hops, so the phone reaches sites behind it.
Android changes its Bluetooth address often: every exchange goes to the newest address of the same key, waiting answers
move over; connect timeout 8 s. Measured: search 2-3 s, a 10 kB site with 3 files 35 s (Bluetooth LE writes are slow).
Gap: the phone is still no mesh node, so calls, relaying, hosting and
internet sharing do not run over the phone's ways yet; see the internal decision log W9.

