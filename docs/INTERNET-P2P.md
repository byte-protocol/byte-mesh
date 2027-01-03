# Internet as a way between own devices (direct, peer-to-peer)

decision of 12.12.2026: the internet is one more way of the BYTE network, like Bluetooth, Wi-Fi, hotspot or sound. Two BYTE
nodes connect **directly** over the internet, without a central server in the middle. For now **only between the
owner's own devices** (own-device group, `docs/` of the app: Settings > My devices). Nothing is public: no web page, no
gateway, no tunnel, no account, nothing listed anywhere (memory rule «BYTE nichts online» stays in force).

Code: `mesh/p2p.py` (node side), `mesh/meet.py` (meeting point), wired in `mesh/node.py` (`self.p2p`, messages
`p2p_sync` and `p2p_meet`, `/api/status` field `p2p`). Tests: `tests/test_internet_p2p.py`, `tests/test_p2p_rendezvous.py`.

## Meeting point in every node, relay when punching fails (15.12.2026, task d4bd)

decision of 15.12.2026: «If a device has any internet (mobile data, Wi-Fi, LAN, no matter), BYTE uses it to connect and
relay», also behind carrier NAT; meeting point = any BYTE node with a reachable connection, no central
server of ours, several meeting points, signalling for free. 13:35: no matter which access (mobile data, foreign Wi-Fi, cable).

- **Every node is a meeting point.** The meeting point of `mesh/meet.py` runs inside every node on its internet socket
 (`internet_p2p.meet_serve`, default on), free of charge, addresses only, with limits (512 groups, 16 devices per group,
 5 registrations per second and sender). A stand-alone `mesh.meet` is no longer needed.
- **Meeting points are found by themselves.** A node whose connection is reachable from outside (`reach`: a public local
 IPv4/IPv6 address, or a port forward set as `internet_p2p.reach`) tells every direct neighbour `p2p_meet {eps}` and its
 own devices (`p2p_sync` fields `reach`, `meets`). A device keeps up to 12 meeting points, registers at up to 4 at once
 (configured ones first, then the ones that answer, then untried ones) and moves one that stopped answering for 70 s to
 the back. No single device is needed.
- **NAT kind** (`/api/status` `p2p.nat`): `open` (reachable), `easy` (same outside port toward everybody: punching works),
 `hard` (a new port per destination, like the mobile carrier mobile: punching cannot work when the other side is hard too),
 `unknown` (fewer than two meeting points answered).
- **Host candidates:** own devices also exchange their LAN / private-net addresses (second Wi-Fi, cable, VPN) and try them
 first; never loopback or link-local. Only to own devices (`p2p_sync`).
- **Relay when punching fails:** a device keeps a BYTE link to up to 2 meeting-point nodes («open hello» `BYTP O`/`o`,
 no group secret; the BYTE handshake must prove exactly the node the meeting point named, `node._new_link`
 `p2p_open`). Two devices that cannot reach each other directly then meet through that node with the normal routing and
 the normal relay price of that node (0 when it relays for free). A meeting-point node is never taken as an own device.
- TCP hole punching is not built: through a hard NAT it gets no further than UDP, and through an easy NAT UDP already works.

### Real test 15.12.2026 (task 20261215-133446-d4bd)

PC (internet only through the phone D hotspot, the mobile carrier mobile, outside 198.51.100.209) and phone E (Wi-Fi off,
mobile data only, the mobile carrier mobile, outside 198.51.100.204, carrier address 10.68.0.119), each with a test node of this
branch. Diagnosis first: both NATs are **hard** (STUN: one socket gets different outside ports toward different servers,
phone E 48658/43405, PC 41026/42182), no IPv6 on either side, the carrier address of the phone E is not reachable from the
PC (60 UDP packets, 0 arrived). Stand-in for «any BYTE node with a reachable connection»: a test node on the own VPS,
reachable only for this test (UDP packets beginning `BYT` on port 51820 passed to it, ended by itself, rules and folder
removed ; nothing listed, no other service). PC and phone E were given only that meeting point.

| step | result |
|---|---|
| meeting point | both registered, got each other's outside address in < 20 s (PC learned phone E `198.51.100.204:14692`) |
| hole punching | 71 / 73 hellos sent, 0 arrived (both NATs hard): no direct link, as expected for the mobile carrier mobile <-> the mobile carrier mobile |
| relay fallback | both linked to the meeting-point node over the internet (`relay_links` 1 each) within 2 min of the start |
| chat PC -> phone E | `delivered`, route PC -> meeting node -> phone E, 355 ms (after the node's «Relay» switch was turned on: a new node starts with relaying paused, `pause_relay`) |
| chat phone E -> PC | `delivered` in 1411 ms over the same node, cost 894 (relay price 1:1 of that node, paid by invoice) |
| payment PC -> phone E | 5.00 arrived over the node in 475 ms (offline payment, «not confirmed yet»: the test network has no confirmers) |
| update download | test release 0.54 (signed with a test key, real 22 MB APK) loaded by the phone E over the relay from the PC in about 2 min, SHA-256 checked (`downloaded: true`); first with the node's 1:1 price the test balance was too small for 22 MB, so the node was set to relay free |
| meeting point load | the node answered 47 registrations; signalling cost nothing |

Evidence: (internal test notes)(`result.json`, `run.log`, `console.log`, `pc-node.log`,
`phone E-node.log`, `vps-node.log`), script (internal test notes).

What it means: between two the mobile carrier mobile devices a direct way does not exist (carrier), but they connect by
themselves as soon as **one** BYTE node anywhere has a reachable connection (any home router with a public address or
IPv6, a port forward, a server of somebody who runs BYTE). Among the maintainer's own devices today none has one (all internet
goes through the mobile carrier mobile), so without such a node the internet way between them stays the private device net of
the 12.12. test below. Devices behind ordinary home routers / foreign Wi-Fi (easy NAT) punch through directly
(`tests/test_p2p_rendezvous.py MeetInsideANode`, simulated; not yet with a real foreign router).

## How it works

1. **One UDP socket per node** (`data_dir/p2p.json` keeps the port). The router or the mobile network then gives the
 device the same outside address for every partner (endpoint-independent mapping), which hole punching needs.
2. **Own devices tell each other their addresses** over any BYTE link they already share (Wi-Fi, Bluetooth, cable …),
 in the free control channel: message `p2p_sync` with the group secret and the device's public addresses. It goes
 **only to verified members** of the own-device group (`node._p2p_sync`, `P2P.on_sync`); a stranger's `p2p_sync` is
 ignored. Two devices that each made a secret agree on the older one.
3. **A device with a reachable address** (public IPv4, IPv6, a port forward) is dialed directly later, nothing else is
 needed.
4. **Behind a NAT** (mobile network, home router) a device cannot know its own outside address. Then a **meeting
 point** helps (`mesh/meet.py`, standard library only): it answers «you came from 198.51.100.4:5678» and introduces the
 members of the same group to each other, so both send at the same moment. It sees only small registrations, never
 data; it answers only an allowed group tag (`--tags`, derived from the group secret) and drops everything else
 silently; it keeps entries 90 s and ends by itself (`--minutes`). It belongs on the owner's own infrastructure only
 (cfg `internet_p2p.meet`), is listed nowhere and is not needed when one side is reachable.
5. **Hole punching:** both send small hellos (`BYTP` + `H`, HMAC with the group secret) to each other's address; each
 hello opens the way out in its own NAT, so the other side's hellos come in. A hello without the right HMAC gets no
 answer at all.
6. **The BYTE link:** after a valid hello the smaller node id opens a reliable stream over the same UDP socket
 (`UdpStream`: selective repeat, window 96 × 1100 B, adaptive retransmission) and the normal BYTE handshake runs on it
 (`mesh/link.py`, encrypted, signed). The link has kind `internet`: it carries everything like every other way (chat,
 calls, browser, search, hosting, relaying), routes and prices are the same.

## Switches

- **Internet as a transport** off (`POST /api/settings {"internet_transport": false}`): the internet links close, the
 UDP socket closes, not one packet more leaves (test `test_3_switch_off_closes_and_goes_silent`). On again: the link
 comes back by itself.
- The way switch «Internet» of the app (`nearby.allows_kind("internet")`) also stops it.
- `internet_p2p.on: false` switches only this direct way off.

## Configuration (`internet_p2p` in the node config)

| key | meaning |
|---|---|
| `on` | default true |
| `port` | fixed UDP port (default: random once, kept in `p2p.json`) |
| `meet` | extra meeting points `"host:port"` always used (default none; normally learned from neighbours) |
| `meet_serve` | default true: this node answers meeting-point registrations and open hellos (free) |
| `reach` | port forwards `"public-ip:port"` the owner set: the node announces itself as meeting point there |
| `secret` | fixed group secret (tests and pre-paired setups; normally made and handed over by `p2p_sync`) |
| `allow_private` | also try private addresses (tests on one machine only) |

Meeting point: `python -m mesh.meet --port 47001 --tags tags.txt --minutes 60` (tags file: one group tag per line,
`P2P.tag`).

## Real test 12.12.2026 (task 20261212-062601-9790)

PC (internet over phone D, the mobile carrier mobile, CGNAT 198.51.100.209) and the phone E E (the mobile carrier
mobile, CGNAT 198.51.100.240, private 10.129.9.171), neither has IPv6. Meeting point temporarily on the own mail server
VPS (only UDP port open there is 51820; an iptables u32 rule passed packets starting with `BYTM` to the meeting point,
WireGuard untouched; removed after the test).

- ✅ Both test nodes registered and learned each other's outside address within a second (PC state:
 peer «phone E p2p-test» `198.51.100.240:51228`).
- ❌ No direct link: 80 hellos from the PC, 0 arrived (`hello_in 0`), the same the other way. the mobile carrier does not pass
 UDP between two of its own mobile customers (also not between two sockets of the same customer; a raw punch with a
 spray over 63 neighbouring ports failed too). This is the carrier, not BYTE: no technique without a server in the
 middle gets through it.
- What is expected to work (tested with a simulated port-restricted NAT on each side, not yet with real devices):
 two own devices behind different providers or home routers, a device with IPv6, or one reachable side.

## Through the own device net (real test 12.12.2026, task 20261212-073629-efbb)

When the carrier blocks the direct way (the mobile carrier mobile <-> the mobile carrier mobile above), the same BYTE link runs through the
owner's **private** device net instead: a fixed address of kind `internet` in the node config
(`"connect": [{"host": "127.0.0.1", "port": 18481, "kind": "internet"}]` on one side, `"listen": [{"host":
"127.0.0.1", "port": 18480, "kind": "internet"}]` on the other) and an SSH channel between the two loopback ports over
the owner's own VPS (WireGuard / reverse tunnel that already existed; no new port, no service, nothing public). The BYTE
link inside is the normal encrypted, signed link (`mesh/link.py`); the VPS sees only SSH bytes. The node treats it like
every internet link: the switch «Internet as a transport» closes it and stops dialing.

**A dead forward (task 909d, finding G15).** A local SSH forward whose far end is gone still accepts the TCP connection and
drops it during the handshake, so until 0.105 the PC dialed `127.0.0.1:18481` and `:18482` every ~3.5 s for hours («handshake
over internet from 127.0.0.1:18481 rejected: timed out», 2066 lines in two hours, `node.log` 0.9 MB). Since task 909d every
fixed address of `connect` has its own backoff (`Node._connect`, `Node.dial_wait`): after a failed dial or handshake the
next try waits 4, 8, 16 … s, doubling up to 10 min (`DIAL_RETRY_S`, `DIAL_BACKOFF_MAX_S`); the first rejection is logged,
the tries during the backoff are quiet, and after three failed tries ONE line says «127.0.0.1:18481 (internet): no link
after 3 tries, trying less often (up to every 10 min) until it answers». The moment the far end is back the dial links as
before («connected to …») and the counter is 0 again; a lost link is dialed again after 4 s as before. `node.dial_state`
holds `{fails, next}` per address. Test: `tests/test_link_robust.py`.

Real devices, both on the mobile carrier mobile LTE (PC through the phone D, public 198.51.100.209; phone E, WireGuard
endpoint 198.51.100.240), no Wi-Fi, no cable between them:

| step | result |
|---|---|
| link | kind `internet` up 3.1 s after the PC node started; 3232 kbit/s, 252 ms round trip |
| chat PC -> phone E | `delivered` in 139 ms, 726 B, route PC -> phone E; inbox of the phone E `received`, `seen_from.kind internet` |
| chat phone E -> PC | `delivered` in 137 ms, 738 B; inbox of the PC `received` |
| «Internet as a transport» off (PC) | link closed after 2.1 s, no new connection and 0 bytes on the carrier for 20 s |
| on again | link back after 3.0 s |

Evidence: (internal test notes)(`result.json`, `run.log`, `pc-node.log`, `vps-sicht.txt`, script
`run_inet.py`). The carrier in the test is the script's SSH channel (paramiko, (internal test notes); a carrier
inside BYTE (e.g. the meeting point relaying when punching fails) is not built (owner's decision: it would put a BYTE
service on an own server).

Found and fixed in this run: on Windows a log line with «→» in a cp1252 log made `POST /api/chat` answer 400 although the
message was delivered (`Node.event` now falls back to ASCII instead of failing the action).

## Mobile data as a full way, tunnel links (21.12.2026, task 75c8)

owner 21.12.2026 18:35: the phone on mobile data (own hotspot open, no Wi-Fi) showed «Connection restricted – Connect to
Wi-Fi». He does not want the phone forced into a Wi-Fi: mobile data must be a full way to the other devices.

- **Why «restricted»:** the Android self-test counted «no Wi-Fi» as a problem whatever mobile data did, and the way
 «Mobile data» was off from the factory (Android `Connection.pathAllowed`, desktop `paths.rs`, node `nearby.allowed`).
 Since 0.86 mobile data and the internet are on from the start on every platform (the monthly limit guards the plan),
 the self-test says what is possible without Wi-Fi, and the Connect page line of Internet / Mobile comes from `p2p` of
 `/api/status` (no meeting point yet / meeting point known / NAT hard) instead of «Searching».
- **What mobile data can do today:** two devices on the same mobile carrier are both behind a hard NAT (see the real
 tests above): no direct link, and no device of the maintainer's is reachable from the internet, so there is **no
 meeting point** among them. A reachable BYTE node (a server, a home router with a public address or IPv6) is the only
 way; setting one up is the owner's decision (memory «BYTE nichts online»).
- **Through the owner's private device net (WireGuard hub on the own VPS):** the phone's tunnel address and the laptop's
 are peers of the same hub; the hub forwards between them (the hub script lists the phone as a device now) and the laptop
 routes the phone's tunnel address through its WireGuard interface. The laptop node dials the phone's listener
 (`connect` `{"host": <tunnel address>, "port": 8481, "kind": "internet"}`), nothing new on the server, nothing public.
- **Bug found and fixed (0.86):** a link arriving over a tunnel interface (`tun0`, `wg*`, `utun*`, …) was classed as
 **cable** by `nearby.way_of_ip`; a phone has no cable switch, so `allows_sock` closed every such link at once (the laptop
 saw «Connection reset by peer» on each dial, the phone logged nothing). Now a tunnel interface is the way `internet`
 (`TUNNEL_IFACES`): the Internet switch and `internet_transport` decide, `Node._over_internet` counts the link as an
 internet link (the switch «Fully offline» closes it), `link_way` reports it as `internet` so the app shows it under
 Internet. Test `tests/test_tunnel_way.py`.

## Both sides name the link alike (21.12.2026 20:05, task ccd0)

The owner, on the road on mobile data with the phone (0.87, linked to the laptop over the device net as above): every search
in Browse failed with «No results from Bing – gateway: No route to this device right now» and «No internet results – No
internet gateway in reach», although the laptop held a live link to the phone and shared its internet.

- **Cause:** the laptop dialled the phone with `kind: internet`, the phone's TCP listener is `kind: wifi`, and the
 handshake gave each side its own name for the same link. `route_selection.edges` keeps a link only when both offers
 name it alike, so the link was dropped from every route choice: the phone saw the laptop's gateway in the map and had
 **no route** to it (the laptop, asked for a route to the phone's gateway, said «No route over the allowed transports»
 the same way).
- **Fix (0.88):** the dialer puts the kind it dialed into its hello (`link.handshake`, `TCP_KINDS` wifi / internet) and
 a TCP listener takes that name for the link; an older dialer sends none and the listener's kind stays. The route choice
 additionally counts a link one side still calls `wifi` and the other `internet` (an older node) as an internet link. A
 link dialled as `wifi` over a tunnel gets the internet's silence time (15 s, not Wi-Fi's 8 s). Tests
 `tests/test_link_kind.py` (6).
- **Own gateway direct (W10 for the web):** the phone's privacy slider (3 relays) asked for three relays of other owners in
 front of the laptop's gateway; among the owner's devices there are none, so every search would have ended in «No relay
 available, you set 3» with a «Search with 0 relays» button. To an internet gateway that is one of the **own** devices
 (signed own-devices group) the connection now runs direct like every other connection to an own device: relays in front
 of one's own device hide nothing from oneself. Test `test_privacy.RealNodes.test_own_gateway_runs_direct`. The phone
 is not in the group yet (PC, laptop, phone A are): until it joins, its searches offer the one-tap «Search with X relays».
- **Stop-gap on the laptop (21.12. 20:12):** its `connect` entry for the phone says `kind: wifi` for now, so the phone's
 0.87 listener and the laptop name the link alike without a new build on the phone; with 0.88 on both sides the entry
 can say `internet` again.
- **Seen on the way:** the phone's app (EMUI) stops in the background a few minutes after the screen goes off (diag stops,
 ports 8480/8481 closed, the laptop's link falls with «no sign of life»); it comes back when the app is opened. Battery
 settings of the phone (App launch: manual) would keep it running; not changed here.

## Dial-back: the phone dials the dial-in node itself (24.12.2026 21:42, task 4616)

Phone E (mobile data, CGNAT) has no `connect` entry: the dial-in node at the owner's VPS dials it (`connect` 10.20.0.4:8481,
kind internet, over the device tunnel). On 24.12.2026 the phone killed the node in the background at 17:56; when the owner
opened the app at 21:41:37 the node started within 3 s, the owner searched at 21:42:28 and got «gateway: No destination for
this request. · showing only what this device knows», and the dial-in node's next try (every minute at most since 0.108)
linked at 21:43:45. Two minutes without a network after every app start, and a sentence that blamed the gateway.

Since 0.112 a node remembers who reached it over the internet and dials back: the dialer puts its own listening ports into
the hello (`link.handshake`, field `listen`, the ports of its TCP listeners that are not loopback), the listener keeps the
address it saw on the socket together with the first announced port in `<data>/dialback.json` (at most `DIALBACK_MAX` = 4
entries, the newest stay; an entry nobody refreshed for 30 days is dropped on load) and starts a dialer for it at once,
exactly like a `connect` entry (`Node._dial` → `_connect`: the same backoff, one dialer per address, nothing dialed while a
link to that node is open, `dialback.json` entries carry the node id for that check). After a restart the dial-back entries
are dialed together with the fixed addresses, so the phone has its link seconds after the app opens instead of waiting for
the other side. Only internet ways are kept (`l.kind == "internet"` or `_over_internet`): Wi-Fi and hotspot neighbours are
found by the nearby radio anyway. Never kept: loopback and the node's own addresses (an SSH forward ends on the dial-in
node itself, its source is its own address: dialing it would be «connection to myself» every minute). One History line
says it once: «BYTE-Brook95 reached me over the internet from 10.20.0.1: from now on I dial 10.20.0.1:8481 myself after
a restart». Without any open link the route answer now says «Not connected to any BYTE device yet: looking for devices,
this takes up to a minute» (`node.NO_LINK_NOTE`, both route paths) and the app repeats the search once after the first
link. The entry follows the node that really answers at the address (`Node._note_dialed`): phone E saw the laptop's dial arrive
from the hub's address 10.20.0.1 (the device tunnel lets only the hub through), so the entry named the laptop while the
dial-in node answers at 10.20.0.1:8481; the dialer compares the open links with the node that answered its last dial there,
not only with the entry, so a linked node is never handshaked again every few seconds. Tests: `tests/test_dialback.py`
(remembered on disk, dialed back after a restart while the other side sits in a long backoff, the entry follows the node
that answers, Wi-Fi neighbours not kept, own addresses never, the note).

## Open

- A real direct link between two own devices on different networks (e.g. a home router or another provider) is not
 tried yet (simulated in `tests/test_p2p_rendezvous.py`).
- No device of the maintainer's has a reachable connection today, so there is no real meeting point among them; the VPS test
 node was a stand-in for 10 minutes and is gone.
- Port forward by the router itself (UPnP / NAT-PMP / PCP) would make more home devices reachable meeting points: not built.
- IPv6 on the mobile carrier mobile needs the APN «IPv4/IPv6» on the phones (today IPv4 only).
- The app shows `p2p` in `/api/status` only; a line in the Connect page is not built (UI belongs to the Home rework).

## A node without `listen` (found 25.12.2026, task 2e51)

The desktop shell wrote node configs without a `listen` key (byte-app `node_run.rs` new_config), so the PC node never
accepted a neighbour on TCP 8481 and never sent a nearby beacon (`nearby._beacon` reads the first wifi/lan listener port):
the laptop on the PC's own hotspot found the PC only over the p2p internet path (UDP 23834), which dropped every few minutes
(«no sign of life for 15 s») and took up to 14 min to come back after a node restart. Since this change `node.main` adds
`DEFAULT_LISTEN` (`0.0.0.0:8481`, kind `wifi`, what every phone and the laptop already use) when the key is missing and
saves it; an explicit list, also `[]`, is the owner's choice and stays. Tests build their nodes directly and are not touched.
