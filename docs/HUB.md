# Hub relay: the device in the middle relays and earns

decision of 12.12.2026: first connect to the BYTE network over any way; relaying is voluntary and chosen per way.
Wherever one device carries the data of others, it is a relay: it counts what passes and earns by the relay rules
(1:1 + its own markup in %, or free: [`PRICING.md`](PRICING.md)).

## Ways and who is in the middle

| Way | Who carries the data of others | How BYTE counts it |
|---|---|---|
| Hotspot (Wi-Fi) | the device that opened the hotspot (access point) | **hub relay** (this page): its clients do not link with each other, their data goes as an onion through the hotspot device |
| Bluetooth, sound, phone call, USB/ESP32 | the device with links to several others (one link per pair) | already a relay: `node._relay` for links of the chosen relay ways |
| Wi-Fi of a home router, cable | the router (no BYTE device) | nothing: direct links between the devices, free |
| Internet | relays and gateways of BYTE | relay / gateway price |

## Hotspot: what happens

- **Switch on** (relay on, the way `hotspot` among `relay_ways`, i.e. the round switch «Hotspot» on Home): the node of
 the hotspot device sends each client `{"type": "hub", "on": true, "members": [...]}` = its hotspot clients that are
 not its own devices. A client closes its direct link to a fellow member and does not take a new one while the hub is
 on (event «over the hotspot of X (it relays and earns), no direct link»). Their data runs A → hotspot device → B, one
 relay, priced and paid as every relay, counted once in its relay book (`/api/status` → `relay.for`, `relay.hub`).
 The list goes out again on every new link, also when the same client reconnects before the old link is forgotten
 (12.12.2026, Phone A Phone F: EMUI froze the app in the background, the PC reconnected and never heard of the hub).
- **Switch off**: the hub sends `on: false`, the clients link directly again: plain Wi-Fi, free, nothing counted.
- **Who is a client**: a Wi-Fi link whose local address is the access point of a hotspot range
 (`relayways.HOTSPOT_NETS`, x.x.x.1) with the other end in the same /24, or any link over the own BYTE hotspot.
- Default: `relay_ways` absent = every way, so a device that opens a hotspot with its relay on is a hub. Older nodes
 ignore the `hub` message and keep linking directly.

## Abuse

- **Paying oneself**: the own devices of the hotspot device are no members; they reach everybody directly. No hub
 earnings from moving the own BYTE between the own devices.
- **Counting twice**: there is no second counter. The packet is counted once, by the hub, where every relay counts
 (`node._relay`); the direct link it replaces is closed.
- **Fair share per link** ([`FAIRSHARE.md`](FAIRSHARE.md)): every client is one direct neighbour of the hub, so one
 client cannot take the whole capacity of the hotspot device.
- **Sybil guard** ([`PRIVACY.md`](PRIVACY.md)): many keys behind one hotspot share one network attachment and count as
 one relay in a privacy chain.
- **Limit**: a changed app can still link directly past the hub (the access point forwards anyway); then the hub just
 earns nothing for that pair. Nobody pays twice. A client without balance cannot reach its fellow clients over a
 paid hub (as with every paid relay); a free hub (`relay_free`) costs nothing.

## Evidence

`tests/test_hub.py` (4 tests; the 4th: a reconnect of the same client hears the hub again; real nodes with a genesis on 127.0.0.1; C is told that A and B are its hotspot clients):
switch off → A pays B directly (route A-B), C relays nothing; switch on → the direct link A-B closes (also every new
dial), A pays B over A-C-B, C earns exactly 1:1 (1301 BYTE for 1301 bytes), one request in its relay book, the sum of
all balances unchanged; switch off again → the direct link comes back. Own devices are no members, the hub never blocks
itself. Real devices: **not tested yet** (needs two BYTE devices on the hotspot of a third). One client on a real hotspot:
Phone A Phone F (BYTE-Glen15, Android hotspot 192.168.43.1) with the PC as client, 12.12.2026 09:12: the PC shows
`relay.hub.via` = BYTE-Glen15 with 1 member.

## Only the access point is a hub (security audit 26.12.2026, task 6373)

Until 0.129 the client side took `{"type": "hub", "members": [...]}` from ANY neighbour whose link ran over the same
/24: a device in the home Wi-Fi could declare itself the hub and every node closed its direct links to the others (all
traffic over the impostor: its wage, 0-relay traffic visible to it, selective dropping), one message every 3 s. Now
`hub.is_access_point`: the other end of my link to the claimed hub must be the `.1` of my own /24, the device that
carries the Wi-Fi (Windows 192.168.137.1, Android 192.168.43.1, Linux 10.42.0.1 all are). Unknown addresses (tests) as
before. `docs/SECURITY-AUDIT-6373.md` E2, `tests/test_security_6373.py` HubAccessPoint.
