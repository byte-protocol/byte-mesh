# Relay ways

Since 0.6 the owner of a device chooses **over which ways it relays for others**, separately from the ways it uses to
connect itself (Connect page of the app, part "Relay"). Example: the phone is connected over Bluetooth and relays for the
devices that joined its hotspot. Relay = pass network traffic on as a node and earn with it (1:1 + own markup, default 0 %, or free: [`PRICING.md`](PRICING.md)).

## Setting

`config.json` / `POST /api/settings`:

| Field | Meaning |
|---|---|
| `relay_ways` absent or `null` | relays over every way (behaviour before 0.6) |
| `relay_ways: ["hotspot", "bluetooth"]` | relays only for neighbours linked over these ways |
| `relay_ways: []` | relays over no way (connected, but nobody passes through) |
| `pause_relay: true` | the Relay switch is off: no relaying at all (unchanged) |

Way ids are the tile ids of the app: `wifi`, `lan` (cable), `hotspot`, `bluetooth`, `sound`, `call` (phone call, since
12.12.), `usb` (USB/ESP32), `radio`, `internet`, `mobile`.

Since 0.11: relaying is off from the factory (`relayways.DEFAULT_ON = False`); the
app asks once at its first start «Pass data on and earn BYTE?» (Yes and 1 % chosen, `pause_relay: false, markup: 1`).
«Share your connection» shows one card per connection: the hotspot first (suggested), every other way behind «Add
connection» (the ways this device has; a way it cannot share, e.g. a Wi-Fi chip without AP mode, is greyed with the
reason). Switching a card on or adding one asks its price in BYTE in the same step (`relay_way_markup`, [`PRICING.md`](PRICING.md));
each card can be switched off or removed. Cards = the ways the owner added plus every way in an explicit `relay_ways`.

Before (0.10) the round switches under «Share your connection» (Hotspot, Bluetooth,
Sound, Call) ARE the relay ways: on = the way runs and the node relays over it, off = no relaying over it. The hotspot
device relays for its clients and earns: [`HUB.md`](HUB.md).

## What it does

- **The node refuses** a relay request that came in over a link of another way ("does not relay over this way",
 `node._relay`). A Wi-Fi link is `wifi` or `lan` by its interface, plus `hotspot` when it runs over a BYTE hotspot (this
 device joined a `BYTE-Mesh-…` network, or the address lies in a hotspot range: 192.168.137.x Windows, 10.42.0.x
 NetworkManager, 192.168.72.x Ambio OS hostapd, 192.168.71.x ESP32, 192.168.43.x / 192.168.49.x Android).
- **The offer** carries `relay_kinds` (the link kinds of the chosen ways); `route_selection.routes` only plans a route
 through this node when it enters over one of them, so senders do not run into the refusal. The kinds are coarse
 («wifi» = the ways Wi-Fi, cable and hotspot), so since 0.190 the offer also carries `relay_from`: the ids of the open
 links the refusal check would take (`relayways.allows` over `link_ways`, only when `relay_ways` is set), and
 `route_selection.relays(offer, kind, prev)` / `privacy.carrier_ok` plan a route through the node only from one of
 them; an offer without the field (0.189 and older) is planned by the kinds alone, `offer_shape_ok` refuses a
 `relay_from` that is no list of ids or longer than the links. Found live on 1.1.2027 (release watch run 26): phone D
 (internet switched off, relaying on some Wi-Fi ways only) refused the PC's payment twice with «does not relay over
 this way» although every sender planned through it. The map it plans on
 (`route_selection.edges`) is built once per call and linear in the links since task 3812 (security audit 6373 E4;
 an offer with more than `route_selection.OFFER_LINKS_MAX` = 256 links confirms no edge; see PRIVACY.md, last section).
- **Relay book** (`mesh/relayways.py RelayBook`): per neighbour the bytes and requests relayed for it, the credit earned
 (relay price minus what was paid onward) and when. `GET /api/status` → `relay`:
 `{on, ways, price, markup, free, choices, for: [{id, name, ways, bytes, requests, earned, ago, active}], earned, bytes}`
 (`price` = rate, `earned` in BYTE).
 The counts live in memory (since the node started); the earned balance itself is in the ledger as before.

## Evidence

`tests/test_relay_ways.py` also: A -call- R -wifi- T, R relays only over `call`: chat delivered over A-R-T, R lists A
with the way `call` (`test_relay_over_the_phone_call_way`).

`tests/test_relay_ways.py` (4 tests, real nodes on 127.0.0.1): A -bluetooth- R -wifi- T. R relays only over
`hotspot` → A finds no route to T; R switches to `bluetooth` → chat A → T delivered over A-R-T, R lists A with the bytes,
earned 0 as a free relay (`relay_free`). Run: `python -X utf8 -m unittest tests.test_relay_ways -v`.

Real devices, 2026-12-11 (build 0.6 9df7ddb/2b31fbe on PC and the laptop): a temporary node T on the PC linked only to
the laptop over Wi-Fi, the PC node «Genesis» linked to the laptop too. the laptop relay ways `["bluetooth"]` → T finds no
route («No route over the allowed transports»); `["wifi"]` → chat T → the laptop → Genesis delivered in 6 ms, the
the laptop lists T under `relay.for` with 1171 bytes and the ways `hotspot, wifi` (the PC hotspot 192.168.137.x is recognised
as a hotspot). The laptop's own price (1) was set to the default 0 for the test and restored afterwards; with price 1 the
route existed but T (no balance) got «no credit». Log: (internal test notes).

