# BYTE Live: every source is a channel, every viewer pays per byte

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ sensor channels and video frames in `tests/test_live.py` (5/5) over Owner → Relay → Getter; ✅ real phone A → PC (14.12.2026, build 0.30): location, battery, motion and camera pictures arrive and are paid per byte; 🔧 the laptop through the PC not reached in the shared test network (route candidates empty), phone B and phone E not reached. Details and numbers: byte README «Status of every feature», Live row.

decision of 14.12.2026: «Mach mal ganz was Simples.» One universal building block: anything that produces data over time
becomes a **named live channel** on the device that produces it. The phone's sensors today (location, battery, motion),
the camera as a live picture stream, later an ESP32 reading, PC information, the screen. Others **fetch** the
channel and **pay per byte**, exactly like a relay or a hosted site: nobody sends anything unasked, nobody in between
keeps a copy, no platform in the middle.

## In short

| | |
|---|---|
| Address | `<device>/<channel>`, with a bought name `hanspeter.byte/gps` |
| Who may watch | `anyone` (public, like a web site) or `contacts` (only confirmed contacts). Location, camera and screen are `contacts` from the factory |
| Price | the owner's **wage** in percent of the fetched bytes: 0 = free, 100 = 1:1 (one BYTE per byte, the factory setting like a relay), up to 500 %. Relays on the way take 1:1 plus their own wage as always |
| Who pays | the viewer, with every pull: relays and owner. Direct neighbour and wage 0 = free |
| Sensor channel | keeps the last 300 values; a viewer pulls once a second and gets everything newer than what it has |
| Video channel | keeps only the newest picture (JPEG from the app's camera); a viewer pulls again right after each reply; size and rate follow the slowest viewer's line (`demand_kbit`) |
| Too slow | below 40 kbit/s (Bluetooth, sound, a bad call) the viewer sees «Line too slow for pictures: they come seldom», sensor values still arrive |
| Privacy | the pull is an onion request over the route the privacy slider chooses (3 relays by default, `mesh/privacy.py`); the owner's node sees the viewer only when the channel is `contacts` (the request proves the viewer's key); relays see ciphertext |

## How it works (`mesh/livestream.py`)

1. **Switch on:** `POST /api/live/channel {channel: "gps", kind: "sensor", title: "Location", who, wage, on: true}`.
 The node writes the channel into its signed offer (`live: [{name, kind, title, rate, who, seq}]`), so every device in
 the topology sees what is live and what it costs before it asks (`GET /api/live` → `available`).
2. **Publish:** the source posts values to its own node: `POST /api/live/publish {channel, data}` (any small JSON, at most
 4 kB) or `{channel, blob}` (a base64 JPEG, at most 512 kB; a canvas data URL is fine). The answer carries `seq`,
 `viewers` and `demand_kbit`: the app's camera loop uses `demand_kbit` to pick picture size and rate.
3. **Watch:** `POST /api/live/watch {node, channel, on: true}`. The node's pull loop (`_loop`) plans a route with
 `routes_for("send", {type: "live", node, channel})` (destination price = the channel rate from the offer) and sends ONE
 onion request per owner for every channel of that owner it watches: `{kind: "live", channels: {gps: since, camera: since}, kbit}`;
 back come the samples newer than `since` per channel in the head and the newest frames as content (`frame_len` per
 channel). One request, one round trip, one invoice instead of one per channel (measured 14.12. on the phone A: four
 channels = four invoices a second, each receipt a TPM signature of 1-3 s on the PC, so the line fell to 6 kbit/s). It measures bytes and duration (→ `kbit`, `rtt_ms`), books `cost` and `bytes`, and tells its
 `kbit` with the next pull. Video channels are pulled again 50 ms after each reply, sensor channels once a second;
 after an error 2 s, after a refusal 5 s.
4. **Serve:** the owner's node (`serve`) checks `who`, records the viewer (device key when proven, else anonymous for 20 s),
 keeps the viewer's `kbit` for `demand_kbit`, and counts `pulls`, `bytes_served` and `earned` (rate × bytes). The money
 itself flows as for every delivery: the viewer's `request` promised rate × bytes, the receiving link books
 `receivable`, invoices and receipts follow (`docs/PRICING.md`).
5. **Invoices:** a live pull does not trigger an invoice per reply like a page does: the owner invoices a viewer every
 `INVOICE_S` (5 s) or as soon as `INVOICE_MIN` (2000 BYTE) is open (`invoice_due`, node `_destination`).
6. **Off:** the channel leaves the offer, kept values and the frame are dropped, a pull answers «not live: this channel is
 off»; the viewer's switch stays on and shows the refusal, so it continues by itself when the owner is back.

`live.json` in the data dir keeps the channel settings and the subscriptions (not the values), so both survive a restart.

## Local interface for devices (ESP32, scripts) 💡

The node listens only on `127.0.0.1:8480` and asks for the token (`docs/INTERFACE.md`). A script on the same device
publishes with two lines:

```python
import requests
requests.post("http://127.0.0.1:8480/api/live/channel", json={"channel": "temp", "on": True, "wage": 0}, headers={"X-Byte-Token": TOKEN})
requests.post("http://127.0.0.1:8480/api/live/publish", json={"channel": "temp", "data": {"c": 21.5}}, headers={"X-Byte-Token": TOKEN})
```

and reads a watched channel with `POST /api/live/pull {node, channel, since}` (the samples newer than `since`). An ESP32
with its own radio is a later step: it would talk to the node of a nearby phone or PC over the ESP32 bridge
(`mesh/esp32_bridge.py`) and publish into a channel there; the maintainer has one, nothing is built for it yet. A WebSocket
feed is not needed for the prototype: one HTTP call per value is enough for a sensor, and the app's camera loop posts a
picture per call.

## A channel by name (16.12.2026, 0.72)

`POST /api/live/mount {"channel": "gps", "name": "@word"}` shows the channel at `word.byte/live/gps` (name empty: at the
short address `three-words.id.byte/live/gps`); the channel's `address` in `/api/live` reads that from then on.
`POST /api/live/watch {"address": "word.byte/live/gps"}` resolves the name and watches the device + channel it points
to; the Browse page does the same when such an address is typed. Details: `docs/IDENTITY.md` §1.

## Limits (honest)

- One picture per pull, so the frame rate a viewer sees is bounded by the round trip over its relays (measured: see the
 README row). Sound or a bad Bluetooth link carry a picture every few seconds at best, the app says so.
- The owner must be online; nobody keeps the stream for later (like files). A recorder or a relay
 that republishes a stream is a later step.
- A viewer can keep what it fetched (any viewer of anything can); the app's warning before location, camera and screen
 go live says exactly that.
- `anyone` channels are public to the whole topology; `contacts` channels prove the viewer's key, so an `anyone`
 channel sees viewers only as anonymous counts.
