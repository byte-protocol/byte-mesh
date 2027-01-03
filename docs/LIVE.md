# BYTE Live: every source is a channel, every viewer pays per byte

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ video with sound (1.1.2027, task 2b3b): `tests/test_live_media.py` (5/5: over a relay 51 of 60 pictures at 20/s and every sound piece byte for byte), the app's `tools/live_stream_test.py` (12 pictures/s shown, the played sound is the 440 Hz tone, 0.0 % silent 20 ms windows) and PC → Ultrabook over a slow Wi-Fi (round trip median 1.2 s): 9.1 pictures/s at the Ultrabook's node, 10/s on its screen, the tone whole (3.4 % silent windows), 7.4 MB paid 1:1; ✅ sensor channels and video frames in `tests/test_live.py` (5/5) over Owner → Relay → Getter; ✅ real phone A → PC (14.12.2026, build 0.30): location, battery, motion and camera pictures arrive and are paid per byte; 🔧 the laptop through the PC not reached in the shared test network (route candidates empty), phone B and phone E not reached. Details and numbers: byte README «Status of every feature», Live row.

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
| Video channel | pictures and sound of the last 4 s (at most 4 MB); a viewer pulls again right after each reply and gets every piece since its last pull (pictures older than 1.5 s skipped, newest first within its budget, sound always), so it sees the camera's rate, up to 12 pictures a second; size and rate follow the slowest viewer's line (`demand_kbit`) and the sending device's own speed. A viewer up to 0.192 gets the newest picture only |
| Sound | a «Sound» chip for camera (microphone) and screen (its sound), and «Sound» as a source of its own (kind `audio`, contacts only from the factory). Opus at 32 kbit/s (about 4 kB/s) in self-contained pieces of 0.5 s (WebCodecs, Ogg, Chromium 94+) or about 1 s (MediaRecorder, older WebViews). The viewer plays the pieces as one chain, pictures in step with the sound, 1-4 s behind the camera depending on the line. A WebView without MediaRecorder says «Sound needs a newer Android System WebView on this device · pictures only», one without Web Audio «This device cannot play the sound · pictures only» |
| Too slow | below 40 kbit/s (Bluetooth, sound, a bad call) the viewer sees «Line too slow for pictures: they come seldom», sensor values still arrive |
| Privacy | the pull is an onion request over the route the privacy slider chooses (3 relays by default, `mesh/privacy.py`); the owner's node sees the viewer only when the channel is `contacts` (the request proves the viewer's key); relays see ciphertext |

## How it works (`mesh/livestream.py`)

1. **Switch on:** `POST /api/live/channel {channel: "gps", kind: "sensor", title: "Location", who, wage, on: true}`.
 The node writes the channel into its signed offer (`live: [{name, kind, title, rate, who, seq}]`), so every device in
 the topology sees what is live and what it costs before it asks (`GET /api/live` → `available`).
2. **Publish:** the source posts values to its own node: `POST /api/live/publish {channel, data}` (any small JSON, at most
 4 kB) or `{channel, blob, mime?}` (a base64 JPEG/WebP/PNG, at most 512 kB; a canvas data URL is fine) or
 `{channel, audio, audio_mime, dur_ms, ago_ms}` (a base64 sound piece that plays on its own, at most 96 kB; `ago_ms` = how
 long ago it began by the source's sound clock). The answer carries `seq`,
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

## Local interface for devices (ESP32, scripts)

✅ for scripts and apps on the same device (`/api/live/channel`, `/api/live/publish` in `mesh/livestream.py`; the app's sensor and camera loop uses it, real phone A → PC 14.12.2026; `tests/test_live.py` 5/5 on 2027-01-01); 💡 an ESP32 with its own radio.

The node listens only on `127.0.0.1:8480` and asks for the token (`docs/INTERFACE.md`). A script on the same device
publishes with two lines:

```python
import requests
requests.post("http://127.0.0.1:8480/api/live/channel", json={"channel": "temp", "on": True, "wage": 0}, headers={"X-Byte-Token": TOKEN})
requests.post("http://127.0.0.1:8480/api/live/publish", json={"channel": "temp", "data": {"c": 21.5}}, headers={"X-Byte-Token": TOKEN})
```

and reads a watched channel with `POST /api/live/pull {node, channel, since}` (the samples newer than `since`); the app's
player reads pictures and sound with `POST /api/live/media {node, channel, since}` (the pieces the node received after
its number `since`, base64, each with the owner's time `t`, `tr` v|a, `mime`, `dur`; a new player, since 0, gets the last
second). An ESP32
with its own radio is a later step: it would talk to the node of a nearby phone or PC over the ESP32 bridge
(`mesh/esp32_bridge.py`) and publish into a channel there; the maintainer has one, nothing is built for it yet. A WebSocket
feed is not needed today: one HTTP call per value is enough for a sensor, and the app's camera loop posts a
picture per call.

## A channel by name (16.12.2026, 0.72)

`POST /api/live/mount {"channel": "gps", "name": "@word"}` shows the channel at `word.byte/live/gps` (name empty: at the
short address `three-words.id.byte/live/gps`); the channel's `address` in `/api/live` reads that from then on.
`POST /api/live/watch {"address": "word.byte/live/gps"}` resolves the name and watches the device + channel it points
to; the Browse page does the same when such an address is typed. Details: `docs/IDENTITY.md` §1.

## Limits (honest)

- Pictures are single JPEGs (no video codec between pictures): about 10-20 kB per picture at 480 px, so 10 pictures a
 second need about 1-1.5 Mbit/s; a slower line gets smaller and fewer pictures, below 40 kbit/s (Bluetooth, a data call)
 a picture every few seconds at best, the app says so. The sound needs about 35 kbit/s.
- The viewer's app plays 1-4 s behind the camera (the sound leaves the sender piece by piece, a late line grows the
 buffer). Fine for watching, not for a conversation (calls: docs/CALLS.md).
- Not measured yet: an Android phone as the sender with its real camera and microphone, the Linux desktop app's
 WebKitGTK as viewer (the Ultrabook viewer ran the app page in Chromium).
- The owner must be online; nobody keeps the stream for later (like files). A recorder or a relay
 that republishes a stream is a later step.
- A viewer can keep what it fetched (any viewer of anything can); the app's warning before location, camera and screen
 go live says exactly that.
- `anyone` channels are public to the whole topology; `contacts` channels prove the viewer's key, so an `anyone`
 channel sees viewers only as anonymous counts.
