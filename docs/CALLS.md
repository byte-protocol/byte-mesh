# BYTE calls: voice between devices

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-of-every-feature).*

Talk from one BYTE device to another over whatever links them: Wi-Fi/LAN, a hotspot, Bluetooth, a cable, an ESP32,
or several of these in a row. No server, no phone number, no account. Code: `mesh/call/` (one package, its own file
boundary); the node only routes `call_*` messages to it and offers `/api/call*`.

| What | Level | Evidence |
|---|---|---|
| Call PC <-> the laptop over Wi-Fi (PC hotspot) | ✅ working | 11.12.2026, 30 s, Opus 24 kbit/s, 0 lost, ping median 2.3 ms, mouth-to-ear about 47 ms one way (click round trip 93 ms) |
| Call PC <-> the laptop over Bluetooth (RFCOMM, no pairing) | ✅ working | 11.12.2026, 30 s, Opus 16 kbit/s in 40 ms packets, 0 lost, ping median 116 ms, mouth-to-ear about 217 ms one way |
| Call PC <-> phone B (Ambio OS, armv7) over Wi-Fi (phone hotspot) | ✅ working | 11.12.2026, 30 s, Opus 24 kbit/s, 0 lost, ping median 10 ms, mouth-to-ear about 105 ms one way |
| Call over a relay (two hops, end-to-end key) | ✅ working | `tests/test_calls.py` (real nodes on 127.0.0.1, relay sees only ciphertext) |
| Way changes during a call (Wi-Fi off, the same device comes back over Bluetooth) | ✅ working | `tests/test_calls.py`; not yet on real devices |
| Calls only between contacts (friend request accepted on both sides, or own device): the node refuses `start` to others and drops their invitations before anything rings ([CONTACTS.md](CONTACTS.md)) | ✅ working | `tests/test_contacts.py`; byte-app `tools/call_ui_test.py` |
| App: call button in the contact's profile (Contacts), ringing screen, accept / decline, mute, hang up | ✅ working | byte-app `tools/call_ui_test.py` 28/28 (two real nodes, contacts by invitation link, two headless pages, fake microphone, sound off, hang up tapped like a person: held 180 ms) |
| Hang up ends both sides, also when the hangup frame is lost | ✅ working (0.38) | `tests/test_calls.py` `test_lost_hangup_ends_both_sides`; the app keeps its buttons between state changes (a tap no longer gets lost in the 400 ms redraw) and shows «Call ended» at once |
| Microphone and loudspeaker on the real devices | 🔧 in development | the app path (WebAudio) is tested with a fake microphone only; no call with real voice on two real devices yet |
| Android (Java app without the Python node) | 💡 planned | the button does not show there |
| Price per byte for relayed voice | 💡 planned | relays forward calls free of charge today (fair share still applies) |

## How a call runs

```mermaid
sequenceDiagram
 participant A as Caller (node A)
 participant R as Relay (optional)
 participant B as Callee (node B)
 A->>R: call_inv (sealed to B's node key: A's id, name, one-time key, codecs, signed by A)
 R->>B: call_inv (R notes: call id -> A, B)
 B-->>A: call_rng (sealed to A's one-time key: B's one-time key, codec, signed by B) - it rings
 Note over A,B: both ends now share a fresh call key (X25519 of the two one-time keys)
 B-->>A: call_ctl accept (end-to-end encrypted)
 A->>B: call_med voice (end-to-end encrypted), 20/40/60 ms per packet
 B->>A: call_med voice
 A->>B: call_ctl ping / pong every 2 s (delay), mute, hangup
```

- **Signalling** (`call_inv`, `call_rng`, `call_ctl`) runs on the free control channel next to offers and pings; it is
 never priced. Relays see only the callee id and a random call id; who calls and the call content are sealed.
- **End to end:** each side makes a one-time X25519 key per call and signs it with its node key; the call key is
 HKDF of the shared secret, one ChaCha20-Poly1305 key per direction, numbered frames, replays dropped. A relay
 forwards bytes it cannot read. Forward secrecy: the one-time keys are gone after the call.
- **Direct when possible:** with a direct neighbour the call is one hop, device to device. Every frame goes out on
 the link that exists right now to the next hop; if Wi-Fi drops and the same neighbour comes back over Bluetooth,
 the call goes on over Bluetooth. The caller re-plans every second (first hop gone, or the callee became a direct
 neighbour) by sending the same invitation again; the callee answers on the new path.
- **Route:** shortest measured delay over the live topology; ways too slow for voice (a phone voice line, kind
 `call`) and relays whose owner paused relaying are left out; at most 8 hops.

## Codec and profiles

16 kHz mono everywhere inside a call. Opus through the system's libopus (ctypes; Linux `libopus.so.0`, Windows
`opus.dll` next to `mesh/call/` or from Wireshark), else IMA ADPCM in pure Python. Both ends announce what they have,
the callee picks (Opus first).

| Profile | When (slowest hop) | Opus | ADPCM |
|---|---|---|---|
| wide | ≥ 384 kbit/s or unknown | 24 kbit/s, 20 ms packets | 16 kHz, 64 kbit/s |
| mid | 96-384 kbit/s, or any Bluetooth / radio / ESP32 hop | 16 kbit/s, 40 ms packets | 8 kHz, 32 kbit/s |
| low | < 96 kbit/s | 8 kbit/s, 60 ms packets | 8 kHz, 32 kbit/s |

The sender re-checks the profile every second (the way may change mid-call); Opus has in-band FEC on.

## Jitter buffer

Frames are numbered in 20 ms steps and played evenly. Target delay = 2 × jitter (RFC 3550 estimate) + one packet,
40-400 ms. A gap is concealed by the decoder (Opus PLC, ADPCM repeats quieter). Only a standing excess is dropped:
when even the lowest fill of the last second lay more than one packet over the target. (Dropping at every peak cut
24 % of the voice on a phone hotspot that delivers in bursts; measured 11.12.)

## Audio in and out

`call_audio` in the node config: `app` (default: the app records and plays with WebAudio and exchanges 16-bit PCM with
the node over `POST /api/call/audio` every 40 ms), `device` (the node uses the sound card through the optional
package `sounddevice`, untested), `loop` (echo, for delay measurements), `file:SOURCE.wav|RECORD.wav` (tests).

## Interface (node, `/api/call*`, token as everywhere)

| Request | Answer / effect |
|---|---|
| `GET /api/call` | `{call, last, codecs, opus}`; `call` = `{id, peer, peer_name, direction, state (calling, ringing, incoming, active, ended), reason, muted, peer_muted, seconds, way, hops, route, kbit, codec, profile, rtt_ms, delay_ms, jitter{...}, sent_bytes, received_bytes}`; `last` = the call that ended in the last 8 s |
| `GET /api/call/peers` | devices callable right now: `{id, name, hops, way, direct}` |
| `GET /api/call/history` | the last 20 calls |
| `POST /api/call/start {to, name}` | `to` = node id or its start, `name` as fallback |
| `POST /api/call/accept`, `/decline`, `/hangup` | |
| `POST /api/call/mute {on}` | the other side sees `peer_muted` |
| `POST /api/call/audio {mic}` | `mic` = base64 PCM from the app; answer `{play}` = base64 PCM to play |

End reasons: `declined`, `busy`, `no answer` (45 s), `not reachable` (no ringing within 10 s, e.g. an older node),
`connection lost` (no voice and no route for 20 s), `hung up`, `the other side hung up`, `cancelled`.

Hanging up ends the call on both devices: the side that hangs up sends `hangup` (or
`decline`) and ends at once. If that frame gets lost (a way that just changed, a link down for a moment), the ended side
still knows the call for a while and answers every late voice or control frame of it with `hangup` again (at most every
0.5 s, never in answer to a `hangup`/`decline`, so no ping-pong); a re-sent invitation of an ended call gets `decline`/
`hangup` instead of ringing again. While it rings, both sides send a `ping` every 2 s, so a lost cancel or decline ends
the ringing within about 2 s too. Measured with a deliberately lost first frame: in a call the other side ends after
0.11-0.12 s, while ringing after 0.5-1.5 s (before: 20 s «connection lost», 45 s «no answer»). Only when nothing gets
through any more does the timeout end it: 20 s without voice and route.

## Tests and measurements

- `python -X utf8 -m unittest tests.test_calls -v`: direct call with echo and delay, relay (end to end), busy /
 decline / not reachable, way change Wi-Fi -> Bluetooth during a call, ADPCM without Opus, codec round trip, jitter
 buffer with bursts.
- Real devices without microphone or loudspeaker: `tools/call_test.py` (test nodes with their own data folder and
 ports, test network key; the device's normal node keeps running). The caller's voice is a WAV with a click every
 second, the callee echoes (`loop`), the caller records; click round trip = mouth-to-ear both ways.
 ```
 callee: python3 tools/call_test.py answer --listen 0.0.0.0:47490 --kind wifi --bt-channel 24 --minutes 10
 caller: python tools/call_test.py call --connect HOST:47490 --kind wifi --seconds 30 --out report.json
 python tools/call_test.py call --bt-peer MAC --bt-channel 24 --kind bluetooth --seconds 30 --out report.json
 ```
 `BYTE_CALL_TRACE=1` logs every frame type with its arrival time.

## Lessons (11.12.2026)

- **Bluetooth stall:** one big RFCOMM send (the node's 48 kB throughput probe) while the other side also sent stalled
 the direction the laptop -> PC on Windows for good; the link stayed open, nothing more arrived. `mesh/bt_bridge.py`
 now writes in 4 kB pieces; both directions flow.
- **libopus on Windows** (the Wireshark build) asserted when the encoder was freed while the sender thread still
 encoded: each media thread frees its own codec, and one lock guards all libopus calls.
- **Accept overtaking the ringing answer:** the callee sends the ringing answer before it shows "incoming"; an accept
 is repeated until voice arrives.

## Real chain without router (11.12.2026, installed nodes, test audio mode «app», no microphone opened)

| Call | Way (as reported) | Hops | Delay ms (caller / callee) | Codec |
|---|---|---|---|---|
| the laptop -> PC | hotspot (PC hotspot the PC's hotspot) | 1 | 63 / 62 | opus |
| phone D (Termux node) -> PC | hotspot (the phone D's hotspot, PC is client) | 1 | 62 / 65 | adpcm |
| PC -> the laptop | hotspot | 1 | 81 / 61 | opus |
| the laptop -> phone D through the PC | hotspot | 2 | 67 / 187 | adpcm |
| the laptop -> PC, PC -> the laptop | bluetooth (Wi-Fi way off on the laptop) | 1 | 284 / 193, 197 / 209 | opus |

Calls need contacts: the three devices were grouped as own devices. The call screen shows «Hotspot · 2 hops · 89 ms delay».
Data: (internal test notes), `bluetooth-call2-20261211-223156.json`.
