# Way "Phone call" (Call to connect)

## The way in the app (12.12.2026, decision 00:18: «Phone call» under Connect to devices, an equal way, carries everything, only slow)
`mesh/phone/way.py` (`PhoneWay`, API `/api/phone*`), app byte-app `ui/phone-call.js` + the round button in `ui/connect.js`:
- **Switch** like the other ways (node cfg `phone_way`, default off); while on, `call` is among the allowed ways of the surroundings scan
 (the app's route list can neither switch it on nor off). **Number book**: BYTE key of a contact -> number, only on this device
 (`sms.json`), never in the mesh and never in a link address. **Dial**: a contact (its saved number) or a typed number, E.164 only;
 the app's cost guard (`ui/phone.js`) checks the country first. **State** (`/api/phone` call.state): idle, dialing, ringing, active
 (call up, modem syncing), linked (BYTE link up), ended, failed; the button is grey (no phone line / off), yellow (on, dialing, in the
 call), green (linked) or warn (failed). **Hang up** closes the socket, the link and the call.
- **Line providers** (which one a device has = `present`): `phone B` (a custom Linux phone: (internal test notes)modem, AT over the
 kept-open channel, call audio from `anruf_ton bruecke`; dials and hangs up itself), `app` (the app places the call and moves
 the PCM: Android `BYTEHost.phoneCall` = the phone's dialer on the loudspeaker, `POST /api/phone/pcm` microphone in / loudspeaker out,
 400 ms rounds; `/api/phone/line {on, side}` when the call is up or answered), `sim` (tests: two nodes in one process). Computers
 without a phone line show the button grey: «No phone line on this device».
- **Measured 12.12.** `tests/test_phone_way.py` (3/3): simulated line, link + chat in 3 s wall (the simulated line has no real-time
 pacing, so its bit/s are not a line rate); app line through the PCM pump (silence padded like a microphone stream, ten times faster
 than real time): link + chat in 13 s wall, 2212 bit/s counted = about 220 bit/s in real time, the expected order for the 16-tone
 16 ms profile. byte-app `tools/phone_call_ui_test.py` 20/20 with two real nodes and headless pages: button, sheet, call, link
 (kind `call`), chat through it, «Connected with» chip with the way Phone call, hang up.
- **Android, found on the phone A 12.12.**: the Python inside the Android app has no `numpy`/`reedsolo`, so the node there
 cannot run the modem; the way imports them only when a call starts (the node still starts) and says «The BYTE node here has no
 modem yet (numpy missing)». Next step for phones: the modem in the app's JavaScript (`ui/sound-modem.js` already has one) or
 numpy in the APK.
- **Not yet real**: no call over a real phone network (the phone B's SIM has call barring, see below; the Android acoustic line is
 built but untested with a live call, and the app may not open speaker or microphone in agent tests). Incoming calls: the phone B
 answers nothing by itself yet; on Android the user answers at the phone and taps «I answered a call».

Peer to peer, no gateway number: any BYTE user calls another BYTE user with a normal voice call. The voice line carries an
audio modem; each side is a relay for the next (chain Switzerland -> next person -> ...). Content is end-to-end encrypted
(the link handshake of `mesh/link.py` runs inside the audio channel; identity = BYTE key, never the phone number).

## Measured (simulation, ffmpeg speech codecs, `python -m mesh.phone.auto_measure`)
Goodput = payload bit/s after Reed-Solomon (10 parity bytes per 42-byte frame), CRC, headers and a 0.5 s answer slot per burst of 8 frames.

| Codec (simulated) | single tone before | best profile after | profile |
|---|---|---|---|
| AMR-NB 12.2 | 270 | 442 | multi-band FSK |
| AMR-NB 7.4 | 144 | 144 | slow single tone |
| AMR-NB 4.75 | 0 | 0 | nothing survives |
| GSM full rate | 144 | 360 | OFDM |
| AMR-WB 12.65 | 270 | 348 | multi-band FSK |
| AMR-WB 23.85 | 270 | 690 | OFDM |
| Opus 24 / 32 / 64 kbit/s (stand-in for EVS, NOT EVS) | 270 | 851 / 1333 / 1446 | OFDM |

Raw rates before overhead: single tone up to 500 bit/s, multi-band about 1 kbit/s, OFDM 2.4 / 7.2 / 9.2 kbit/s on the Opus stand-ins
(8 kHz sampling; 46 carriers x 4 bits x 50 symbols/s = 9.2 kbit/s is the ceiling of this layout).
Why: speech codecs (CELP) keep the spectral envelope but smear the phase, so phase modulation only works where the codec keeps the waveform
(AMR-WB top modes, EVS transform modes). Energy detection (FSK) works everywhere.
Theoretical ceiling: EVS 128 kbit/s; a real data rate over a voice call stays far below, about 2-10 kbit/s is the realistic target on EVS, not measured.
Not simulated and therefore unknown: real network voice-activity detection / comfort noise (can mute tones), packet loss and jitter, transcoding
chains between operators, clock drift between two phones (about 50 ppm: one sample slip per 2.5 s, short bursts and the cyclic prefix absorb it).
Latency: a burst of 8 frames takes 5-11 s; a link handshake (about 0.5 kB) needs 10-30 s. Enough for messages, receipts/payments, search cards,
chat and small files (1 kB = 10-60 s). Not enough for browsing pages, images or video.

## Profile choice
`mesh/phone/auto.py`: at the start of the call a probe measures every family (single tone, multi-band, OFDM with per-carrier loading);
the family with the best measured goodput wins. Loading table travels back on the other call direction in the slowest profile.

## Bundling (multipath)
`mesh/phone/bundle.py`: chunks with a running number are spread over several ways in proportion to their measured rate (call, second call,
Bluetooth, Wi-Fi Direct, SMS), reassembled in order; a failing way hands its chunks to the others (`tests/test_phone_call.py`).
Not yet wired into `Node` and not measured with real ways.

## Android without root (from knowledge, NOT tested on a device)
- Third-party apps cannot read the call downlink or write the uplink (`VOICE_CALL` source and `CAPTURE_AUDIO_OUTPUT` are system-only).
- `InCallService` (default dialer) and `ConnectionService` self-managed are for call control or for VoIP calls over the internet; they give no PSTN audio.
- Ways that remain: (1) acoustic: speakerphone + `AudioRecord`/`AudioTrack` (echo cancellation and noise suppression of the call fight the modem; low rate, loud);
 (2) wired: USB-C/3.5 mm headset adapter with a second device (ESP32/phone) as the modem, which sees the clean call audio; (3) Bluetooth hands-free profile: the
 other device acts as headset (HFP, 8/16 kHz) - the best candidate, the earlier test (task c1a9) is still waiting for the HFP role on the laptop; (4) rooted/own firmware (a custom Linux phones) with direct ALSA access.
 So the first tests should use (3) and (2), not an app alone.

## Number protection
Outgoing calls with CLIR by default (`#31#` prefix or the `TelecomManager` extra); the receiving app must accept withheld numbers (some devices block them).
Authentication only with the BYTE key inside the audio channel; numbers are never stored or shared in the BYTE network.
The app says plainly: the phone company sees that a call happens and its duration; content is encrypted. Whether CLIR works on the local carriers domestic calls: not tested.

## Law, abuse, cost (rough, not legal advice)
Switzerland/EU: a data call over the voice line is an ordinary call for the caller; operator terms often forbid automated/modem use on consumer flat rates - check before scaling.
A relay that bridges two calls is a private interconnection, no public service. Abuse protection: only keys known to the mesh may relay (join key as in `mesh/link.py`), call length and
volume limits per key, price per byte as everywhere. Cost: each call minute is billed to the caller (domestic usually flat; abroad and roaming are not).

## Node over the call (done, simulated line)
`mesh/phone/stream.py`: `PhoneSocket` is a reliable byte stream (selective repeat, acks) shaped like a socket; `Node.attach_stream(sock, initiator)` runs the
normal link handshake on it (kind `call`). `tests/test_phone_link.py`: two nodes connect through a simulated AMR-NB call and through a line that loses 25 % of the
bursts, then deliver an end-to-end encrypted chat message. Simulated: link up and chat delivered in about 6 minutes of audio (367 s counted over both directions,
single tone 16x16 profile). Found on the way: the link's 48 kB speed probe would take about 25 minutes on this line; for kind `call` the node now only pings and takes the rate from the modem.

## Codebook (mesh/codebook.py, mesh/codebook_data.py)
Compact binary header (key/word tables, hex ids as bytes) + deflate with a preset DE/EN/FR/IT/ES dictionary (few kB; the real dictionary should be a few MB trained on a real corpus).
Unpacking is capped at 1 MiB (`codebook.INFLATE_MAX`, since 2026-12-11): a small deflate bomb from a neighbour is refused instead of expanding about 1000x (test `tests/test_codebook.py::test_deflate_bomb_is_refused`).
Used automatically on kinds listed in `link.SLOW_KINDS` (`call`). Measured (`python tools/codebook_measure.py`, `tools/codebook_result.txt`):
- Link headers alone: 2.5 to 3.6x smaller (data 65 -> 23 B, pong 40 -> 18, reply 59 -> 21, payment 193 -> 89).
- Whole traffic on the wire: connect phase 4188 -> 2617 B (1.6x); five chat messages 4209 -> 3789 B (1.1x).
 The target of 3-10x is NOT reached for chat: one chat message is about 590 B of onion (keys, signatures, layers) plus reply, and encrypted data does not compress.
 The next lever is a slimmer onion format for direct neighbors on slow ways, not a bigger dictionary.
- Free text: 2.3 to 3.5x for sentences close to the dictionary phrases, only 1.1 to 1.3x for new sentences (the training set is tiny). Text compression is not yet applied inside the chat onion.
- Images, audio, video, already compressed data: no gain. Options for slow ways (tiny WebP/AVIF thumbnails, Codec2 voice at 0.7-3.2 kbit/s): not built, not measured.

## In the code
`mesh/phone/{modem,multiband,ofdm,frames,auto,bundle}.py`, simulation `codec_sim.py` (ffmpeg, files only, no speaker, no microphone),
transport kind `call` in `route_selection.py`, card "Call to connect" in `ui/app.html` (button off until the Android layer exists).

## Real call (12.12.2026, task 5be1): tooling done, call blocked by the SIM
- `mesh/phone/realline.py`: `StreamLine` (continuous PCM of a real call, bursts cut by energy, 0.5 s quiet after each
 sent burst so the far end can cut) and `CallSocket` (PhoneSocket that marks the frames of each side in seq bit 7 and
 ignores its own echo; counters for frame error rate per direction and Reed-Solomon corrections = byte error rate before FEC).
- `tools/phone_call_test.py caller|answerer|sim`: over one call, (1) a BYTE chat message (codebook text, SHA-256 receipt),
 (2) a `.byte` page, (3) an internet page fetched by the answerer as gateway (`BYTE_GW_VIA=host:port` falls back to a
 TCP forward when the gateway has no own internet). Per step bytes, seconds, payload bit/s.
- `tools/phone_call_hfp_answer.sh`: Linux answerer with a phone over Bluetooth hands-free (PipeWire 1.6 `org.pipewire.Telephony`
 answers the call, `pw-cat` only on the bluez nodes with `node.dont-fallback`, never speaker/microphone).
- Caller side: phone B a custom Linux (MTK audio HAL bridge `anruf_ton`).
- Dry runs (`sim`, NOT real): clean line, GSM-FR and AMR-NB 7.4 through ffmpeg: chat, page and gateway fetch all arrive,
 SHA-256 equal, frame error 0-2 %. The sim pipe is not real-time, so its seconds/bit/s mean nothing.
- Real call 12.12.: phone B dialled the phone E, the network ended it after 40 s with cause 21 (call rejected).
 The SIM in the phone B has call barring "all outgoing" and "all incoming" voice active in the network (`AT+CLCK="AO",2` -> 1,1).
 No audio went over a call, so there is NO measured real rate or error rate yet.

## SIP line on the PC (12.12.2026, task 1f5d): a second number without a second SIM
Why: the mobile carrier invoice of 01.12. (landline; calls to local landline and
mobile numbers billed USD 0.00; special numbers 084x/090x/18xx are NOT included) plus three «extra SIM Business» of the same
number (the phone D's SIM reports a placeholder number for that reason). So phone E cannot call the phone D, the
phone B's SIM has call barring, the phone A finds no network, the phone C is gone. A local VoIP landline number that rings on
the PC over SIP is the free second line (candidate: sipcall free, prefix 032, USD 0 for 6 months then USD 1.90/month, no
minimum term, account deleted by itself after 60 days without credit; incoming calls to a landline number are normally
free for the called party, not stated on their pages).
- `tools/phone_call_sip.py register|answer|dial`: pyVoIP SIP endpoint (REGISTER, auto-answer only callers whose id contains
 `--only-from`, G.711 PCMA/PCMU, 8 kHz), `CallPipe` = rx/tx for `realline.StreamLine` on the RTP stream (8-bit linear <->
 s16, silence feeder so pyVoIP never sends its 0x80 DC padding, blocking writes so ack timers start at playout, 1 ms Windows
 timer for the 20 ms RTP pacing). The password comes from the the assistant login store (`--login`), never printed. `dial` costs
 money at the VoIP provider and refuses without `--ja`. `register` (12.12.) only registers and reports the real
 status: pyVoIP swallows REGISTER failures and retries on a timer, so the tool polls `get_status` up to `--wait` s;
 REGISTERED = exit 0, FAILED or still REGISTERING = exit 2 (verified against a dead local port: exit 2 after 3 s, and
 `stop` is cut after 5 s because pyVoIP's de-REGISTER blocks when the server never answered).
- sipcall free account (12.12.2026, task f14b): registration sent on signup.sipcall.com, newsletter off; sipcall answers «Zugangsdaten innert
 24 Stunden per Mail». Registrar host not published on their pages (DNS: the provider's SIP host, addresses not kept here); take it from the confirmation mail. Credentials go to the the assistant login store (`login.py speichern
 sipcall`) and the Tresor inbox, never into this repo.
- `tools/phone_call_sip_loop.py`: the real-time audio loop: two pyVoIP phones on 127.0.0.1, a 40-line SIP relay (200 OK to
 REGISTER, forwards the rest), real RTP G.711, optional `--codec` (codec_sim) on every sent burst = the mobile leg.
 **Measured 12.12., profile fsk16x16 (250 bit/s raw), level 0.8, results (internal test notes):**

 | chain | chat 118+51 B | .byte page 26+530 B | internet page via gateway 31+459 B | frame loss c->a / a->c | byte errors before FEC |
 |---|---|---|---|---|---|
 | G.711 only (`loop_g711.json`) | 15.8 s, 86 bit/s | 47.5 s, 94 bit/s | 42.8 s, 92 bit/s | 0 % / 2 % | 0 |
 | AMR-WB 12.65 + G.711 (`loop_amrwb_g711.json`) | 15.2 s, 89 bit/s | 53.3 s, 83 bit/s | 42.8 s, 92 bit/s | 0 % / 2 % (17 % repeats on the caller side) | 0.7 % |
 | AMR-NB 12.2 + G.711 (`loop_amrnb_g711.json`) | 15.3 s, 88 bit/s | 48.6 s, 92 bit/s | 45.4 s, 86 bit/s | 0 % / 2 % | 0 |

 All SHA-256 checks equal, whole run about 2 minutes. These are real seconds at line speed (unlike `phone_call_test.py sim`):
 about 85-95 bit/s payload for the slow 16x16 profile including acks and turn-arounds; the faster profiles (fsk16x10, OFDM)
 are not yet run on this loop. Not simulated: network VAD/comfort noise, jitter, packet loss, the carrier's real codec (EVS).
- `tools/phone_call_hfp_dial.sh` (the laptop): caller side over Bluetooth hands-free with the phone E: connects, dials via
 PipeWire telephony (`org.ofono.VoiceCallManager.Dial`; if that is missing the maintainer dials on the phone), waits for the active
 call, pw-cat on the bluez nodes only, `phone_call_test.py caller`. Copy on the laptop in `~/byte-5be1/tools/`.
- Real test plan (nothing of it run; needs the maintainer's yes): sipcall free account -> `phone_call_sip.py answer --only-from
 <number>` on the PC -> phone E paired with the laptop as hands-free (the laptop already has a «phone D»
 AA:BB:CC:00:01:05 paired; which of the two phone D it is: not checked) -> `phone_call_hfp_dial.sh 032…` on the laptop ->
 chat, page and gateway fetch over the real call. Risks: PC behind the the mobile carrier CGNAT (SIP registration works, inbound RTP
 needs the provider's symmetric RTP; fallback would be the endpoint on a machine with a public address, which needs its own
 yes because of «BYTE nothing online»); pyVoIP pacing on Windows (fixed with the 1 ms timer locally, not seen by a provider yet).

## Home country (15.12.2026, decision)

There is no factory home country any more (before: Switzerland fixed, +41 only). Every user picks theirs in the app
(Settings > Calls, list of all countries with search); the app hands it to the node (`POST /api/settings
{"phone_home": "XX"}`). Without a pick the node saves and dials no number. With one, `mesh/numberplan.py` allows only ordinary
numbers of that country (premium/special/short/satellite/foreign blocked, per-country plans where listed, length check for
the others); the app checks the same before dialling (`ui/phone.js` `phoneAllowed`). Tests: `tests/test_phone_way.py`
(no home = no number; Germany as home for the calls), `tests/test_sms.py` (CH, DE, US, IT, JM, IN).
