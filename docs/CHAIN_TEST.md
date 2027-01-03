# Chain test: multi-hop over different ways, both directions

*Status levels as in the [README](../README.md#status-levels).*

| Feature | Level | Evidence |
|---|---|---|
| Random chains of 3 to 5 nodes, a random way per hop, links come up by themselves (fixed `connect` or the surroundings scan), routes chosen by the sender | ✅ working | `tests/test_chain.py` `RandomChains` (4 chains per run, seeded) |
| Chat A → E and E → A over the whole chain, with time | ✅ working | same test, 3 to 6 ms per message on loopback |
| Internet relay A → E and E → A (both ends share their internet, "others may pass it on"), local page as stand-in for the internet | ✅ working | same test, 3 to 45 ms per page on loopback |
| A way switched off by its owner: the route moves to the other way at once, both directions | ✅ working | `WaySwitchedOff` (diamond, wifi/bluetooth) |
| A relay with relaying switched off (`pause_relay`) is not planned into routes | ✅ working | `PausedRelayIsNotPlanned` |
| The same chain on real devices (phone A -phone B hotspot- phone B -phone D hotspot- PC -the PC's hotspot- the laptop) | 🧪 testing | 2026-12-15 task 28a8: chat, payment (secure) and internet over BYTE over 3 hops both directions; Bluetooth and a third hotspot stage failed, see below |

## Run

```
python -I -X utf8 -m unittest discover -s tests -t . -p test_chain.py -v
```

`BYTE_CHAIN_SEED=<n>` draws other chains (default 20261211), `BYTE_CHAIN_COUNT=<n>` more chains,
`BYTE_CHAIN_REPORT=<file.json>` writes the measured times. The times are printed at the end of the run.

## What the test does

- Real `Node` instances in one process on 127.0.0.1, own temp folder, nothing online.
- Ways per hop: scan over Wi-Fi, LAN, Bluetooth, ESP32, radio (the platform reports the neighbour through
 `nearby.report`, the scan dials by itself) or a fixed `connect` of kind cable, internet, Bluetooth, Wi-Fi. The first
 chain of every run mixes at least two scan ways, internet and cable. The kind is a label on loopback; the real
 transports are tested on the devices.
- Before sending, the test only waits until the sender's own route choice shows the whole chain; it never passes hops.
- The internet exit refuses inner addresses (SSRF guard); only in this test 127.0.0.1 counts as public, the local
 HTTP server stands in for the internet.

## Found and fixed with this test (2026-12-11)

- **Lost link was announced only at the next 5 s tick.** After a way went off, the far side kept routing over the cut
 relay for up to 5 s, and that relay stored the messages (store and forward) instead of the route moving. Now a node
 sends a fresh offer as soon as a link closes (`Node._read_loop`).
- **Paused relay stayed in route planning.** A node with relaying off (`pause_relay`, e.g. set by the app while another
 profile owns the earnings) still offered itself as a relay; senders chose it and got "not relaying" or, with its price,
 "no credit". The offer now carries `relay_paused`, `route_selection.routes` skips such nodes as relays (still
 reachable as destination).

## "No credit" on the laptop → PC → phone D

Not a code default: forwarding was free by default then (`price` 0 in byte-mesh and in the app's `new_config`); since
11.12. the default is 1:1 + 0 % and free is a switch (`relay_free`, [`PRICING.md`](PRICING.md)). The PC node's
own config has `price` 50 (set through Settings on 2026-12-10) and `pause_relay` true (app: another profile owns
the earnings). A sender without balance gets "no credit" for a relay with a price, which is the rule. With the fix the
paused PC is no longer offered as a relay at all; relaying through the PC needs relaying on there (and price 0 or balance).

## Real chain of hotspots, 2026-12-15 (task 28a8)

Phones and computers, each the client of the previous one's hotspot: phone D (internet) -> phone B (client + own open
hotspot `BYTE-Mesh-8CA7`, hostapd on `ap0`) -> phone A (client, no internet of its own); PC in the phone D hotspot,
the laptop in the PC hotspot. BYTE route phone A -> phone B -> PC -> the laptop.

- Chat delivered both ways over 3 hops (4.7-5.3 s), 2 hops 1.3-1.5 s, one hop 5 ms to 1 s.
- Payments of 1 BYTE both ways over 3 hops state `secure` with a certificate, also from the phone A without own internet.
- Internet over BYTE (1.03 MB page): phone A via exit PC over 2 hops 1.6 Mbit/s; PC via exit phone B (uplink = the phone D
 phone's mobile data) 253 kbit/s; the laptop via PC -> exit phone B 3.4 Mbit/s. An exit in the middle served both chain ends.
- Failed: a third hotspot stage (phone A opening its own hotspot while a client of the phone B hotspot) silently stops its
 client link (MediaTek, Android still reports "connected"); Bluetooth phone A <-> PC links up but carries nothing (drops
 every 20-40 s); the laptop <-> PC Bluetooth did not link in 72 s.
- Traps: Android leaves a network without internet for a known one with internet (forget it for the test); the phone A
 Wi-Fi stack hung after the app opened its LocalOnlyHotspot during an install (reboot); a node must have the `wifi` way
 allowed and the sender enough balance for every hop (no credit). (internal test notes).

## The chain of rounds with two devices, and a device alone (0.179, task 0242)

This document covers chains of relays; the chain of ROUNDS (the certificates round after round) has its own tests, named
here because the release checklist points to this file for the multi-device behaviour (R12, R26). Since 0.179 a node that
knows fewer than two distinct attested chip places certifies no round, sets no checkpoint and never falls back to the
stakers of its own list (`notary.MIN_PLACES` = 2, [`REWARD.md` §39](REWARD.md)); the network start with exactly two
devices works without any exception.

```
python -I -X utf8 -m unittest discover -s tests -p test_lone_node_0242.py
```

| Case | Expected | Test |
|---|---|---|
| Network start, exactly two devices, both reveal from round 0 | rounds 0, 1, 2 certified 2 of 2, the same rule receipts on both, a checkpoint vote is given | `NetworkStartWithTwoDevices.test_two_places_certify_round_zero_and_the_rounds_after` |
| The first device starts alone, the second arrives later | nothing certified alone; round 0 certifies once the second device's beacon is there | `NetworkStartWithTwoDevices.test_before_the_second_device_reveals_nothing_certifies` |
| One device alone, 100 % of its own stake, one remembered place (itself) | no round certified, never the stakers' committee, no checkpoint vote; the stake-only committee of 0.178 would have passed | `OneDeviceAloneSettlesNothing` (3 tests, also with no place in memory after a restart) |
| Two devices cut off from each other, then linked again | nothing certified alone on either side, the rounds of the cut-off stay open and unpaid, the rounds after the link certify 2 of 2 again | `BackInTheNetwork.test_two_devices_cut_off_certify_again_when_they_meet` |
| A device that never linked holds a round open with its own view | it takes the network's two-place certificate, its own view is dropped, nothing to itself | `BackInTheNetwork.test_a_lone_device_takes_the_network_certificate_for_its_open_round` |

Not yet observed on real devices: the rule goes live with the network reset of 31.12.2026 (release watch run 21).
