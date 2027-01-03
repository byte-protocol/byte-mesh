# Privacy slider: how many relays a connection runs over

decision of 11.12.2026. Code: `mesh/privacy.py` (choice, level, preview), `mesh/node.py` (`_apply_privacy`,
`privacy_path`, `seen_from`, `/api/privacy`), `mesh/call/calls.py` (onion invitation). App: byte-app `ui/privacy.js`
(Settings > Privacy). Tests: `tests/test_privacy.py`, byte-app `tools/privacy_shots.py`.

## What the user sets

| Setting | Values | Default |
|---|---|---|
| `relays` | 0 to 5 (`privacy.MAX_RELAYS`) | **3** (`privacy.DEFAULT_RELAYS`) |
| `chosen` | `true` as soon as the app or the API sent `relays` once; `false` = the factory default is in force. A config from before 14.12. that holds a `relays` number counts as chosen (its number stays); one without a number gets 3 | `false` |
| `online_min` | relays at least when the connection runs over the internet (`privacy.ONLINE_MIN`); the app does not send it | 2 |
| `min_mbit` | lowest measured speed of a relay, Mbit/s | 0 |
| `max_mbit` | highest measured speed of a relay, Mbit/s, `null` = open | open |
| `prefer` | `fast` or `cheap`: weighs the random choice a little | `fast` |

Stored in the node config under `privacy`; `POST /api/privacy {relays, min_mbit, max_mbit, prefer}` (or
`POST /api/settings {"privacy": {...}}`), `GET /api/privacy` returns settings, preview, measured times, the
addresses seen, and `default` (3), `max` (5), `online_min` (2) for the app.

## Default 3, set once, for everything

Standard: **3 relays** = anonymous, onion-encrypted. The setting lives in ONE place (app: Settings > Privacy, card
«Relays»: three plain choices Direct / Hidden / Anonymous with «Recommended» on Anonymous, a slider 0-5 with a mark on 3,
speed, cost and the expert speed filter folded away) and holds for chat, calls, browser, files, payments and internet.
Migration: an installation that never chose (no `privacy.relays` in the node config, nothing stored in the app) runs
with 3 from the next start; whoever set a number keeps it (`chosen`). On the PC of 14.12. the node config held no
`privacy` at all, so it moves to 3.

### Fewer relays reachable than set: never a silent block

A small network cannot always give 3 relays. Since 22.12.2026 «too few» means: **no chain of that many eligible devices
exists** (relaying devices with a verified chip, inside the speed filter, each once, as a path over the allowed ways; see
«Relays drawn at random» below). Then (`privacy.plan` -> `privacy.too_few`):

- the route fails **and says what IS possible**: `privacy.fallback` = `"too_few"`, `privacy.options` = EVERY number of
 relays below the setting that has a chain right now, best first (`[{relays: 2, level}, {relays: 1, level}, {relays: 0,
 level}]`, 0 = the direct way; when nothing below the setting reaches the device, the smallest number above it that
 does; empty = nothing reaches the device), `privacy.possible` = the first of them, `privacy.short` = «Only 1 of 3 relays
 reachable right now.» / «No relay available, you set 3.» / «No route to this device right now.» / «Reachable only over
 2 relays right now.» (the only way runs over MORE devices than set; before 22.12. this text counted «independent»
 relays, which is gone); `set` = the setting, `default` = 3; since 0.103 `privacy.why` when the NETWORK is the reason:
 fewer devices with a verified chip than relays set («Only 2 devices with a verified chip can relay for you in this
 network right now; every relay needs its own chip»), and `/api/routes` keeps the best `possible` over every gateway,
 not the last one tried (23.12.2026: phone E was offered «1 relay» although another gateway had 2). Real limit of the
 23.12. network: three chips (PC TPM, phones A and E) give a chip device at most 2 relays and a chipless one 3;
- `/api/routes`, `/api/pay` (error text), `/api/chat` (state `outbox` + `privacy`), `/api/browser` (error text) and
 `/api/call/start` (`{error, privacy}`) carry it; the message in the chat outbox keeps the short note;
- the app shows ONE short sheet: **every option as its own button with its colour** («2 relays · Hidden», «1 relay ·
 Hidden», «Direct · no relay») and **«Wait»** (byte-app `ui/privacy.js` `PV.ask`; the send sheet lists the same choices
 with the fee of each route). A pick repeats the request once with the override `relays: X`
 (`/api/routes`, `/api/pay`, `/api/browser`, `/api/call/start` take `relays`; a waiting message goes with
 `POST /api/chat/continue {mid, relays}`); the override lowers `online_min` to X for that one request (the user saw
 the level) and **never changes the setting** (`privacy.set` stays, `privacy.override` says what was used).
 Wait leaves things as they are: the message waits in the outbox and goes out by itself once relays appear, the page or
 the payment can be tried again later.
- The old chat fallback «over the last route when the recipient just went away» is never taken for a `too_few`
 failure (that would silently use fewer relays).
- Every connection and payment shows its level as a small coloured dot (red 0, yellow 1-2, green 3+): send sheet, under
 own chat bubbles (from the route the message took), browser line, file loading line, call screen (`PV.dotN`,
 `PV.dotOf`). The colour `own` (blue, «Your own device») of 14.12.-22.12. is gone.

### Payments: the sender picks the relays, sees the highest fee first, never pays more (owner 1.1.2027 18:37-18:45, task c7cd)

- **0 relays = direct = free**, for every recipient: a direct payment is a receipt over the direct link, no relay, no fee
  (`request(hops, 0, ...)` with one hop charges nothing). **An own device is paid directly by default** (`node._pay_relays`:
  paired devices know each other anyway, the direct way tells nobody anything new); everyone else gets the Relays setting.
  The sender may pick any number 0..5 for one payment (`relays`), an own device included.
- **Highest fee first**: `pay_quote` / `POST /api/pay/quote {to}` names, per number of relays, whether a chain exists right
  now and the guaranteed highest fee: the n highest prices among the eligible relays (`privacy.fee_cap`, `price_max` = the
  highest of a relay's way prices) or the chain planned right now, whichever is more. The Send sheet shows «Fee up to 2.02 ·
  2 relays» and chips «Direct · free», «1 relay · up to 1.01», …; History shows what it really cost («· fee 2.02»).
- **The cap is a ceiling with a stop, never a filter**: `pay(max_fee=...)` refuses a drawn chain above the cap BEFORE the
  receipt is signed (nothing booked: «The fee would be X, above the Y shown: check the price again»); the chain is never
  redrawn for its price. The draw itself stays uniform and blind to the price (`privacy.candidates`, `random_path`); since the
  cap is the sum of the n most expensive candidates, every chain of n relays fits under it, so it cannot steer the choice
  towards cheap relays (security analysis of 1.1.2027: a price filter would hand the chains to whoever runs the cheapest
  relays, price 0 allowed). History packets of a first payment stay under the cap too; the rest spreads by free gossip.
- **Random from the operating system** (`privacy.rng_default` = `random.SystemRandom`): no seedable, reproducible draw.
- **Fitness before chance** (`privacy.need_kbit`, `_graph(min_kbit)`): a request of more than 16 kB is planned only over
  legs that measured at least bytes·8/20 s (1 MB ≈ 400 kbit/s, capped at 20 Mbit/s); a payment or a chat line takes every
  way, Bluetooth included. Only measured legs are excluded (each end measures its own link, the map keeps the slower report).
  No fit chain: every way, slowly, and `fit` False in the plan («No fast enough way for this size right now»).
- Direct to a stranger: the recipient's node sees the sender's device (and its internet address over an internet link);
  the sheet says so. Relays hide who pays whom; «Never use the internet» (node `internet_transport` off) keeps every
  payment, page and relay leg of this device off the internet (`tests/test_internet_transport.py`, `tests/test_pay_choice.py`).

### No special case for own devices (owner 22.12.2026; payments: own devices direct by default since 1.1.2027, see above)

From 14.12. to 22.12.2026 a connection to one of the own devices ran direct whatever the slider said (W10, level `own`,
«nothing to hide»), and since 0.88 the web through an own gateway next door ran direct too. Both are gone: an own device
is a destination or a gateway like any other, the relays in front of it are drawn at random like for everybody, and own
devices relay and earn like everybody. The signed own-devices group (`mesh/owndevices.py`) still exists for pairing,
contacts and the ledger (checkpoint on trust), but nothing in the route choice reads `owner` any more
(`node._route_map` replaced `_owners_checked`; the stranger-names-my-owner attack of task 61b2 has no target left,
`tests/test_net_security.py` OwnDevice).

Background crawler (ByteSearch indexer, `mesh/crawler.py`): keeps the setting strictly; with too few relays it indexes
nothing and lists the short note under `errors` (open point in the internal decision log, W22).

## Level shown next to the slider

| Relays | Colour | Text |
|---|---|---|
| 0 | red | Direct: peer sees your address |
| 1-2 | yellow | Hidden from peer, relay knows both ends |
| 3 and more | green | Anonymous (onion-encrypted) |

The level is the **number of relays**, the same for everyone (owner 22.12.2026). Nothing is counted or shown by owner:
the node never says, not even to its owner, whom a relay belongs to (the former «independent relays» count, `owners`,
`independent_owners` and the plain-words notes about own devices of 22.12. morning are gone; `preview.owners` is
`null` so older apps show nothing). What makes a chain of three hard to fake is not the owner but the chip: see the
Sybil guard below.

## Online at least 2 relays

A connection that runs **over the internet** (an internet link on its route, the first hop at a public address, or a
web page through a gateway) takes at least `online_min` = 2 relays, whatever the slider says. **Offline** (only direct
ways: Wi-Fi, hotspot, Bluetooth, sound, call) the slider counts as it is, 0 = direct is allowed there and the slider
stays free (a village with many devices). Since 22.12.2026 own devices are no exception (before: no minimum between
them). Not enough relays: the connection does not start, the note says "Over the internet at least 2
relays (your slider: 0). ..." (`node._online_need`, `node._route_online`; test `test_online_at_least_two_relays`).
Calls keep the slider as it is (not yet covered by the online minimum).
Home of the app shows the slider in ONE line («Relays», 0-5, number and level, «online 2» while it is below 2).

## Which relays

For every connection (`node.routes_for` area + destination) a chain, `privacy.plan`:

0. Money (1.1.2027, task 0b79): a relay pays the next hop forward from its own balance (`node._relay`, no credit), so a
   device that holds too little BYTE for the bytes of the request at its rate is not drawn (`cfg["can_pay"]` =
   `node._relay_can_pay`, judged by this node's ledger view); `plan` counts them in `broke` and the note says «N more
   devices would relay but hold too little BYTE to pay the next hop forward». Live 1.1.2027: BYTE-FjordBC with 0 BYTE in
   a chain of three left a payment unconfirmed. A free relay (price 0) always may; an unproven account never.
1. Candidates (`privacy.candidates`): every DEVICE with the relay switch on, a valid price, a measured speed inside the
 user's filter (best link of the relay, both sides measured; a relay without a measured speed only passes when the
 lower limit is 0); never the sender or the destination itself. **Since 0.128 (task fed9) the chip no longer limits
 the chain**: owner 16.12.2026 13:52 «Every device may relay» and 25.12.2026 23:59 «all relays recognised and
 used at random» - a chipless device is drawn like every other and is its own place (one device = one link); a
 verified chip still counts once however many keys it runs; the chip decides the round reward only (docs/REWARD.md).
 From 22.12. to 25.12. (0.100-0.127) only verified chips were drawn, a limit a task had assumed on its own (gp7,
 question 2 without the owner's word), which left phone A with «Only 1 of 3 relays» in a network of seven devices.
 Nothing else: not the owner, not the line, not the distance, not load, price or speed.
2. Too few candidates: the request fails with "Only N relays match your filter, M needed. Lower the number of relays or
 widen the speed filter." The rule is never broken silently; since 14.12. the failure also says what is
 possible (`possible`, `short`) so the app can offer «Continue with X» (above). The override plans the same way with
 X relays (since 22.12. no separate «offered route» path: every option IS a chain of eligible devices).
3. **Random draw as a path** (`privacy.random_path`): position by position, at every position a uniform draw among the
 eligible devices REACHABLE from the previous hop that are not yet in the chain (and whose chip place is not yet in
 it), with backtracking when a branch cannot be completed; the last relay must reach the destination. Reachable
 (`privacy.reach`, 0.102) = over a direct link, or over **carriers**: relaying devices WITHOUT a verified chip in
 between (the laptop of a home, a hotspot phone). A carrier is a hop of the route like any other (it forwards the
 bytes, opens its own onion layer, is paid at its own rate) but counts for nothing in the level: the n relays of a
 chain are n verified chips. Chip devices are stops of the chain, never carriers. Until 0.101 only direct neighbours
 could follow each other: a chip phone whose only neighbour was a chipless laptop was never drawn, and that laptop
 never got a chain («Only 1 of 3 relays reachable», generalprobe 7, 22.12.2026). A device with one neighbour gets a
 forced first hop: a draw from a set of size 1 (or over its carrier), no special case. No weighing by load, price or
 speed (`prefer` fast / cheap no longer touches the relays; it may only ever steer the gateway choice, which
 `node.routes_for` does with the area's `profile` today, so `prefer` is a stored setting without effect for now).
4. Every device at most once in a chain (relays and carriers), every chip place at most once; the destination never
 carries, the sender is never entered again.
5. **The chain stays** for the connection (`node._privacy_plan`, per area and destination) while every relay is still
 there (in the map, relaying, inside the filter, links intact). A relay that falls away is replaced by a random draw
 for **exactly its position** (`privacy.repair`, the kept relays before and after stay; several fallen in a row are
 redrawn as one stretch), no abort for browsing; `privacy.kept` says the chain from before goes on. The chain is
 dropped when the destination left the map or the number of relays changed.
6. No chain of n eligible devices over the allowed ways: a clear note («No chain of 3 relays reaches the destination
 over the allowed ways right now (5 relays match).») and `too_few` with what IS possible.

## Every relaying device is a relay (0.128, task fed9)

The chain is drawn from EVERY device that relays (`privacy.candidates`, `CHIP_RELAYS_ONLY = False`): PC, laptop,
phones, the dial-in node, the Notebook - each at most once. The carriers of 0.102 (chipless devices bridging two chip
relays, uncounted) are gone with it: a chipless device is a counted relay of the chain. The round reward still goes to
verified chips only (owner 16.12.2026 13:52), the relay FEE to every hop (as always). Honest limit: many keys on one
chipless device could fill a chain (the Sybil guard of 22.12. is off); the fee is paid per hop in any case, and a chain
of chips is one hook away for a network that wants it. Tests: `tests/test_privacy.py`
`test_every_relaying_device_is_drawn_chip_or_not`, `test_chipless_devices_are_relays_of_the_chain`,
`test_chipless_and_chip_devices_drawn_uniformly_and_kept`; `tests/test_pay_note.py`; `tests/test_net_security.py`.

## Sybil guard: one verified chip = one relay place (22.12.2026 - 25.12.2026, off since 0.128)

An account or a key costs nothing, so many wallets on one device must not fill a chain. The rule is the same as for the
round reward (`docs/REWARD.md`, owner 16.12.2026 13:52 «no chip, no place»): a device counts as a relay place only with
a **verified chip** known to the sender: a TPM binding (`mesh/tpmchip.py`, `mesh/places.tpm_place`, bindings travel by
gossip and in the ledger) or an Android key attestation with a locked boot loader (`mesh/attest.py` Book, records
travel by gossip and in round certificates). `node._relay_place_of` hands `privacy.candidates` exactly the round
reward's `rounds.place_of(account)` (after `node._wire_places`; lab nodes may name `lab_places`); a node's offer names
its `account`, so the sender looks the place up without any new field or message. A node without a verified chip is
**never drawn as a relay** (it stays destination, gateway, payer, and it still earns its relay fees when a sender with
0 relays or the shortest route passes it). Two accounts on one chip (the same place) are at most ONE link of a chain.
The single hook of the rule is `privacy.CHIP_RELAYS_ONLY`: **False since 0.128** (every relaying device is drawn, the
section above); True restores the chain of chips of 22.12.-25.12.2026.

| Part | Since | Where |
|---|---|---|
| Fair share per link: forwarding capacity split by direct neighbours, not by accounts | 11.12. | `mesh/fairshare.py`, `docs/FAIRSHARE.md` |
| Earnings per relayed byte of a real link, booked per neighbour | 11.12. | `node._relay`, `relayways.RelayBook` |
| Relays drawn only among devices with a verified chip place, one chip = one link of a chain | 22.12.-25.12. (off since 0.128) | `privacy.candidates`, `privacy.random_path`, `node._relay_place_of`; hook `CHIP_RELAYS_ONLY` |
| Carriers: chipless relaying devices bridge two drawn relays (paid hop, not counted in the level) | 22.12. (0.102) - 25.12. | `privacy.reach`, `privacy.carrier_ok`, `privacy.flatten`; with the hook off every relaying device is a counted relay (0.128) |
| Every relaying device is drawn, chip or not; the chip decides the round reward only | 26.12. (0.128, task fed9) | `privacy.candidates` (`CHIP_RELAYS_ONLY = False`), `too_few` wording «Only N other devices relay for others» |
| Owner rules of 11./12.12. (never two relays of one owner, never a device of the sender's or the receiver's owner) | 11.12.-22.12. | gone: no owner information in the route choice |
| Network attachment per link in the signed offer (`net`) | 12.12. | `node._net_tag`; information only since 16.12. (the places of the reward), no filter |

Limits: a chip place is known only where its binding or attestation record arrived (gossip, ledger, certificates); a
fresh node sees few places at first and says «Only X of N relays reachable» until they arrive. Reliability of a relay is
not measured: dead nodes leave the map, too slow ones fall only through the user's speed filter (`min_mbit`). Tests:
`tests/test_privacy.py` `test_only_devices_with_a_verified_chip_are_drawn`, `test_draw_is_uniform_over_the_whole_network`,
`test_carriers_bridge_chipless_devices`, `test_carriers_drawn_uniformly_and_kept`. Limit of the real network of the
dress rehearsal (22.12.2026): with three verified chips in the whole network (PC TPM, two phones) a chain of 3 is possible
only for a sender that is none of them and only when the three can be strung together without entering any device twice.

## Who sees what (plain words, 14.12.)

| Who | Sees | Does not see |
|---|---|---|
| The other side (contact, site host) | with 0 relays your device's address; with relays only the last relay | your name or number (there are none: the address is a key) |
| Every neighbour and the whole topology | the anonymous device name `BYTE-<word><2 hex>` (`mesh/anonname.py`), never the name you gave the device or your profile (on the PC e.g. «Dana»); your profile name only reaches contacts and the people you ask, and the neighbours nearby while you are «Visible» for a few minutes | your device's or profile name |
| A relay (forwards inside BYTE) | sizes, timing, the addresses of its two neighbours on the route; with exactly ONE relay that relay knows both ends | the content (onion, one layer per relay; `tests/test_mesh.py` `test_6_relay_sees_no_content`); from 2 relays on no single relay knows both ends |
| A gateway (exit into the internet for others) | which sites are visited and, without https, their content | who asked: over the internet at least 2 relays sit in between (`online_min`) |
| Websites | the gateway's address | the user's address: the app's browser never uses the own connection, and `routes_for` never picks a node's own exit for its own requests |

The gateway owner shows HIS address to the websites (like an open Wi-Fi). Since 0.84 (owner 21.12.2026 17:36) the
gateway is ON from the factory (`pricing.gateway_default` `active: True`, `GATEWAY_DEFAULT_ON`): a device whose owner never
chose shares its internet as soon as relaying is on; the app's first-start question says so plainly (websites see this
device's address). «BYTE only» on the Relay page switches it off, and that saved choice is never overridden. The exit works
only while the Relay switch is on (`Node.exit_on`): with relaying off the offer carries no exit, requests are refused and
the BYTE hotspot hands out no system internet (`hotspot.leaks_internet`). Tests `tests/test_gateway_default_on.py`.

## Encryption

Every request is an onion since the start of BYTE (`node.request`): one layer per relay, each relay opens only its own
layer and learns only its predecessor and its successor; the destination layer holds the request. With the slider this
holds from 1 relay on (stricter than "from 2 relays", decision). Calls: with 1 or more relays the caller sends the
invitation as an onion (`call_inv` with `hop`): each relay opens its layer, notes the call between its two neighbours and
passes the rest on; only the last relay sees the callee id. Voice stays end-to-end encrypted with the call key. A call
with relays never moves to a direct link; if the first hop goes, a new chain with the same number of relays is built.

## 0 relays

Direct connection as before: the destination sees the sender's address. Without a direct link (NAT, out of range) the
shortest route is taken and the level shows yellow with "No direct connection possible here (NAT or out of range): the
connection runs over a relay." For the internet over a gateway, 0 relays keeps the old choice of the cheapest gateway;
if that one is reached over a relay, the level says so ("A cheaper gateway is reached over a relay").

## Holds for everything

Chat, payments, browser (BYTE sites, ByteSearch, files of hosted sites) and internet over a gateway all go through
`routes_for`, calls through `privacy_path`: one setting, every way (Wi-Fi, hotspot, Bluetooth, cable, ...).
A gateway that shares its internet only directly (`direct_only`) cannot be reached over relays: the note says to set 0
relays or pick another gateway.

## Cost and speed

The user pays every relay its fee on top: 1:1 plus its markup, or free. The app shows the typical
relay fee and what a chat message (~2.5 kB) costs more. A payment is the exception: it counts as one byte per relay, so a gift costs about 1 BYTE per relay and nothing when the contact is
directly connected (since 1.1.2027 the sender picks the number of relays per payment and sees the highest possible fee first, `pay_quote`); behind relays its destination layer carries no device id (option A), the recipient's event says
«over relay X (sender device hidden)» or «direct from X (its address seen)». Speed: every relay adds about twice the median link delay
(estimate from the measured links) and the app shows the median of the really measured requests per number of relays
(`privacy_ms`, last 20).

## Evidence of what the other side sees

The destination notes for every incoming request and call the previous hop and its address (`seen_from`): with 0 relays
the sender itself, otherwise the last relay. Shown in the chat entry (`seen_from`) and in the app under «What others saw
of incoming connections»; `GET /api/privacy` → `seen`.

## The line never blocks a relay (0.68, task b17c)

Until 0.67 `privacy.candidates` left out every relay that shared a network attachment (`node._net_tag`: same public
address, same hotspot /24, same device) with the sender or the receiver, and a chain never took two relays with a common
tag. At home every device hangs on the same hotspot, so the PC saw **0 eligible relays of 5** and every phone said «Only 1
of 3 relays reachable» although five devices relayed. the maintainer: the place logic (one line / one chip) is ONLY for the round
reward, never for reachability or the route. Since 22.12.2026 the owner rule is gone as well (below); the tags stay as
information in the offer and for the places of the reward, `privacy.candidates` does not carry them any more.
`tests/test_privacy.py::test_draw_is_uniform_over_the_whole_network` puts two relays on the sender's line.

## Relays drawn at random, one chip = one place (owner 22.12.2026 17:49-17:59, task gp7-privacy)

Until 0.99 `privacy.plan` refused every candidate whose owner was already in the chain or was the sender's or the
destination's owner, and `candidates` left the devices of the sender's and the destination's owner out. At home the PC,
the laptop, the tethering phone, phone A, phone C and the Notebook are ONE own-devices group, and the everyday phone
(another owner) hangs on the laptop only: the PC's preview said **eligible 1 / owners 1** in a network of 8 nodes, the
app «Only 1 of 3 relays reachable right now» and «No relay available, you set 3», although six devices with a chip
relayed. No connection problem: the owner rule. A first rebuild the same morning kept an owner count for the level;
The owner replaced it the same afternoon with these HARD decisions:

1. Relays are drawn **at random from the whole network** for every new connection; no preference by distance, owner,
 link kind, price or speed; every device at most once in a chain.
2. **No owner information anywhere**: the node and the app never show whom a relay belongs to, not even to its owner;
 no counting by owners; level = number of relays (0 red, 1-2 yellow, 3+ green), the same for everyone.
3. **No special case for own devices**: level `own` and «own gateway direct» are gone; an own device is destination
 or gateway like any other; own devices relay and earn like everybody.
4. **One verified chip = one relay place**: drawn are only devices with a known verified chip (TPM / Android
 attestation, as for the round reward), one link per chip place; nodes without a chip are never drawn.
5. Earnings unchanged: every relayed byte at the relay's own rate.
6. **The chain stays** per connection while every relay is there; a fallen relay is replaced for exactly its position,
 no abort for browsing; the chain is dropped with the destination.
7. Chains are paths in the link graph (each relay opens only its own hop).
8. Line quality: dead nodes are out of the map, too slow ones fall only through the user's `min_mbit`; `prefer` may
 only ever steer the gateway choice, never the relays.
9. «Too few relays» only when no chain of n eligible devices exists; texts without owner words.

**The method in three sentences.** The sender takes every device that relays, lies inside its speed filter and has a
verified chip place, and walks from itself hop by hop: at every position it draws uniformly at random among the
eligible neighbours of the previous hop that are not yet in the chain (device and chip place), and steps back to try
another draw when a branch cannot be completed. The chain is complete when it has n relays and the last one has a link
to the destination; with one neighbour the first hop is simply the only element of the draw. The chain is then kept for
that connection, and a relay that disappears is redrawn in the same way for its position alone, with the relays before
and after it as fixed start and target.

API: `plan` and `preview` report `eligible` (devices that may be drawn), `plan` also `chain` (id, name, mbit, load) and
`kept`; `preview.owners` is `null`. Gone: `independent`, `owners` (count), `independent_owners`, `own_device`, level
`own`, `privacy.owner`, `privacy.independent`, `privacy.attachments`, `node._owners_checked` (now `_route_map`).

Tests `tests/test_privacy.py` (24): `test_draw_is_uniform_over_the_whole_network` (2000 draws, chi-square over 8
devices with very different load, price, speed and line), `test_no_preference_for_the_idle_or_the_fast_one`,
`test_only_devices_with_a_verified_chip_are_drawn`, `test_exact_relays_each_device_once_random`,
`test_own_devices_relay_and_are_a_destination_like_anyone`, `test_one_neighbour_only_builds_three_relays`,
`test_chain_is_kept_and_a_fallen_relay_is_replaced_in_place`; real nodes with lab chip places:
`test_own_device_is_a_destination_like_any_other`, `test_chain_stays_for_the_connection_and_a_fallen_relay_is_replaced`,
`test_chain_kept_per_connection_new_one_per_destination`.

Since 0.111 (task 803e) `/api/browser` answers a request without a route with the error AND the privacy info (`privacy`: `fallback`, `possible`, `options`, `short`, `why`; `node.NoRoute`), so the app can ask «Use N relays now» instead of showing a dead error page; the app keeps that answer for the page and the links followed from it and sends it as `relays` to `/api/routes` and `/api/browser`. The `why` sentence names no date or task any more.

## The account in the offer carries the account's own signature (25.12.2026, task dc24)

Rule 4 above (one verified chip = one relay place) read the chip place from `place_of(offer["account"])`, and the offer
is signed by the node key only: a chipless node that wrote a public chip account into its offer was drawn as a chip relay
(verified with 300 draws, 147 : 153). Since this task the offer carries `account_sig` = the account's signature over
`BYTE-offer-account|<node id>` (`Node._account_proof`, made once per run). `_take_offers` checks it (`Node.account_proven`)
and remembers the nodes whose account is only a claim (`account_unproven`); the offer itself stays as signed and is passed
on, but the route map (`_route_map`) hands `mesh/privacy.py` such an offer with `account: None`, so `privacy.chip_place`
finds no place and the node is no relay candidate. `offer_shape_ok` knows the field (a string when present).

Transition: a node of 0.116 or older sends no `account_sig`. On nodes with this code it is simply no chip relay candidate
until it is updated; it relays, earns and is a destination as before, and older nodes still take the new offers (the
field is one more signed string). Nothing changes for the round reward: the chip place there is bound to the account by
the TPM binding / attestation record itself, not by the offer. Test: `tests/test_audit_dc24_relay.py` `AccountProof`.

## Pages behind relays hide the device (security audit 26.12.2026, task 6373)

Until 0.129 only PAYMENTS over relays left the device id out of the destination layer (`hide_sender`, owner 12.12.
09:48); a page fetched over 1-3 relays still carried the surfer's node id and its proof to the gateway, which used it as
the key of its page cache. A gateway chosen for anonymity thus read a stable id with every address. Now `Node.browse`
hides the sender whenever the route has more than one hop, like `pay`; the gateway's per-asker cache is simply not used
for relayed pages (an unproven request gets none, task 96c3). Direct (one hop) nothing changes: the gateway sees its
neighbour anyway. `docs/SECURITY-AUDIT-6373.md` E1.

## The route map is read once per plan (security audit 6373 E4, task 3812)

`route_selection.edges(topo)` (an edge counts only when both offers name the link) scanned the peer's whole link list
for every link - quadratic in the links of the map - and the callers rebuilt it per candidate: `routes_for` evaluated
up to 200 candidates, `plan`/`options` built it once per number of relays tried, `candidates` scanned every edge per
device. 500 throw-away offers with 400 confirmed links each made a page, a payment or a chat delivery take minutes on
every node that held them. Since task 3812 the back links are indexed once (`edges` is linear), `evaluate` looks up only
the legs of its route (`route_selection.edge`, cost = the links of two offers) or takes the map from the caller
(`k=`), `routes(k=)`, `plan(edges=)`, `options(edges=)`, `possible(edges=)` pass one map through, and `candidates`
reads the best speed per device from one pass (`privacy.best_mbit`). The result is identical for the same map (the
chain drawn for the same seed, the same candidates in the same order; `tests/test_security_3812_rand.py`
`test_same_result_as_the_quadratic_code` against the 0.130 code); 300 offers x 60 links plan in well under a second
(`test_300_offers_60_links_plan_in_well_under_a_second`, before about 20 s on the PC).

Two DoS bounds of the map live in `route_selection.py` and are no caps for honest users: `OFFER_LINKS_MAX` = 256
(was 1000 in `node.py`) - an offer names one link per open connection, the busiest honest nodes today (the PC hotspot,
the VPS dial-in point) carry a dozen, a dial-in point every device of a town dials a few hundred; an offer above the
bound confirms and receives no edge (`node.offer_shape_ok` should read the same number, open point for the node's
owner). `TOPO_MAX_BYTES` = 64 MiB bounds the live map in bytes next to `node.TOPO_MAX` (20,000 offers): 20,000 honest
offers of 2-3 kB fit, 20,000 forged 64 kB offers (1.3 GB) do not (`route_selection.map_bytes`; the node's `_bound_map`
is to keep the sum, open point for the node's owner).
