<p align="center">
  <img src="docs/images/hero.png" alt="BYTE node: the reference implementation in Python. Network launch 3 January 2027." width="100%">
</p>

<h3 align="center">The node. One process per device.</h3>
<p align="center">Links to neighbours over whatever way is there, relays onion-encrypted traffic for others, keeps the ledger of signed receipts, takes part in the round reward.<br><b>Bitcoin freed money. BYTE frees data:</b> the decentralized internet, built from the devices people already own, paid byte for byte. This is the piece that runs on every one of them.</p>

<p align="center">
  <img alt="Network launch: 3 January 2027" src="https://img.shields.io/badge/Network_launch-3_January_2027-4FE3B0?style=for-the-badge&labelColor=101633">
  <img alt="Status: pre-launch, expect changes" src="https://img.shields.io/badge/status-pre--launch-A9B8FF?style=for-the-badge&labelColor=101633">
  <img alt="Fair launch, no premine" src="https://img.shields.io/badge/launch-fair%2C_no_premine-5B7CFA?style=for-the-badge&labelColor=101633">
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/python-3.10%2B-A9B8FF?style=for-the-badge&labelColor=101633">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-5B7CFA?style=for-the-badge&labelColor=101633">
  <a href="https://byte-protocol.github.io"><img alt="Website: byte-protocol.github.io" src="https://img.shields.io/badge/website-byte--protocol.github.io-4FE3B0?style=for-the-badge&labelColor=101633"></a>
</p>

> **Network launch: 3 January 2027.** Pre-launch: there is no network key, no genesis and no final release yet. The code is public so that everyone can read, test and improve it before the start. Expect changes until launch.
>
> **Beta versions:** every version that runs on the maintainers' devices is published here as a GitHub **pre-release** marked beta (signed APK, desktop builds, `byte-update.json`). In the app, Settings › Updates › Advanced › Sources has one switch, **Receive beta versions**: off takes finished releases only (none before the launch), on takes beta versions as soon as they are out. Both run on the one main network. The code is pushed once a day from the publication machine; only tested states, never half-finished work.

<table align="center"><tr>
<td align="center" width="33%"><a href="https://github.com/byte-protocol/byte"><img src="https://raw.githubusercontent.com/byte-protocol/byte/main/docs/images/tiles/tile-receipt.png" width="64" alt=""><br><b>byte</b></a><br><sub>What BYTE is: whitepaper, network rules, launch guides, Rust core</sub></td>
<td align="center" width="33%"><a href="https://github.com/byte-protocol/byte-mesh"><img src="https://raw.githubusercontent.com/byte-protocol/byte/main/docs/images/tiles/tile-relay.png" width="64" alt=""><br><b>byte-mesh</b> · you are here</a><br><sub>The node: links, relays, receipts, rounds (Python)</sub></td>
<td align="center" width="33%"><a href="https://github.com/byte-protocol/byte-app"><img src="https://raw.githubusercontent.com/byte-protocol/byte/main/docs/images/tiles/tile-device.png" width="64" alt=""><br><b>byte-app</b></a><br><sub>The app: Android, Windows, Linux, macOS, iPhone</sub></td>
</tr></table>

> **Starting on 3 January 2027?** The launch guides live in the main repository `byte`: `docs/JOIN.md` (join), `docs/NETWORK-RULES.md` (all rules), `docs/GENESIS-PROCEDURE.md` (fair simultaneous start), `docs/BUILD-FROM-SOURCE.md`, `docs/NODE-OPERATION.md`, `docs/FAQ.md`. Builds link with the public link key `PUBLIC_JOIN_KEY` of `mesh/network.py` unless the node config sets its own `join_key`.

**The reference implementation of the BYTE network in Python.** One process per device that links to its neighbours
over whatever way is available (Wi-Fi, hotspot, Bluetooth, cable, sound, phone call, ESP32 radio, USB stick), relays
onion-encrypted traffic for others at a price the owner sets, keeps the ledger of signed receipts, takes part in the
round reward, and offers everything the app shows: chat, calls, contacts, names, hosting, live channels, programs,
search, and the internet gateway. Test credit only. Pre-launch: the network has not started yet, there is no network key, no genesis and no final release; expect changes until the start on 3 January 2027.

How the network hangs together in plain words (nodes, control channel, rounds, the lot, places, checkpoints, an honest
weighing): [`docs/NETWORK.md`](docs/NETWORK.md). What BYTE is, in plain words, and the tokenomics: the [`byte` README](../byte/README.md). How the credit is protected:
byte [`docs/CURRENCY-SECURITY.md`](../byte/docs/CURRENCY-SECURITY.md). Who sees which address: [`docs/PRIVACY.md`](docs/PRIVACY.md).

- [Quick start](#quick-start)
- [What the node does](#what-the-node-does)
- [Settlement](#settlement)
- [Layout](#layout)
- [Documents](#documents)
- [Status](#status)
- [Limits](#limits)

## Quick start

New to BYTE? [`docs/START-HERE.md`](docs/START-HERE.md) is the one page for the first day (install, first start, backup and
recovery, update, leave). For the node alone:

Python 3.10 or newer. Packages first (what each one is for: [`docs/SETUP.md`](docs/SETUP.md)):

```
python -m pip install -r requirements.txt
python -I -X utf8 tools/run_suite.py # the whole suite, one process per module, time limits, exit 0 = green
python -I -X utf8 -m unittest discover -s tests -t . # the same tests in one process
python -m mesh.node --help # start a node by hand
python tools/start_rehearsal.py # six nodes on 127.0.0.1 run the main-network start in time lapse
python -m mesh.layers # print the layer of every module
```

The node serves the app on `127.0.0.1:8480` with a token ([`docs/INTERFACE.md`](docs/INTERFACE.md)). On Android the app
starts the node itself (byte-app `NodeRunner.java`); on Windows and Linux the desktop app starts it as a service. A few
tests use fixed ports in the range 1847x; run one suite at a time.

## What the node does

| Area | In one sentence | Document |
|---|---|---|
| **Links** | Encrypted neighbour connection (SIGMA handshake, ChaCha20-Poly1305, replay protection) over every way; ways are drivers: Wi-Fi/LAN, own or foreign hotspot, Bluetooth classic and LE, cable, internet with hole punching, sound modem, phone call, SMS, USB stick, ESP32 bridge | [`HOTSPOT.md`](docs/HOTSPOT.md), [`INTERNET-P2P.md`](docs/INTERNET-P2P.md), [`START-NODES.md`](docs/START-NODES.md), [`PHONE_CALL.md`](docs/PHONE_CALL.md), [`SNEAKERNET.md`](docs/SNEAKERNET.md), [`RELAY-WAYS.md`](docs/RELAY-WAYS.md) |
| **Relaying** | Onion with return path; each hop announces its wage (0 % free, 100 % = one BYTE per byte, up to 500 %); invoice per hop paid with a receipt; route choice cheapest / fast / offline; fair share per link against spam; a hotspot device in the middle counts as one relay | [`PRICING.md`](docs/PRICING.md), [`FAIRSHARE.md`](docs/FAIRSHARE.md), [`HUB.md`](docs/HUB.md), [`CHAIN_TEST.md`](docs/CHAIN_TEST.md) |
| **Privacy** | Number of relays per connection (default 3 = anonymous), relays drawn at random from the whole network among devices with a verified chip (one chip = one relay place, each device once), no preference and no owner information, level = number of relays shown as a colour, chain kept per connection with a fallen relay replaced in place, no special case for own devices (22.12.2026); «Use N relays now» instead of a silent block | [`PRIVACY.md`](docs/PRIVACY.md) |
| **Ledger** | Signed numbered receipts, whole units (1 BYTE = 10^8 units in a «units:8» network since 0.122, 100 before), coverage, two classes Secure / Offline payment, fraud proofs, witnesses, keys encrypted at rest, TPM purse on the PC | [`UNITS.md`](docs/UNITS.md), [`TPM-PURSE.md`](docs/TPM-PURSE.md), byte [`CURRENCY-SECURITY.md`](../byte/docs/CURRENCY-SECURITY.md) |
| **Confirmers** | Stake BYTE to confirm: an online payment is Secure only with a certificate of more than two thirds of the stake, one vote per slot, double vote loses the stake, checkpoints; several stakes, each unlocks after 21 days | [`NOTARY.md`](docs/NOTARY.md), [`COMMITTEES.md`](docs/COMMITTEES.md) |
| **Round reward** | Main network from round 0: circulation 0; the schedule is a rule of the network: since 0.133 («supply:halving:32EB/20000/1YB/1EB/1000s») the fine halving: rounds of 1000 s, an era is 2×10^7 s = 20,000 rounds (231 days); a round pays 32 EB, then 16 EB, then 8 EB until exactly 1 YB is minted (17.1 months), then 1 EB a round for ever (31.5 ZB a year, about 3 % of 1 YB a year, falling slowly): no upper bound; blocks of 0.125–0.131 («supply:2^80/2^16») 2^80 units ≈ 12 PB per 10-minute round, halving every 65,536 rounds (455 days), 80 exact halvings, cap 2^97 − 2^16 units ≈ 1.585 ZB; blocks of 0.122–0.124 («supply:2^82/2^16») 2^82 units ≈ 48 PB per round, cap 6.338 ZB; older networks 50 EB per round, halving every 210,000 rounds, cap 21 YB; 20 % stakers / 80 % relays with a verified chip: every chip place that takes part in a round holds a free minimum lot (0.89), drawn wage tickets add on top; a device with 0 balance earns from its first round; **the relay pot of a round by the receipted traffic of the places instead of the lot, tag `pay:traffic` (0.132, task b4d1, owner 26.12.2026 17:56, REWARD.md §32); applied since 0.133 in the rehearsal block `f8d4352d…` (all nine tags), not in older networks**; fees of the previous epoch join the next round | [`REWARD.md`](docs/REWARD.md), [`MAINNET.md`](docs/MAINNET.md), byte [`START-RULE.md`](../byte/docs/START-RULE.md) |
| **Identity and names** | Account key from 12 words = identity; own devices as a signed group; free random `@name` for everybody, own name for a fee; `name.byte`, `name.byte/<folder>`, `/app/<program>`, `/live/<channel>`, automatic `three-words.id.byte`; records certified by the confirmers | [`ADDRESS.md`](docs/ADDRESS.md), byte [`NAMES.md`](../byte/docs/NAMES.md), byte [`IDENTITY-AND-NAMES.md`](../byte/docs/IDENTITY-AND-NAMES.md) |
| **People** | Contacts with paid requests (the receiver sets the price), chat with store and forward, voice calls, files for one contact (pull only), live channels | [`CONTACTS.md`](docs/CONTACTS.md), [`CALLS.md`](docs/CALLS.md), [`FILES.md`](docs/FILES.md), [`LIVE.md`](docs/LIVE.md) |
| **Content** | Hosting of whole sites under a name, sandboxed WebAssembly programs, ByteSearch as a service in the network with a crawler that pays per byte, web search through a gateway (DuckDuckGo, Bing; the gateway sends only the hit list, the search list never waits for the network) | [`SHARES.md`](docs/SHARES.md), [`PROGRAMS.md`](docs/PROGRAMS.md), [`SEARCH-SERVICE.md`](docs/SEARCH-SERVICE.md), [`SEARCH.md`](docs/SEARCH.md), [`RANKING_PROTECTION.md`](docs/RANKING_PROTECTION.md) |
| **Internet** | Gateway = exit into the internet (on from the factory since 0.84 while relaying is on, owner 21.12.2026; a saved choice stays; never free); reader mode or full page; whole device over BYTE through a virtual adapter; a web gateway for browsers | [`WEB-GATEWAY.md`](docs/WEB-GATEWAY.md), [`WHOLE-DEVICE.md`](docs/WHOLE-DEVICE.md) |
| **Updates** | Versions signed by any publisher, reproducible rebuild notes, every device follows whom it chooses, nothing installs without a tap, updates travel over BYTE | [`UPDATE.md`](docs/UPDATE.md), [`UPDATE-OPEN.md`](docs/UPDATE-OPEN.md) |
| **Explorer** | Transactions, accounts, network figures and the round reward, in byte units, for laypeople | [`EXPLORER.md`](docs/EXPLORER.md) |

The code is organised in **four core layers** (keys, link, relay + price, ledger) with every other module a service
above them; `tests/test_layers.py` fails when a core module imports a service (byte [`docs/LAYERS.md`](../byte/docs/LAYERS.md)).

## Settlement

Every node sets its relay wage in percent (`wage`, default 100 % = 1:1; 0 = free) and, if it offers an exit, the
gateway wage (never free). The node announces the rate in hundredths of a BYTE per byte ([`docs/PRICING.md`](docs/PRICING.md)).
The sender sees the route and the price per byte beforehand; the onion carries `promised`, `relay_price` and `bytes` per
hop. The reply travels encrypted over the return path and is counted the same way by every hop. After every reply each
hop sends its predecessor an invoice; the predecessor pays only what its own count covers, with an ordinary receipt
whose reference names the invoice. A receipt settles relaying debt only if its reference is one of the creditor's open
invoices (random 16 bytes per invoice, at most 8 open per neighbour, 24 h), and each reference counts once. A payment is
a small packet at a flat price: one byte per relay, so about 1 BYTE per relay and free when directly connected.

Without a chip the recipient accepts a receipt as **Secure** only with the confirmers' certificate (or, before anybody
staked, with fresh signed list heads of three neighbours); a receipt from a verified chip also offline, with its history.
Everything else is an **Offline payment**: shown apart, not spendable, confirmed at the next online check.

## Layout

| File | Content |
|---|---|
| `mesh/node.py` | the node: offers (link state), onion with return path, invoices and receipts, exit, pages, send and gift, chat with store and forward, app interface on 127.0.0.1 with token |
| `mesh/layers.py`, `tests/test_layers.py` | the four core layers and the services; structure test against the real imports |
| `mesh/crypto.py`, `mesh/keystore.py`, `mesh/address.py` + `mesh/words/`, `mesh/anonname.py`, `mesh/owndevices.py`, `mesh/identity.py` | layer 1 keys: Ed25519/X25519, seeds encrypted at rest, three-word address, anonymous device names, own devices, identity card |
| `mesh/link.py`, `mesh/codebook.py`, `mesh/nearby.py`, `mesh/hotspot.py`, `mesh/welcome.py`, `mesh/ble_*.py`, `mesh/bt_rfcomm.py`, `mesh/esp32_bridge.py`, `mesh/p2p.py`, `mesh/meet.py`, `mesh/sneakernet.py`, `mesh/sms.py`, `mesh/phone/` | layer 2 link: handshake, neighbours, the ways as drivers |
| `mesh/pricing.py`, `mesh/route_selection.py`, `mesh/privacy.py`, `mesh/fairshare.py`, `mesh/relayways.py`, `mesh/hub.py` | layer 3 relay + price |
| `mesh/balance.py`, `mesh/units.py`, `mesh/fraud.py`, `mesh/witness.py`, `mesh/notary.py`, `mesh/tpmchip.py`, `mesh/tpmproof.py` + `mesh/roots/`, `mesh/network.py`, `mesh/fairnet.py`, `mesh/reward.py`, `mesh/lottery.py`, `mesh/rounds.py`, `mesh/places.py`, `mesh/attest.py` | layer 4 ledger: receipts, coverage, fraud proofs, witnesses, confirmers, chip, main network, round reward, places |
| `mesh/contacts.py`, `mesh/call/`, `mesh/filegrant.py`, `mesh/livestream.py`, `mesh/names.py`, `mesh/shares.py`, `mesh/transfer.py`, `mesh/programs/`, `mesh/search*.py`, `mesh/crawler.py`, `mesh/finder.py`, `mesh/internet_exit.py`, `mesh/whole_device.py`, `mesh/webgate.py`, `mesh/update.py`, `mesh/versions.py`, `mesh/explorer.py`, `mesh/earnings.py` | services above the core |
| `mesh/appauth.py` | app interface auth: token or signed request, so another program on 127.0.0.1 gets nothing |
| `mesh/apps.py` | core API v1 for foreign apps: a token and bounded rights per app, pairing without the owner's token, message kinds (`docs/CORE-API.md`); 0.93: `node --core-only` = byte-core without the service API, `layers.core_modules()` names the package cut |
| `tools/start_rehearsal.py` | the main-network start in a lab: six fresh nodes, rounds in time lapse, every rule exercised |
| `tools/tpm_helper/` | elevated TPM helper (Windows), binding, live attack |
| `tests/` | the suite; `tests/sim_*.py` are attack simulations printed step by step |
| `ui/app.html`, `pages/`, `sites/` | the minimal node UI and sample BYTE pages |
| `android/`, `apps/` | the early test APK and the Windows window (superseded by byte-app) |

## Documents

Every `docs/*.md` file describes one area with its level and its evidence. Start with [`REWARD.md`](docs/REWARD.md),
[`NOTARY.md`](docs/NOTARY.md), [`PRIVACY.md`](docs/PRIVACY.md), [`PRICING.md`](docs/PRICING.md) and [`MAINNET.md`](docs/MAINNET.md).
The security audit of 26.12.2026 with every finding, fix and open decision: [`SECURITY-AUDIT-6373.md`](docs/SECURITY-AUDIT-6373.md).

## Status

Every feature carries one level, ✅ working · 🔧 in development · 💡 planned, with its evidence. The full table for the
node: [`docs/STATUS.md`](docs/STATUS.md). The project-wide table: byte [`docs/STATUS.md`](../byte/docs/STATUS.md).
Release readiness before the start of the main network: [`docs/RELEASE-0.x.md`](docs/RELEASE-0.x.md) (one row per
criterion with its evidence; the percentage comes from `tools/release_progress.py`, never from a hand count).

## Limits

- The Python node is the reference implementation; the Rust core in `byte` has the same receipt model but not the
 confirmers, the round reward or the mint yet.
- Hardware chip only on PCs with a TPM and on phones with an accepted key attestation; every other vault is a software key.
- Every round is certified by its chip places (two thirds, `docs/REWARD.md` §19); a round nobody certifies before the
  next stake checkpoint is lost for good (§22), and with only two chip places in the network every outage costs rounds.
- The stake committee has no liveness rule: a staker that disappears keeps its weight; a lost device with more than a
  third of the stake stops every certificate (payments stay «not confirmed», no checkpoint) until its stake unbonds, which
  nobody can ask for without its key (`docs/REWARD.md` §24).
- A PC's TPM place needs its attestation key enrolled by hand (`mesh/roots/tpm_aks.json`, a build): today only the
  maintainer's PC; phones get their place from the Android key attestation by themselves.
- The reply of a request travels as the same ciphertext over all hops; size and timing reveal a lot to colluding relays.
- Pure-Python cryptography on a weak phone costs a CPU core under load ([`byte-app/docs/PERFORMANCE.md`](../byte-app/docs/PERFORMANCE.md)).
