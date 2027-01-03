# How the BYTE network hangs together

Plain words for anybody who wants to know what a BYTE device does all day, how the devices agree on the money, and where
the design is strong and where it is thin. Written for 0.129 (26.12.2026, after the restart of the pre-start network as
«Vor-Start-Netz 9»). The rules themselves, with their numbers, are in [`REWARD.md`](REWARD.md), [`NOTARY.md`](NOTARY.md),
[`PLACE-LOT.md`](PLACE-LOT.md), [`TPM-PURSE.md`](TPM-PURSE.md) and [`PRIVACY.md`](PRIVACY.md); this page only explains them.

## 1. One picture

```
                 free control channel (gossip, always on, small)          paid data channel (onion, only on demand)
                 ─────────────────────────────────────────────            ──────────────────────────────────────
  ┌──────────┐   receipts · payments · commits/reveals · round            ┌──────────┐  invoice per hop,
  │  PC      │◄──certificates · bindings · names · checkpoints──────────►│  phone A │  paid with a receipt
  │ TPM place│                                                            │ TEE place│
  └────┬─────┘                                                            └────┬─────┘
       │ Wi-Fi / hotspot / Bluetooth / cable / sound / internet dial-in         │
  ┌────┴─────┐      ┌──────────┐      ┌──────────┐      ┌──────────┐      ┌────┴─────┐
  │ laptop   │──────│  VPS     │──────│  Notebook │──────│  phone B │──────│  …       │
  │ no chip  │      │ dial-in  │      │ TPM place│      │ no chip  │      │          │
  └──────────┘      │ no chip  │      └──────────┘      └──────────┘      └──────────┘
                    └──────────┘
  every box: one key pair (identity), its own copy of the ledger, a list of neighbours, relays for others
  boxes with a «place»: a checkable security chip; they sign the rounds and share the round reward
```

## 2. What one device (a node) does

- **Keys.** The first start makes an account key (12 words back it up). The key is the identity: the address money goes
  to, the signer of every receipt, the owner of the device's `@name`. Nothing leaves the device unsigned.
- **Neighbours over every way.** The node links to whatever is in reach: Wi-Fi or LAN, its own or a foreign hotspot,
  Bluetooth, a cable, sound, and the internet. A device behind a mobile network with no reachable neighbour dials a
  **dial-in point** (the VPS, [`INTERNET-P2P.md`](INTERNET-P2P.md)) that only passes links through; it holds no money
  and has no place. Every link is encrypted end to end between the two neighbours. The listener bounds a flood from
  ONE address, not honest users (0.130, security audit 6373 E6b, task 3812): at most 8 handshakes in progress and 32
  open links per source address, 256 handshakes in progress from everywhere (`node.LINKS_PER_IP_MAX`,
  `HANDSHAKES_PER_IP_MAX`, `HANDSHAKES_MAX`); loopback is free of the per-address bound (a test machine runs a dozen
  nodes there). Generous on purpose: the VPS dial-in point passes several phones through one address and a PC hotspot
  serves its clients. The refused address is said once a minute (`refused`). `tests/test_security_3812_node.py` ListenerBounds.
- **Relaying.** With «Relay for others» on, the node passes onion-encrypted traffic for others at the wage the owner set
  (0 % free, 100 % = one BYTE per byte, up to 500 %). Each hop sees only the previous and the next hop. The sender
  pays each hop with a receipt before the data moves ([`PRICING.md`](PRICING.md), [`RELAY-WAYS.md`](RELAY-WAYS.md)).
- **Its own copy of the ledger.** The ledger is not a chain of blocks; it is the set of signed, numbered receipts the
  node has seen, plus the round rewards it derived itself. Each node keeps its own copy and checks every receipt itself:
  signature, number in sequence, and whether the payer's money covers it (coverage, [`REWARD.md`](REWARD.md) §4).

## 3. How the devices keep the same picture

Two kinds of traffic run over the same links, and they are strictly apart:

| Channel | What runs on it | Who pays |
|---|---|---|
| **Control channel** | gossip: new receipts, payments, commits and reveals of the rounds, round certificates, TPM bindings, names, checkpoints, link heads for the witness count | nobody; it is small (a few kB a minute) and free |
| **Data channel** | the onion traffic of people: web pages through the gateway, chat, calls, files, live channels | the sender, per hop, per byte |

What is **bound to one network** (dropped from a neighbour whose offer names another network, `node.NET_BOUND`): the ledger
and its receipts, stakes, votes and certificates of the rounds, checkpoints, names, attestations, TPM bindings, the round
beacon, and since 0.134 the **cards of the Shares feed** (`sh_karten`): paid content and search answers settle in the
network's money, so a sample site hosted by a device of an old rehearsal network no longer turns up in the next one
(task 383a). Chat, calls and updates cross networks. A data dir that changes its network moves the old network's files to
`networks/<name>-<time>/` and drops the feed cards and the BYTE Search index it took in there; own and saved Shares stay.

**The control channel stays free, by decision** (maintainer, 26.12.2026 15:27): nobody pays for passing on payments, receipts, the ledger sync, commits, reveals, certificates, bindings or checkpoints. The relays that carry it are paid indirectly, by the round reward their chip place earns (the «mining» of BYTE); only the data channel is paid per byte.

There is **no artificial base traffic**: a node that nobody uses as a relay sends only the control channel. Gossip is
«send what is new to every neighbour, once»: a receipt that reaches one node reaches all nodes in the same network within
a few seconds, and a node that was away pulls what it missed from the first neighbour it meets. Two nodes that hold the
same receipts and the same certificates compute the same balances, because both derive everything else (round rewards,
fees) by the same rule from the same inputs.

## 4. Rounds: how a «block» comes about

BYTE has no miners and no block producer. Time is cut into **rounds** of 600 s from the start moment of the network
(the genesis block names it). In every round:

1. **Commit.** Every device with a place publishes the hash of a secret number for the next round, signed by its chip
   (`seed:chip`). Devices without a chip may relay and earn fees, but they do not commit.
2. **Reveal.** In the following round the secret itself goes out. Only reveals whose commit arrived in time count.
3. **Closing list.** The places whose reveal arrived in time form the closing list of the round; the hash of all their
   secrets is the round's **seed** (commit-reveal like RANDAO: nobody can choose the seed, and the last one to reveal
   can at most leave his reveal out, which costs him his own share and shifts the seed by one bit).
4. **Round body and certificate.** From seed, closing list, stakes, fees and wage tickets every node derives the same
   body of the round. The **places of the window round−1 … round+1 sign it together** (the round committee); more than
   two thirds of them make the **round certificate**. A certified round is final everywhere: the node mints its rewards
   exactly as the certificate fixes them, and a node whose own view differed takes the certified body.
5. **Settlement.** Round s is minted in round s+2. A round without a certificate is minted nowhere.

A **block** in BYTE is therefore a certified round: a set of inputs everybody agrees on, not a bundle of transactions.
Payments do not wait for rounds; a payment is final when the payer's chip stamps it (TPM purse) or when the confirmers
certify it (see 6).

**Islands (0.131, 26.12.2026).** A place that has no link to any other place still settles its rounds: its committee is
itself alone, it certifies its own body and pays itself the whole round. That is what happened at the start of the network of
17:00: the PC and phone A (its tunnel was down) each certified round 0 alone, 12.09 PB each. When two such lone certificates of
one round meet, neither reaches two thirds of the places of both bodies; until 0.130 every node kept its own for good, the
ledger stayed split. Since 0.131 every node ranks them alike (more distinct places that signed, then the smaller digest of
the body, the same order as for two full certificates, `Rounds._replace`), so the whole network ends on one of them and the
loser's reward leaves its ledger (`tests/test_islands_4ce2.py`). A certificate that two thirds of the places signed is never
replaced by an island's. Two places that saw each other's commitments at different times still cannot certify a round
together (each refuses the other's inputs: round 2 of the same evening stayed open); with three or more places the two that
agree certify it. More places make this rarer, not rules.

## 5. The lot: who gets the round reward and how the random draw works

- Every round of 1000 s mints a reward that halves every 2×10^7 s (20,000 rounds, 231 days): **32 EB, 16 EB, 8 EB** until exactly 1 YB is minted (17.1 months), then **1 EB a round for ever** (31.5 ZB a year, about 3 % of 1 YB a year, falling slowly), no upper bound, never 0;
  `supply:halving:32EB/20000/1YB/1EB/1000s`, [`REWARD.md`](REWARD.md) §37; blocks of 0.125–0.132: 2^80 units, halving every 65 536 rounds, §29). The circulation starts at 0; nobody holds anything before round 0.
- **80 %** go to the places of the closing list. With `lot:place` every place holds one **free lot** per round
  ([`PLACE-LOT.md`](PLACE-LOT.md), decided 21.12.2026): the 80 % are shared **to equal parts** among the places that took
  part, round after round. Taking part in the control channel with a checked chip IS the lot; no stake, no traffic and no
  ticket are needed. Wage tickets of real data traffic add weight on top; they are off by default.
- **20 %** go to the stakers, by the BYTE they locked ([`NOTARY.md`](NOTARY.md)). No stakers: the whole round goes to
  the places (`payout:whole`).
- **Where the random seed is used.** With equal lots the seed does not decide who earns; it decides which account of a
  place takes part when a place holds several accounts (up to 8), which places are drawn for a wage ticket, and the order
  of proposers in the committee. The seed comes from the chips' commit-reveal (above); the secrets are 32 random bytes
  from the operating system of every device.
- A device that is away for a round is simply not on that closing list: it earns nothing for it and blocks nothing.

## 6. Who gets a place

A **place** is one checkable security chip. The chip proves two things: that the key is in hardware (nobody can copy
the device into a thousand virtual ones), and, on phones, that the operating system is the one the maker signed.

| Device | Chip | Place? | Why |
|---|---|---|---|
| PC (Windows) | TPM 2.0 (Intel PTT) | yes | attestation key (AK) enrolled by credential activation against the maker's EK certificate, account bound to a TPM counter ([`TPM-PURSE.md`](TPM-PURSE.md)) |
| Notebook (Windows) | TPM 2.0 (Nuvoton) | yes since 0.129 | same enrollment on the device itself (`tools/tpm_helper/enrol_ak.py`, 26.12.2026) |
| phone A (Android, locked bootloader) | TEE key attestation | yes | certificate chain to Google's root, `verified boot`, the app's release signature, chip signs every commit and reveal |
| phones with an unlocked bootloader or a custom ROM | TEE present | **no** | the chip itself reports `unverified`; an unverified system could lie about the app and run many identities on one chip |
| laptop (Linux, no TPM), VPS | none | no | they relay, earn fees and keep a full ledger, but hold no place |

**A place takes part only with «Relay for others» on.** The round reward is the relay reward: the node sends its commitment
and reveal (and so sits on the closing list) only while it relays (`Rounds.relaying`, the switch `pause_relay`). A fresh node
starts with the switch OFF until its owner turns it on (the app's Home card; on a node without the app:
`POST /api/settings {"pause_relay": false}` with the node's token, or `"pause_relay": false` in `config.json`). The Notebook's
node ran 50 minutes in the network of 17:00 with an enrolled TPM and never appeared on a closing list for exactly this reason
(0.129, 26.12.2026); on since 17:33. A node without the app also needs neighbours it dials itself (`connect` in `config.json`,
e.g. the dial-in point `10.20.0.1:8481` and the PC over Wi-Fi), else it hangs on one link found by discovery.

The list of enrolled TPM attestation keys travels inside the build (`mesh/roots/tpm_aks.json`); the binding of an account
to its TPM counter travels by gossip and needs no build. Confirmers enrolling AKs among themselves is planned
([`REWARD.md`](REWARD.md), E2b).

## 7. Checkpoints: how a new device catches up

A device that joins months later does not replay every receipt ever made. The stakers and more than two thirds of the
chip places remembered over the last 144 rounds sign a **checkpoint**: the balances of all accounts at a round. A fresh
node takes the newest checkpoint it can verify (on trust only from one of its owner's own devices; from anybody else,
contacts included, only after it minted the history from its neighbours' archives and derived the committee itself), then
only the receipts and rounds after it. A checkpoint needs the places, not the stake alone, since 0.128: one big staker on
his own cannot fix the ledger for everybody ([`NOTARY.md`](NOTARY.md), [`COMMITTEES.md`](COMMITTEES.md)).

## 8. An honest weighing

**Strong**

- **No energy race.** Nothing is mined; a round costs a few signatures. A phone takes part all day on its battery.
- **One chip, one place.** Sybil resistance comes from hardware: the attestation key cannot leave the chip, and a chip
  can hold one place. Renting a thousand servers buys a thousand ledgers, not a thousand places.
- **Payments are final without the rounds.** A TPM purse stamps a payment with a counter value the chip never gives
  twice; the recipient accepts it offline. Everything else gets certified by the confirmers.
- **Nothing is hidden in a server.** Every node checks everything itself; the dial-in point passes links and holds no
  trust.

**Thin, on purpose or still open**

- **Trust in the chip makers.** The whole Sybil protection rests on Intel, Nuvoton, Google and the other makers: their
  root certificates are bundled, and a broken attestation key of a maker would break the rule for that maker's devices.
  BYTE checks the chains itself and keeps Google's revocation list; it cannot check the silicon.
- **Few places are a weak network.** With two or three places a committee is two or three devices: one absent device
  halves the reward of the others, and two devices that collude could certify what they like. The rule needs many chips
  before it protects anything; this is a pre-start network.
- **Rooted and custom-ROM phones are left out,** although their chips are real. The chip reports their boot state as
  unverified, and accepting that would make the app check worthless. The owner's choice stands: those phones relay and
  earn fees, they do not share the round reward.
- **The dial-in point sees addresses.** A device behind a mobile network reaches the others only through the VPS; the
  VPS sees that the device is there (not what it sends). Onion relays hide the rest.
- **The maker's enrollment list is in the build.** A new TPM device needs a build that knows its attestation key until
  the confirmers enrol keys themselves (E2b).

## 9. Where to look in the code

| Question | Module |
|---|---|
| keys, receipts, coverage, balance | `mesh/balance.py`, `mesh/crypto.py`, `mesh/keystore.py` |
| links and ways | `mesh/link.py`, `mesh/nearby.py`, `mesh/p2p.py`, `mesh/network.py` |
| relaying and prices | `mesh/relayways.py`, `mesh/pricing.py`, `mesh/privacy.py` |
| rounds, commit-reveal, closing list, certificates | `mesh/rounds.py`, `mesh/lottery.py`, `mesh/reward.py` |
| places and chips | `mesh/places.py`, `mesh/attest.py` (Android), `mesh/tpmchip.py` + `mesh/tpmproof.py` (TPM), `mesh/attest_se.py` |
| stake, confirmers, checkpoints | `mesh/notary.py` |
| genesis block and its rules | `mesh/fairnet.py`, `mesh/units.py`, `mesh/mainnet_genesis.json` |
