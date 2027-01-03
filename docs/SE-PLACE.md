# Secure element place: cheap devices as relays with a place in the round reward

*Prototype, task c5a4, 22.12.2026. owner 24.12.2026 (task 5194): the PLAN is a yes (the code is in main since 0.108, a
secure-element chip with a maker's chain is a place like a phone's chip), the PURCHASE of devices is not decided and is
not part of it; nothing was tested on hardware yet. Code: `mesh/attest_se.py`,
`mesh/roots/se_roots.pem`, `tools/se_place.py`, hooks in `mesh/attest.py` (`check_record` dispatch, `Book.se_roots`),
`mesh/node.py` (`place_set(chain, kind, chip_sig)`, `POST /api/place {"kind": "se", ...}`). Tests `tests/test_attest_se.py`.*

## 1. The question

The owner wants cheap devices (ESP32 class) instead of phones as relays that forward and earn the round reward, and he
wants to start with 10, 20 or 30 of his own. The place rule (OWNER-ENTSCHEIDE 15.12. 23:39, 16.12. 13:52, 16.12.
17:55, 21.12. 22:41): a place is the chip's attestation key with the maker's certificate chain, one place per chip, the
chip signs the commit and the reveal of every round, no place = no round reward (fees only).

## 2. Does an ATECC608 / SE050 meet the rule?

| Rule | ATECC608B-TNGTLS (Microchip Trust&GO) | NXP SE050 (EdgeLock) | Android (today) | PC TPM (today) |
|---|---|---|---|---|
| Maker's root | yes: device cert ← signer CA ← «Crypto Authentication Root CA 002» (P-256, 2018-2058), root public in cryptoauthlib | yes: die-individual keys and certificates under NXP's CA (not checked here, no board on the desk) | Google roots | Infineon/… EK roots |
| Unique key that never leaves the chip | yes: slot 0, P-256, factory-generated, locked configuration | yes | yes (TEE/StrongBox) | yes (AK) |
| Signature per round | yes: ECDSA P-256 over SHA-256 of the beacon text, raw r‖s → DER, checked by the unchanged `attest.verify_chip` | yes (ECDSA, also Ed25519 and RSA) | yes | n/a (TPM place needs no beacon signature) |
| Forgery resistance | a chain to Microchip's root cannot be made; a copied record cannot be re-bound (chip signs the account's challenge) | same | same | same |
| What it does NOT prove | nothing about the host: no boot state, no locked boot loader, no app name | same | boot state, locked boot loader, app name | the PC's TPM, nothing about software |
| Revocation | none published by Microchip | none known | Google's status list (snapshot) | none |
| Price of one place | chip ≈ 1.5-3.5 USD + a host | ≈ 3-5 USD chip; boards 45-60 USD | a phone, 50-100+ USD | a PC |

Verdict: technically yes, both. The ATECC608 is the cheaper and simpler one (one I2C part, one open library, root
already public), and its signature format is exactly what the Android path already checks. The SE050 would work the
same way with a second root in `se_roots.pem`, but there is no cheap board and nothing was checked on hardware.

**The honest consequence** the decision has to weigh: a place no longer costs a phone, it costs a 2-franc chip. Eight
chips behind an I2C multiplexer on ONE Raspberry Pi are eight places. the owner's rule accepts chip farms («10 cheap chip
phones = 10 places», a2db); this lowers the price of a farm by a factor of 20-50 for everybody, not just for him.
Within his rules (no caps, no special accounts, same for all) there is no code that stops it; the only honest knob is
*which makers' roots a build trusts* (`se_roots.pem`), and that is a data file every fork can change.

## 3. What the mesh needs (done in the prototype)

- `mesh/attest_se.py`: record kind `se` = {network, account, chain [device cert, signer cert], chain_hash, chip_sig, t,
  sig}. Checks: form, account signature, chain to a trusted root (`attest.verify_chain`, reused), the first
  certificate is not a CA, the second is, the chip signed `attest.challenge(network, account)`. Place `S:<sha256 of
  the device key>`; `spki` = the device key, so `attest.Book.chip_key` hands it to `mesh/rounds.py`, which checks the
  chip's signature on commit and reveal of every round exactly as for a phone (audit K3). k accounts on one chip =
  one place = one lot.
- `mesh/attest.py`: `check_record` dispatches kind `se`; `Book(se_roots=)` for tests; `state()` and the android
  result carry `kind`.
- `mesh/node.py`: `POST /api/place {"kind": "se", "chain": [...], "chip_sig": "..."}`; everything else (gossip
  `attest`, round certificates carrying records, `/api/place/sign` texts and signatures) unchanged.
- `tools/se_place.py` (UNTESTED, no chip on the desk): on the Pi, `enroll` reads the two certificates from the chip
  (cryptoauthlib `tng_atcacert_read_*`), signs the challenge in slot 0 and posts the record; `serve` signs the beacon
  texts of every round and posts them (the role the Android app's `PlaceSigner` plays).
- Not done: a lab run with a fake chip through a full node (the node tests use `lab_places`), the Pi image, a sweep
  tool for the fleet's earnings (§6), the SE050 root.

## 4. Which hardware carries a node

| Option | Runs the BYTE node? | Effort | Verdict |
|---|---|---|---|
| ESP32 (any, incl. WROOM-32SE) alone | **No.** The node is Python (`mesh/`, ~6,600 lines in node.py plus rounds, ledger gossip, onion relay, committees). The Rust `byte_core` is a reference with a memory transport and an incompatible wire format. An ESP32 has ~300 kB usable RAM and 4 MB flash; a place must verify round bodies, hold the ledger view and vote. | Months: a second implementation of link, relay, rounds and ledger in Rust/C, kept in step with Python for ever | not now |
| ESP32-WROOM-32SE | NRND at Espressif; whether its ATECC608A is Trust&GO-provisioned is contradictory in the sources (AWS partner page: yes; Espressif's utility: TrustCustom, blank) — not checked | as above | no |
| **Raspberry Pi Zero 2 W + ATECC608B-TNGTLS (I2C)** | **Yes, unchanged Python node** (the phone A runs it on armv7 Alpine; the PC node's working set is 26-34 MB; the Zero 2 W has 512 MB, quad A53, Wi-Fi + BLE, 0.6-0.7 W idle with Wi-Fi) | days: Pi image (Raspberry Pi OS Lite 64-bit, Python ≥ 3.10, `cryptography` wheel), cryptoauthlib build, `se_place.py` on real hardware, a systemd unit for node + helper, fleet sweep | **recommended** |
| Pi Zero 2 W + LetsTrust TPM (SLB9672, ≈ 25 €) | yes, but the TPM place needs the purse binding + NV counter path of `mesh/tpmchip.py`, whose helper exists only for Windows | a Linux TPM helper (tpm2-tools) first | second choice |
| Used Android phones, Android 13+, locked boot loader | yes, today, zero code (RKP: own place per phone) | buying, charging, MIUI/EMUI killing the app in the background | fastest, not cheapest, not a fleet |

## 5. Fleet hardening (the owner's addendum 22.12. 15:24)

*The fleet plan for 10/20/30 devices in two variants (Zero 2 W without secure boot, Pi 5 with secure boot + encrypted root), the templates in `tools/fleet/` and the sweep tool are in `docs/FLEET.md`.*

What a Pi Zero 2 W can and cannot do, honestly:

- **Secure boot:** not available on the Zero 2 W (RP3A0). Raspberry Pi's signed boot exists for Pi 4 / CM4 / Pi 5
  (EEPROM + OTP). Anyone with the SD card can change the system. If secure boot is a must, the host must be a CM4/Pi 5
  class board (3-5× the price) or the chain of trust is the SE alone.
- **Flash encryption:** LUKS on the root partition, key derived from a chip signature over a fixed nonce (the SE as
  the key holder: the SD card alone is unreadable). A stolen *complete* device still boots: the SE is in it. So disk
  encryption protects against the card being copied, not against the device being taken.
- **No open ports:** the node API listens on 127.0.0.1 only (today). SSH only on the WireGuard interface (the existing
  device net, hub on the VPS), nftables default drop; the BYTE link port must stay reachable for neighbours (a relay
  that nobody can reach relays nothing), everything else closed. No password logins, keys only.
- **Signed updates only:** the node already follows only the start list / the chosen publisher (`mesh/update.py`,
  `start_follow.json`, unverified never automatic). OS packages via the distribution's signed apt; no third-party
  repositories, no curl-pipe-sh.
- **Keys stay in the secure element:** the *place* key does (P-256, slot 0, never exported). The *account* key
  (Ed25519) cannot live in an ATECC608 (P-256 only) and sits on the SD card: keep that account's balance small (§6).
- **One place to manage the fleet:** Ansible (or plain SSH loops) over WireGuard from the PC: image, config, update,
  health; plus the BYTE own-devices group (the Pis are «own devices» of the PC's wallet: own line, no net tag,
  updates from own). Monitoring = `/api/status` of every Pi over WireGuard (round, certified, place, balance).
- **Stolen device:** the thief holds (a) the chip = the place, re-bindable to his account with a newer record, and
  (b) the device's account key = its balance. Response: revoke the device in the own-devices group, stop sweeping to
  it, write off the chip (≈ 3 USD; Microchip publishes no revocation list, so he keeps one place). Loss bounded by the
  float the sweep leaves on the device.

## 6. Bundling the payout to the owner's account without breaking «one place per chip»

- `attest.Book` and `lottery` are keyed by **account**: an account has one place, a place may have many accounts
  (they share one lot). So one account on 30 chips would be ONE place. Every device therefore needs its **own account**
  (its own 12 words), and its own chip gives it its own place. Nothing to change in the rule.
- Round rewards land on each device's account. Bundling = **sweep**: every device pays its balance minus a float to
  the owner's main account (a normal payment over `POST /api/pay`, confirmed by the committee like any payment). The float
  is needed because a relay fronts the next hop from its own balance (12.12.: «own balance does not cover the
  relaying»). A `tools/fleet_sweep.py` over WireGuard would do it daily; not written yet.
- The own-devices group (PC wallet = group id) marks the Pis as the owner's: own line for the net tag, update source
  «own», `owner` in offers. It does not merge balances and does not merge places. Good: that is what the rule wants.
- Staking: only the main account stakes (one place to lock money), the devices never.

## 7. Economics, with today's ledger

Network «Generalprobe 6» (round 141 at 15:30, 10-minute rounds, 50 EB per round, 20 % stake / 80 % relays, closing
list 4 places, `payout:whole`): the PC earned 30 EB in each certified round (10 EB stake share + 20 EB = half of the
relay pot when 2 places took part), 470 EB in total over 17 certified rounds; rounds 20-139 are still open
(uncertified), nothing minted there. With 4 places a place gets 10 EB per round, 1.44 ZB per day.

With the owner's N Pis among P places in total, his relay share is N/P. Today every place is his (PC, Notebook, phones), so
more devices change nothing until strangers join; then they defend his share against each stranger's chip. In money:
BYTE has no market and nothing is online (the owner's rule), so the USD value of the reward is zero today; relay fees
(1 BYTE per byte) are in BYTE too and tiny (the PC relayed 6,194 bytes in this network). Costs: ≈ 30-45 USD per device
once (§8) and ≈ 6 kWh a year (0.7 W) ≈ 1.5-2 USD a year of electricity.

## 8. Shopping list per device (nothing bought; prices seen 22.12.2026, see the report)

| Part | Where | Price | Note |
|---|---|---|---|
| Raspberry Pi Zero 2 W | online shop | USD 18.90, in stock, **max 2 per person** | BerryBase 19.00 / Bastelgarage 29.90 / CHiP Depot 22.50 all out of stock; Toppreise from 27.85 incl. shipping |
| ATECC608B-TNGTLSS-B (SOIC-8) or -TNGTLSU-B (UDFN) | Mouser CH / DigiKey CH | ≈ USD 1.7-3.6 (aggregators); live price not readable by machine (bot wall) | plain ATECC608B-SSHDA (Reichelt USD 1.07) is **TrustCustom: no maker chain, useless here** |
| SOIC-8 → DIP adapter + 4 wires | Reichelt / Mouser | ≈ USD 1-2 (not checked) | or Mikroe Secure SOIC Click socket board ≈ EUR 60 (too dear per device) |
| microSD 16-32 GB | any | ≈ USD 6-10 (not checked; pi-shop only had an industrial card at 27.90) | |
| Power 5 V | shop's official 12.5 W | USD 11.90 | for a fleet: one multi-port USB charger instead (≈ 3-4 USD per device, not checked) |


## 9. ESP32 with a security chip (task 110b, owner 26.12.2026 18:30: «an ESP32 with a security chip may enter the network and get its own chip place»)

*Built: `mesh/attest_se.py` `classify_chain`, `tools/esp32_se.py` (host side of the ESP32's serial protocol), `tools/se_place.py --esp32 PORT`, `tests/test_esp32_se.py` 5/5 (fake ESP32 with a synthetic chain). NOT built: the ESP32 firmware command set (`se_info`, `se_chain`, `se_sign`, protocol in the head of `tools/esp32_se.py`); NOT tested on any real chip.*

**What an ESP32 can be.** Not the node (§4: the node is Python and needs the ledger, rounds and committees; an ESP32 cannot carry it). It is the chip's carrier: the ATECC608 on its I2C bus, the ESP32 on USB next to the machine that runs the node, answering «give me the chain» and «sign this digest». The place is the chip's, as for a phone: the node needs nothing new for it, record kind `se` is accepted as it is. The relay role stays what `byte/esp32` already does (hotspot relay over `mesh/esp32_bridge.py`).

**The maker chain, WROOM-32SE (checked 26.12.2026, honest).** Espressif's own documentation says the module «integrates Microchip's ATECC608A» and that to «configure and provision» it one uses `esp_cryptoauth_utility`; that tool's README says «TrustCustom type of chips are not configured, so … need to be first configured and then provisioned with a newly generated device certificate», while «Trust & Go and TrustFlex chips are preconfigured by the manufacturer (Microchip)». Neither source says which of the two the 32SE is. What the tool makes for a custom chip is a device certificate under a **signer the owner made himself** (default: a sample signer; a self-signed one by `openssl`). Such a chain ends in nothing of Microchip: `classify_chain` calls it «self-signed», `check_record` refuses it. **So: a WROOM-32SE is a place only if its chip turns out to carry Microchip's factory chain; I could not establish that from documents, and the module is marked NRND by Espressif (datasheet v1.5).** The test on a real board is one command (`secure_cert_mfg.py --port COMx --type`, or `python tools/se_place.py chain --esp32 COMx` once the firmware answers `se_chain`): the answer decides. The safe hardware is an ESP32 dev board plus a separate **ATECC608B-TNGTLS** (the Trust&GO part, I2C address 0x35; the Adafruit and SparkFun breakouts carry the plain/TrustCustom chip at 0x60, not that one).

**Does the maker's chain work without a central body or caps (rule «no caps»)?** Yes, as for the Pi variant (§3): the node holds Microchip's public root in a data file, anybody can check a chain offline, nobody is asked, nobody is capped, no list of allowed devices. The same limits as before: no revocation list exists, and the chip proves itself, not the host.

**Sybil, soberly.** One chip = one place; a place costs a chip (about 2-4 USD) plus a host. That is cheap: 100 chips about 300 USD, against 5,000-10,000 USD for 100 phones. What stops or dampens a farm, in the order of strength: (1) pay by receipted traffic (task b4d1, `pay:traffic`, REWARD §32, built, **not applied**): a chip that forwards nothing earns nothing **in a round with traffic**; (2) but in a round **without** traffic the relay pot is split equally between the chip places, so every extra chip takes an equal slice: 1,000 chips among 4 honest places take 99.6 % of every quiet round (the price of the rule's «a new device with 0 balance earns from its first round»); (3) money in a circle between own chips counts as traffic (REWARD §32 «Self-traffic», `KnownLimit`: ≥ 99 % of the pot for a small circle volume): the route draw (built, off) is the cure that is not yet wired to the check by relays. Verdict: the traffic rule dampens only a farm that tries to stay quiet and honest; it does **not** make a farm unprofitable. The honest knobs are the owner's: the roots file, the equal-share fallback (carry the pot over or pay stakers instead), the route draw. Nothing here adds a cap or a special account.
