# the owner's start fleet: 10, 20 or 30 own relay devices with a chip place

*Task c5a4, 22.12.2026. Plan and templates, nothing bought, nothing on a device yet. Place mechanics: `docs/SE-PLACE.md`.
Templates: `tools/fleet/` (nftables, sshd, systemd units, provision.sh, fleet_sweep.py) — all UNTESTED on a device,
`fleet_sweep.py` dry run checked against the PC node. `tools/fleet/divergence.py` (29.12.2026) is the divergence and stall alarm
over any set of nodes (data dir, ssh, adb diag log, API; exit codes 0/1/2/3, one log line per run), run for real over four devices,
see `docs/RELEASE-0.x.md` R12/R32.*

## 1. Two hardware variants

| | **A: Raspberry Pi Zero 2 W** | **B: Raspberry Pi 5 (1 GB)** |
|---|---|---|
| Runs the unchanged Python node | yes (512 MB; PC node needs 26-66 MB) | yes (1 GB) |
| Chip place | ATECC608B-TNGTLS on I2C (GPIO 3/5) | same |
| **Secure boot** (signed bootloader + boot image, key hash in OTP) | **no** (RP3A0 has no signed boot) | **yes**: BCM2712 signed EEPROM + boot image, provisioned with `rpi-sb-provisioner` |
| **Encrypted root** tied to the boot chain | LUKS possible, but the key cannot be protected by a boot chain; SD alone unreadable, whole device boots | yes: `rpi-sb-provisioner` encrypts the root file system, key bound to the device's OTP-backed boot chain |
| Idle power (Wi-Fi, headless) | 0.6-0.7 W | ≈ 2.5-3 W (not measured here) |
| Price board (online shop, 22.12.2026) | USD 18.90, in stock, **max 2 per person** | USD 44.90, in stock (2 GB: 74.90, out of stock) |
| Power | 5 V micro-USB; shared multi-port charger possible | USB-C PD: 27 W USD 11.90 or 15 W USD 9.90 (headless, no USB load) |
| Verdict | cheapest place; hardening without secure boot | the owner's security list fully met; 2.3× the price per device |

the owner's list (addendum 22.12. 15:24) and where each item lands:

| Requirement | A (Zero 2 W) | B (Pi 5) |
|---|---|---|
| Secure boot | not available | yes (signed boot, OTP key hash, `rpi-sb-provisioner`) |
| Flash encryption | LUKS, key not boot-protected | LUKS by the provisioner, boot-chain bound |
| No open ports | nftables default drop: only WireGuard UDP, SSH + API inside the tunnel, the BYTE link port (`tools/fleet/nftables.conf`) | same |
| Signed updates only via the start list | node: `mesh/update.py` verifies every manifest with the publisher key of `start_follow.json` («BYTE-update\|» signature, unverified never automatic); OS: distribution apt only | same |
| Keys stay in the secure element | place key: yes (slot 0, never readable). Account key (Ed25519): **cannot** live in an ATECC608 (P-256 only) → on the (encrypted) disk, small float | same, but the disk is boot-chain encrypted |
| Fleet managed from one place | PC over WireGuard (existing device net, hub on the VPS): `provision.sh`, SSH loops/Ansible, `/api/status` per device, `fleet_sweep.py`; BYTE own-devices group | same |
| Stolen device | thief holds the chip (= the place, re-bindable to his account) and the device's account balance (float). Revoke it in the own-devices group, stop sweeping it, write the chip off | same for the place; the encrypted disk keeps the account key and config from him (if the device is powered off) |

## 2. Bill of materials per tier (nothing bought; prices seen 22.12.2026; chip and small parts NOT live-checked)

Per device: board + ATECC608B-TNGTLSS-B (≈ USD 3, Mouser/DigiKey, machine access blocked, aggregator figure) + SOIC-8→DIP
adapter and 4 wires (≈ 1.50, not checked) + microSD 32 GB (≈ 8, not checked) + power.

| Tier | A: 10 | A: 20 | A: 30 | B: 10 | B: 20 | B: 30 |
|---|---|---|---|---|---|---|
| Boards | 10 × 22 = 220 (mixed shops, 2-per-person limit) | 440 | 660 | 10 × 44.90 = 449 | 898 | 1'347 |
| Chips | 30 | 60 | 90 | 30 | 60 | 90 |
| Adapter + microSD | 95 | 190 | 285 | 95 | 190 | 285 |
| Power | 2 multi-port chargers ≈ 70 | 140 | 210 | 10 × 9.90 = 99 | 198 | 297 |
| **Total ≈ USD** | **415** | **830** | **1'245** | **673** | **1'346** | **2'019** |
| Electricity / year | ≈ 60 kWh ≈ 17 | 34 | 51 | ≈ 240 kWh ≈ 70 | 140 | 210 |

All totals ± 20 %, shipping not included. Board supply is the bottleneck for A (the shop limits to 2 per person, the
other shops were empty on 22.12.); B had stock.

## 3. Roll-out, one device at a time (then in parallel)

1. **Image.** Raspberry Pi OS Lite 64-bit. Variant B first through `rpi-sb-provisioner` on the PC (fleet RSA key,
   signed boot, encrypted root). User `byte`, SSH key only, Wi-Fi credentials, WireGuard peer (`wg0`, address from the
   device net, hub on the VPS).
2. **Chip.** Solder the SOIC-8 TNGTLS onto the adapter, wire 3V3/GND/SDA/SCL to GPIO 1/6/3/5 (I2C bus 1, address 0x35).
   `i2cdetect -y 1` shows 35.
3. **Provision.** `bash tools/fleet/provision.sh <wg-ip> pi-NN`: installs node + cryptoauthlib, nftables, sshd on wg0
   only, `byte-node.service`, enrolls the place (`se_place.py enroll` → `/api/place` kind `se`), starts
   `byte-se-place.service` (the chip signs every round).
4. **Own device.** From the PC: add the device to the own-devices group (byte://own link). It is then the owner's line
   (no net tag), update source «own».
5. **Check.** `/api/place` over the tunnel says `kind: se, own_place: true`; after one round the device is in the
   closing list and its first rule receipt arrives (place lot, 0.90+ network with `lot:place`).
6. **Sweep.** Add it to `fleet.json`; `fleet_sweep.py --fleet fleet.json` daily (PC scheduled task, only with
   the owner's order), keeps a float of 1 MB on each device, pays the rest to the main account.
7. **Update.** Node updates come over BYTE from the start-list publisher (signed); OS updates `apt` over the tunnel in
   a loop from the PC.

## 4. What the fleet earns (today's ledger, 22.12. 15:43)

50 EB per 10-minute round, 80 % to the relay places by lot. With N own devices and P places in all, the owner's relay share
is N/P: with 30 devices and 5 other places (his PC, Notebook, phones) 30/35 = 86 % of 40 EB = 34 EB per round, and
100 % as long as nobody else joins (as today). Against each stranger's chip the fleet defends its share linearly. The
reward exists in BYTE only; no market, nothing online. Today only 17 of 143 rounds are certified (rounds 20-141 open):
a fleet earns nothing until rounds certify again, independent of hardware.
