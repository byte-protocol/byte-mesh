# Start here

One page for the first day with BYTE: install, first start, backup and recovery, updates, and how to leave again.
Every step names the screen in the app; the longer documents are linked at the end of each section.

## 1. Install

| Device | What to install | Where it comes from |
|---|---|---|
| Android phone | the BYTE app, one APK (`org.bytenet.app`, node and interface in one package) | a signed APK from a publisher you trust, or your own build: byte-app `sh platforms/android/build.sh` |
| Windows PC | `byte-app.exe` (the desktop app starts the node as a service) | the release zip of a publisher, or `cargo build --release` in byte-app `platforms/desktop` |
| Linux (x86_64, armv7) | `byte-app` plus the `mesh-code` folder | the release zip, or the Docker builds in byte-app `tools/build_linux_docker.py` |
| Node only (server, laptop without a screen) | Python 3.10 or newer and this repository | `python -m pip install -r requirements.txt`, then `python -m mesh.node` ([`SETUP.md`](SETUP.md)) |

Android asks once for «install unknown apps» for the app that opens the APK (the browser, a file manager): allow it, then
tap Install. Nothing else is needed: no account, no phone number, no e-mail. The app never asks for a name.

**Google's question «App scan recommended» (Android):** Play Protect asks it for every app file it has not seen yet, so it
comes with every new BYTE version installed outside the Play Store. That is normal. Tapping **Scan app** is safe: Google
checks the file and knows the version from then on, so later installers see the question less often. What tells the
publisher apart is the signing certificate. Every APK of the first publisher («BYTE releases») is signed with one
certificate, SHA-256

`77ace7cd 82b682b9 1713e1b6 a7fad385 20aa2eb8 4223617e 40ed1c3e f5261528`

How to check it: in the app under Settings › Updates › Advanced › «Installing on Android» (the value of the installed APK),
or on a PC with `apksigner verify --print-certs byte-android-<version>.apk` (Android SDK build-tools, prints it without the
spaces) or `keytool -printcert -jarfile byte-android-<version>.apk` (Java, prints it with colons). A different value is a
different publisher's build: a rebuilder signs with an own key, and Android itself only installs an update signed like the
installed app.

What a rebuilder compares after the build, and how a publisher signs: [`UPDATE.md`](UPDATE.md).

## 2. First start

1. **Welcome** shows what BYTE is in five lines (works without internet, anonymous, signed by your device, relaying earns
   BYTE, updates you choose). The row «Updates you choose» has two chips: **Keep** (follow the publisher the build suggests)
   or **Nobody** (follow no one, install versions by hand). Both can be changed later under Settings › Updates.
2. The node starts in the background and makes the account key of this device. The **Wallet** opens with balance 0 B:
   a new account starts with nothing, there is no gift and no starting balance (rule of the network since 0.122).
3. **Home** shows the connection: «You are in BYTE» with the number of direct neighbours, the card «Internet over BYTE»
   and the card «Relay for others». Relaying is on from the factory and is what earns BYTE: encrypted data of others
   passes through the device, each hop is paid by receipt ([`PRICING.md`](PRICING.md), [`REWARD.md`](REWARD.md)).
4. A phone finds other BYTE devices by itself over Wi-Fi, hotspot, Bluetooth and cable; the internet is one more way
   ([`NEARBY.md`](NEARBY.md), [`NETWORK.md`](NETWORK.md)). Nothing has to be configured for the first payment:
   **Receive** shows the address and a QR code, **Send** scans or pastes one.

## 3. Backup and recovery

The account is twelve words. Whoever has the words has the account; the words never leave the device unless you show them.

- **Backup:** Settings › Backup › «Show the 12 words». Make sure nobody watches the screen, write them on paper, then pass
  the short check («Which is word #n?»). The app says «Your paper is right» when the check passes.
- **Recover on a new device:** install the app, open Settings › Restore (the page «Restore an account»), type
  the twelve words separated by spaces, tap Restore. The node starts again with the restored account; the balance,
  the stake and the names of the account come from the network, not from the old device
  (tested on an empty folder with a network change: byte-mesh `tests/test_recovery_words.py`; with a stake and an
  unlocking lot: `tests/test_recovery_stake.py`). Until the first neighbour has sent its records the node refuses
  to pay or stake from the restored account («This account was just restored from its words: BYTE waits for a
  neighbour's records …», 0.189, `tests/test_restore_gate.py`); it opens by itself a few seconds after a link. An unlocking lot is free on
  the new device 21 days after the recovery at the latest (the new device cannot know when you unlocked it).
- **Several own devices:** My devices pairs a phone and a PC by signature; every device keeps its own key and balance,
  the group shares trust (first checkpoint, chat, direct links), never money (byte-app `docs/OWN-DEVICES.md`).
- The words of the desktop app rest encrypted on disk (`words.bin`, byte-app `docs/STATUS.md`, wallet audit of 22.12.2026);
  on Android the node keeps them in the app's private storage. A lost device without a backup is a lost account: there is no recovery by anyone else.

## 4. Update

Nothing installs without your tap. Settings › Updates shows the installed version, whom the device follows and, when a
newer signed version is known, «Version x available · you decide». Updates travel over BYTE as well as over the internet,
so a device without internet gets them from a neighbour. A version is signed by its publisher; the device checks the
signature and the version code before it offers the tap. No minimum version is enforced by the network: an old app keeps
working as long as it follows the rules of the network it is in ([`UPDATE.md`](UPDATE.md), [`UPDATE-OPEN.md`](UPDATE-OPEN.md)).

## 5. Leave

- **Stop relaying for a while:** Home › «Relay for others» off. The node keeps the account, nothing is lost.
- **Leave a device group:** Settings › My devices › «Leave this group» (a device that is not the first one leaves by
  itself; the first device removes others). The device's own key and balance stay on it.
- **Leave BYTE for good:** write the twelve words down first if there is any balance or name you want to keep, then
  uninstall the app. On Android the app's private storage goes with the uninstall; on Windows the data folder is
  `%APPDATA%\BYTE` (node, keys, settings) and can be deleted after the uninstall; on Linux and macOS it is the data folder
  of the desktop app named in the byte-app `README.md`. A locked stake unlocks 21 days after the stake statement
  ([`NOTARY.md`](NOTARY.md)); withdraw it before you delete the words.

## When something does not work

- **«The node of this device does not answer right now»** on Backup: the node is starting or stopped; wait a moment or
  open Settings › Advanced for the node state.
- **Home shows «0 direct»** for long: no other BYTE device in reach and no internet way; see the ways under
  Settings › Ways to connect and [`NEARBY.md`](NEARBY.md).
- **A payment is «Offline payment · not confirmed yet»:** it was taken without an online check and becomes part of the
  balance once the confirmers have seen it ([`NOTARY.md`](NOTARY.md), [`UNITS.md`](UNITS.md)).
- Diagnosis folder of the Android app (while USB debugging is on): byte-app `docs/DIAGNOSE.md`.
