# Updates: open, no release key, every device chooses

Own update channel, no app store. Status: ✅ signed updates on the real devices (31.12.2026: the PC installed v0.173 from the signed GitHub pre-release by itself, the phones through the Android installer with one tap); 🔧 a whole install over BYTE alone (below) and the «Update required» screen on a device. Since 0.59 (task f8fe) the model of `docs/UPDATE-OPEN.md` is in the node:

- **Anybody publishes.** A version is a manifest signed by its publisher, any key (`"pub"` next to body and signature).
 The code holds no release key: `LEGACY_PUB` only names the signer of manifests without a `"pub"` field (up to 0.58) so
 they can still be read; it decides nothing.
- **Anybody rebuilds.** Whoever builds the source of a version on their own machine signs a rebuild note «same files» or
 «different files» (`upd_rebuild`, `tools/rebuild_note.py`, `POST /api/update/rebuild`). No list, no admission.
- **Every device chooses.** Out of the box a device follows the **start list** of its build: the data file
 `mesh/start_follow.json` in the source tree (a JSON list of `{"id", "label"}`; today one entry, the first publisher).
 It is data, not code: a fork edits the file, every rebuilder of the same source confirms the same file, every entry is
 equal, an empty or missing file means «follow nobody». At the first start the app asks once (Welcome and Settings >
 Updates): **Keep** the list or **Follow nobody** (`follow_source` «start» until the user decided, then «own»; a
 build with another start file replaces an untouched list, never a decided one). The device also sees **who rebuilt the
 very version it runs** (rebuild notes whose version carries the build id label `<app>/<mesh>` of `mesh/build.json`)
 and offers them with a «Follow» tap (`suggested`): the follow list grows from the network, not from a file. Settings >
 Updates shows per version: «rebuilt by N you follow» (recommended), «not rebuilt yet by anybody you follow» (check),
 «somebody you know got a different file» (red), «not checked: a publisher you do not follow» (other). Follow and
 Unfollow are the user's. Honest limit: as long as only one person publishes and rebuilds, every start list of this
 source tree names that one person, and no version is ever «recommended» (that needs a second builder the device
 follows). The code removes the privilege; the independence comes with the second builder.
- **Nothing installs without the user**: a version of a publisher the device does not follow is never loaded
 or installed by itself; installing it is a tap after a clear warning. A followed version is loaded in the background and
 waits for «Install»; only the user's own switch «Install recommended versions by itself» (`auto: recommended`, default
 off) installs versions that somebody it follows rebuilt with the same files.
- **No network lock.** No manifest can pause a device's links any more; old and new versions talk side by side
 (`min_app`/`min_proto` are still written for nodes up to 0.58 and ignored by 0.59).
- **Copies**: free only directly from a neighbour's own copy, the giver decides whom (`gift`: everyone / contacts / own /
 off, own devices always), waiting requests in the giver's order (`versions.GiftQueue`); over relays the normal price per
 byte. **Rule changes** (ledger, round reward) switch on only when confirmers with more than 2/3 of the stake signal them
 (`rule_signal` with the checkpoint round; this version carries no such rule yet, `versions.KNOWN_RULES = ()`). From the epoch after the signal the ledger applies the rule's check (`balance.LATER_RULES`, the same names; since 0.153, lab test `tests/test_rule_switch.py`); a device whose version lacks the rule stays on the old rules and on its own chain.

## Signed version (manifest)

`byte-update.json` = `{"body": <text>, "sig": <Ed25519 over "BYTE-update|" + body>, "pub": <publisher key>}`. Body:
`serial` (rises per publisher), `latest_app`, `apk_url`, `apk_sha256`, `apk_size` (Android), `files` (per platform
`android`/`windows`/`linux`/`linux-armv7`: `url`, `sha256`, `size`; desktop = zip with the program and `mesh-code/`),
`issued`, and since 0.59 optionally `source` (`url`, `sha256`, `size` of the source archive, `tools/source_archive.py`),
`commit` (the build id label `<byte-app commit>/<byte-mesh commit>`), `parent` (id of the version it builds on), `rules`,
`name`, and since task b278 `unsigned` = `{"android": <sha256 of the APK before the app signature>}`: Android forces one
signing key per app id, so two publishers can never ship the same signed APK; the unsigned file (`build.sh` writes
`build/byte-app-unsigned.apk`) is the same for everybody and is what a rebuilder with another key compares
(`versions.outcome`, platform `android-unsigned` in the rebuild note). Version id = SHA-256 of publisher and body
(`update.version_id`); «0.59» is only a label. A manifest without `"pub"` (up to 0.58) counts as signed by `LEGACY_PUB`.
Nodes up to 0.58 still read a 0.59 manifest of the first publisher (the new fields sit outside `files`; checked 15.12.
with the 0.58 code). Created with `tools/release_manifest.py` (any key).

Discarded without a trace: wrong or missing signature (also a `"pub"` that did not sign), changed body, lower or equal
serial of the same publisher, a file with another size or SHA-256 than in the signed version (the half-loaded file is
deleted). A publisher nobody on the device knows keeps one version per network line (a thousand keys behind one
connection are one line, `node._net_tag`; IPv6 counts by its /48 prefix since 0.59). **Rate per line (security audit
6373 F5, task 3812):** a line may *replace* its stranger voice (another key, or the same key with a higher serial) at
most `STRANGER_BURST` = 3 times at once and then once per `STRANGER_REFILL_S` = 20 s (a token bucket per line,
`UpdateState._line_ok`); a replacement over the rate is dropped like a lower serial, so it is neither saved nor
forwarded. Up to 0.130 two keys alternating on one line made every manifest «news»: every node rewrote `update.json`
and forwarded it at the sender's rate (the control channel is free). The rate never touches a followed publisher, an
own device or a contact (a real release crosses the network in seconds as before), nor the user's own fetch or the
file on disk (no line); a stranger's first voice on a quiet line passes at once. `update.json` is written at most
every `SAVE_DEBOUNCE_S` = 3 s for news from the network (coalesced, `save(soon=True)`, `flush()` writes a pending
save now); the user's own choices (follow, pick, skip, auto, gift) write at once. Start list, Keep and Nobody are
unchanged. Test: `tests/test_security_3812_rand.py` `F5UpdateRate`.

## Update channel

- Node config `update_url` (empty = off) names the own server with `byte-update.json` and the APK. The node checks every
 6 h (`update_check_s`), loads the APK only if `latest_app` is newer, checks size and SHA-256, and only then gives it its name.
- The app page asks `/api/update`; a checked, newer APK is handed to the Android package installer
 (`UpdateInstaller.java`: checks manifest signature where Android has Ed25519, SHA-256, size, version again;
 `USER_ACTION_NOT_REQUIRED`). Fully silent installation works only if the system allows it (Android 12+, this app
 installed the previous version); otherwise Android asks once. Android also requires the same app signature for an update.
- Manifests spread between nodes (hello and `manifest` message), so a phone without internet learns the minimum from a neighbour.
- Desktop (Windows, Linux): the node loads the zip bundle of its platform (config `update_platform` or the operating system), checks
 signature, size and SHA-256, unpacks it to `<data>/update/staged/<N>/` (every path inside is checked, one unsafe path rejects the
 whole bundle) and writes `ready.json`; the app shell swaps program and node code at the installed path and restarts
 (byte-app `docs/UPDATE.md`, ✅ tested on PC and the laptop, 2026-12-11). Tests: `tests/test_update.py` (24).
- **Over BYTE, without internet and without a server** (🔧 in development, `tests/test_update.py` class `OverMesh`): a trusted own
 device is the release holder: node config `update_dir` = a folder with the signed `byte-update.json` and its files
 (APK, zip bundles; file name = last part of the `url` in the manifest). It takes the manifest at start; the manifest
 spreads in hello as before. A neighbour whose platform file is newer asks an open link piece by piece
 (`upd_get {s: serial, p: platform, o: offset}` -> `upd_part` + 192 KB raw, `n` = total size, `n: 0` = not held) and
 checks the whole file exactly like a download (signed size and SHA-256, else deleted; desktop: same staging, Android:
 same APK hand-over). A device that holds a checked file serves it on to its own neighbours (same platform, same serial).
 Config `update_over_mesh: false` switches it off, `update_from: "own"` takes files only from own devices
 (default: any neighbour; the release signature and SHA-256 are the trust, not the sender). Not over the voice way.
 Limit: a device below a raised minimum has no links, so it cannot load over BYTE (raise the minimum only after the
 release has spread). `/api/update` shows `peer` (progress) and `serves` (platforms this node hands out).
- **Pieces, resume, several sources, over relays** (0.47, 15.12.2026, decision /, `docs/TRANSFER.md`): the load runs
 over the common transfer layer `mesh/transfer.py`. Each piece comes with its SHA-256 (`upd_part` field `h`, older senders
 without it are still taken, the whole-file check stays); the part and its piece list stay in `data_dir/update/` and a
 broken link or a restart continues at the missing pieces; all neighbours that hold the file take turns (a failing one rests,
 the next continues at the same piece); when no neighbour holds it, devices over relays are asked with the onion kind
 `update` (own devices and contacts first, at most 8, paid to the relays like every delivery; `update_over_relays: false`
 = direct links only). An updated Android phone serves the APK it runs (`installed_apk`, checked against the manifest).
 Since 0.58 (task f678, `docs/TRANSFER.md` «Slow ways and handing on»): a slow way (Bluetooth) keeps its link while a piece
 travels, and a device hands on every file of the current release a neighbour asks for (loads it once, checked), not only
 its own platform. **Since 0.123 (task dc24; decided 24.12.2026 21:51, release review 803e item 4): a file this device
 only hands on for a neighbour (another platform, `_seed`) comes from directly connected devices for free or not at all,
 never over paid relays; only the device's own update may cost relay fees (and the app names the price first).**
 Test `tests/test_audit_dc24_relay.py` SeedNoRelays. Until 0.122 a neighbour's free `upd_get` made a node buy a whole
 release of a foreign platform over paid relays (22.7 M BYTE for one APK on 23.12.2026, task 5f05).
 `peer` in `/api/update` = `{via: own|contact|other, name (contacts only, from the own contact book), got, size}`: never the
 network name of another device.
- **GitHub releases as a second source** (0.168, task 8e40; off by default, the user's switch `github_on`, persisted in
 update.json): with the switch on and the Internet as a transport, `update_check` asks the public API
 `GET /repos/<owner>/<name>/releases/latest` (no token, `User-Agent: BYTE-node/<version>`; config `update_github`, default
 `byte-protocol/byte-app`) for the asset `byte-update.json`, takes it like a manifest from a neighbour (`open_manifest`:
 signature; a stranger's publisher stays «other», a tampered manifest is refused and `github.error` says so) and loads the
 file of its platform from the release's assets (the manifest's `url` fields are the asset names; `download()` checks size
 and SHA-256 as always). BYTE neighbours stay the way without it; GitHub sees the device's address, which the app says.
 What the way needs to go live: public repositories, one release per version with the assets `byte-update.json`,
 `byte-android-<v>.apk`, `byte-windows-<v>.zip`, `byte-linux-<v>.zip`, `byte-linux-armv7-<v>.zip` (the files the owner's
 release step writes), uploaded from the anonymous upload machine, and the switch on by default in a later version (the
 owner's call). Tests: `tests/test_update_simple.py` class `GitHubSource` (a stand-in for the API on 127.0.0.1).
- **Receive beta versions** (0.181, task de75, owner 31.12.2026 22:00; replaces the two channels Stable/Test of 0.170;
 `UpdateState.beta`, persisted, default off; `POST /api/update/beta {"on": true | false}`, config `update_beta` presets a
 device that never chose, a 0.170-0.180 config `update_channel: test` presets on): a version carries `channel` in its
 signed body (`release_manifest.py --channel beta`; absent = stable; "test" = the word of 0.170-0.180 manifests, read as
 beta; nodes before 0.170 ignore the field). Both run on the ONE main network: no test network, no own genesis. With the
 switch **off** a beta version is never the target, whichever way it came (GitHub or a BYTE neighbour): the device stays
 «up to date», `/api/update` names it in `beta_newer`, the listing marks it `beta` with `allowed` false (the app: a soft
 note under Other versions, «Install anyway» is the user's own pick = `choose`). With the switch **on** it is a plain
 target at once. The GitHub source asks `/releases/latest` with beta off (GitHub's newest full release, never a
 pre-release; none yet = «no stable release yet») and the release list with beta on (the newest release that is not a
 draft, pre-releases included; `github.prerelease` says what it found). Switched off again, a beta target drops at once
 and the next stable version replaces the installed beta version (Android never installs an older version; the wallet
 stays). Migration: an update.json of 0.170-0.180 with `channel: test` comes over as beta on. Until the network launch
 every published version is a beta version (GitHub pre-release «BYTE 0.x (beta)»). Tests: `tests/test_update_beta.py`
 (16), byte-app `tools/update_ui_test.py` section 9.
- **Check now** (`/api/update/check`, 12.12.2026 task e578): works without `update_url`. The release holder reads its
 `update_dir` again (a newer release put into the folder is taken and sent to all open links, no restart), with `update_url`
 the manifest is fetched (Internet as a transport on), and the neighbours are asked for the wanted file again. Without any
 source the state says `no release known yet: it comes from one of your devices over BYTE` (no error about `update_url`:
 a device without a server is the normal case). A newer release replaces a loaded file that still waits for the install tap: the device loads the new one
 (since 0.61; before, `wanted` stayed false until a restart and the device neither loaded nor handed on the new
 release, phone D 15.12., task f678). A wanted file is asked again from the neighbours every minute (a link that
 failed or was not open when the manifest came). `/api/update` has `file` = the manifest names a file for this device.
 The release holder itself, when it is behind its own release, takes the file straight from its folder (`take_local`,
 no neighbour needed) and stages it like a download.
- **Which file a device installs** (`this_platform`, fixed 12.12., task e578): config `update_platform`, else the app's
 `platform` (the Android app writes `"platform": "android"`), else `android` when the interpreter runs on Android, else the
 operating system. Before, the phones guessed from the CPU and loaded the Linux zips (phone A armv7 -> `linux-armv7`, phone E aarch64
 -> `linux`): `/api/update` said `staged` but never `downloaded`, so the installer never came. Phones on 0.15-0.17 still carry the
 old code: they need this one release by hand (adb or APK tap), from then on the APK comes over BYTE. Tests: class `Platform`.
 A checked file survives a node restart (`UpdateState.resume`: same name, size, SHA-256), so a phone that restarts the node with
 the app does not load the APK again (test `test_checked_file_survives_a_restart`).
 Why: until 12.12. no signed manifest had been published since the 0.4 test, every build went on by script, so the apps
 never saw `available` and stayed silent (byte-app `docs/UPDATE.md` «The update window»). Tests: class `CheckNow`.
- Build id: `mesh/build.json` (written by the build: byte-app `tools/build_id.py`, `install_desktop.py`, `release_desktop.py`,
 Android `build.sh`; not in git), shown as «Version 0.6 · build <byte-app commit>/<byte-mesh commit> · <date>» in
 `/api/status` and `/api/update` (`build`); without the file the node shows its git commit and «dev» for the app part (`mesh/buildinfo.py`).
- The node serves its own page `ui/app.html`: the node code folder of an install must contain `ui/` next to `mesh/`.

## No minimum version in the network (since 0.59)

Both sides still send protocol and app version in the signed hello, but nothing is refused for its version: the gate
of `link.check_versions` is gone, `UpdateState.required` is always false, `update_blocked` stays false (kept for
older readers). Nodes up to 0.58 still enforce `min_app` of the first publisher's manifests: keep `--min-app` low
(the common build `ec3b_bau.py` writes 1).

## Offline rule (what keeps working)

Vault, own balance, offline receipts, address card and contacts never looked at updates; since 0.59 the neighbour
connection does not either.

## Settings > Updates (API)

`GET /api/update`: as before plus `target` (version id this device loads), `trust` (recommended/check/different/other),
`publisher_label`, `same_named` (own devices and contacts only), `may_install`, `auto`, `gift`, `follow` (list with
labels), `follow_source` («start» = the build's list, not yet decided; «own»), `start` (the build's start list),
`suggested` (builders who rebuilt the running or the target version with the same files, not yet followed),
`versions` (every known version newer than this app, judged), `rules` (`carries`, `active`).
`POST /api/update/follow {id, on, label}`, `/keep {}` (the first-start choice: keep the start list), `/nobody {}` (follow
nobody: every version «not checked», all by hand), `/choose {version|null}` (pick by hand, also «not checked» after the warning),
`/install {version?}` (the user's tap), `/skip {version}`, `/auto {mode: off|recommended}`, `/gift {gift}`,
`/rebuild {version, files: {platform: sha256, source: sha256}, reviewed}` (signed with this node's key, spread).

Since 0.168 (task 8e40): `plain` (the target may be offered with a plain «Install»: trusted publisher, nobody known found
a different file; every entry of `versions` carries `plain` too), `muted` (start-list keys the user switched off),
`github` (`on`, `repo`, `checked`, `release`, `error`); `follow` lists the EFFECTIVE trust list (the build's start list
minus `muted`, plus own additions). `POST /api/update/github {on}` switches the GitHub source (on: a check runs at once);
`/auto {mode}` knows `trusted` = every plain version installs by itself (`recommended` unchanged).

## Release steps (owner)

1. Raise `APP_VERSION_NAME` in `mesh/update.py` (now `"0.18"`, next `"0.19"`; the one version of every BYTE app, shown as «Version 0.6»;
 `APP_VERSION` = versionCode follows from it: major*100+minor, so 6), build the APK (`byte-app/platforms/android/build.sh`).
2. `tools/release_manifest.py ... --serial N+1`; either upload `byte-update.json` + files (`update_url`) or, without internet,
 put them into the release holder's `update_dir` (over BYTE, see above).
3. Since 0.59 also `--source ARCHIVE=URL --commit <app>/<mesh> --parent ID` so others can rebuild it, and since task b278
 `--apk-unsigned build/byte-app-unsigned.apk`; a rebuilder runs byte-app `tools/repro_build.py` at the same commits
 (frozen worktrees, `SOURCE_DATE_EPOCH` = commit time, own key and app id), compares with `tools/repro_compare.py` and
 signs with `tools/rebuild_note.py` (`--file android-unsigned=... --file windows=... --file linux=...`). Any key may
 sign; there is no critical-fix lock any more (a security version is a version like any other). Evidence that two
 independent builds give the same bytes: `docs/UPDATE-OPEN.md` section 11.

Tests: `tests/test_update.py` (manifest, serial, download, tampered APK, no lock between three real nodes, API),
`tests/test_open_update.py` (15: start list = data file / nobody / keep, stranger never loaded, nothing installs without
the tap, auto only for recommended, the maintainer stops / another publisher takes over, one line one version, rebuild
note over the link, giver's switch, IPv6 line, suggested builders of the running version, Android unsigned APK),
`tests/test_versions.py` (15).
