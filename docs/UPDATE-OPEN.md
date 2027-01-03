# Open updates: no release key, anybody rebuilds, every user chooses

*Status: ✅ in the node and the app of every device (task f8fe; 2027-01-01 the PC node 0.190 follows the start list, `tests/test_open_update.py` 17 and `test_versions.py` 15 passed); 🔧 a second independent publisher on real devices not run yet. What is in: versions =
signed manifests of any publisher, rebuild notes, the device's own follow list, the four states, «not checked» never
loaded or installed by itself, install only by tap or the user's own switch, `gift` + `GiftQueue`, no network
lock, IPv6 line /48, rule signals with the checkpoint round. Task b278 (16.12.) added: no key in the code (the start list
is the data file `mesh/start_follow.json`, section 4), the first-start choice Keep / Follow nobody, suggested builders of
the running version, reproducible builds of the APK and the desktop bundles with the evidence of two independent builds
(section 11), the unsigned APK as the thing rebuilders compare, and an honest account of what Android forces (section
10). Not yet: the code service (step 5), the proof «vote for an invalid receipt», gift_price (a copy price paid to the
giver), the Android move flow in the app (section 10 describes the path). Proposal text (task 7d10) below.
*

*Original status: proposal with a prototype on branch `update-offen-7d10` (task 7d10, 15.12.2026). Code `mesh/versions.py`, tests `tests/test_versions.py` 15/15, calculation
`tools/gift_sim.py`. Supersedes the draft byte-app `docs/UPDATE-DEZENTRAL.md` (branch `update-dezentral-6a36`) where they
differ (section 9).*

## 0. What the maintainer asked (15.12.2026)

- «Think about what is best»: BYTE must keep running when the maintainer stops making updates (like Bitcoin after
 Satoshi). Open code, anybody may build and propose versions, every user decides which version runs, nobody is forced.
 Not one release key (today `_privat\byte-release`). How do signers come and go without a central instance? Cartel,
 Sybil? A code page in the BYTE network (a service on its own account, like ByteSearch 9c78). Every device with a checked
 version may pass copies on (torrent-like, anonymity: over relays the host does not see the address).
- 17:39: **no sponsoring** of relay costs by the code page (anybody could use it and overload it). Free only directly
 neighbour to neighbour from the neighbour's own copy (costs no third party anything), everything over relays at the
 normal price per byte. Calculate the overload attack (spam downloads, Sybil neighbours that suck for free) and solve it
 **without limits**, e.g. the neighbour decides itself whom it gives for free, the giver's bandwidth as its own price.
- 17:41: if somebody makes a better update, how does the network take it? Compatible app changes = everybody installs
 when they like, old and new side by side. Rule changes (ledger, round reward) = confirmers signal readiness, active
 with a large majority of the stake (like BIP 9), otherwise a split. **No veto for the maintainer or one key.** Is a majority
 threshold as a rule (not a limit) elegant? Rate the attack «a rich one buys the majority».
- Hard rules: no caps, limits, special periods, special accounts (owner rule «no caps»); terms Publish /
 Republish (byte-begriffe); nothing online without the maintainer's yes (byte-nichts-online).

## 1. The model in one picture

```
 anybody: source (commit) ──Publish──► VERSION note, signed by its publisher (@dana is one publisher of many)
 id = hash of the note; "0.57" is only a label
 anybody: rebuild on own machine ──────► REBUILD note «same hashes» / «different hashes» (+ «reviewed»), signed
 every device: OWN list «I follow» ───► judge: recommended / check / different / other
 strangers only as counts per network line, names only for own devices + contacts
 the user taps Install (or not). Old and new versions run side by side.

 a version may carry new LEDGER RULES: dormant until confirmers with MORE THAN 2/3 of the stake signal them,
 then active from the next epoch, for every device that carries the rule. Others stay on the old rules = split.

 copies: direct neighbour from its own copy = free (the giver decides: everyone / contacts / own / off / own price)
 over relays = normal price per byte, the holder may add its own price; no sponsoring
```

Nothing in it is a list somebody keeps, a key that decides, a limit or a period. Every part is one rule for everybody.

## 2. Version = a Publish, not a release

A version note (`versions.sign_version`): publisher (account), label, commit, `files` = SHA-256 + size per platform
**and of the source archive** (`source` is required: without it nobody can rebuild), `parent` = the version it builds on,
`rules` = ledger rules it can switch on, `notes` = hash of the change list, time; signed by the publisher.

- Anybody may publish. Two publishers may both call something 0.57; the device shows the publisher's name next to it.
- The id is the hash: a version cannot be changed after publishing, only replaced by another version.
- The publisher's name is a normal BYTE name (`@dana`, `@anna`), bought like every name (decided 15.12.).
- `descends(version, ancestor)` tells whether a version builds on the one the device runs (parent chain).

## 3. Rebuild = anybody, no admission

A rebuild note (`versions.sign_rebuild`): «I built version X myself and got these hashes» per platform plus the source
archive, optionally «I read the changes» (`reviewed`). The verdict same/different is derived by every device itself
(`versions.outcome`); a different source archive is always «different» (the code is not what the publisher says).

**How do signers come and go without a central instance?** There are no signers in the old sense. Whoever builds, signs;
whoever stops, stops; a lost key just signs nothing any more. Who COUNTS is decided on every device, by its own list.

## 4. Trust = every device's own list

`versions.Trust`: `follow` = names the device follows for updates (publishers and builders), plus own devices and contacts.

- **Start**: a new device takes the list that came with the version it was installed from (like a Bitcoin user takes the
 builders of the release they downloaded). Who gave you the app gave you a starting list; you change it any time.
 Since task b278 that list is **data in the source tree** (`mesh/start_follow.json`), not a key constant: the code names
 nobody, a fork edits the file, every entry is equal, an empty file means «follow nobody», and the app asks once at the
 first start: **Keep** or **Follow nobody**. The device also offers **whoever rebuilt the version it runs** with a
 «Follow» tap (`suggested`), so the list grows from the network. Honest: with one person publishing and building, the
 list of this source tree names that one person, and nothing is ever «recommended» (a second followed builder is
 needed). Neutral is the mechanism and the file, not the first day.
- **What the card shows** (`versions.judge`):

| state | when | app |
| --- | --- | --- |
| recommended | publisher followed, at least one followed builder **other than the publisher** got the same hashes, nobody the device knows got different ones | «0.57 by @dana · rebuilt by @anna, @ben · Install» |
| check | publisher followed, but no followed builder has rebuilt it yet | «not rebuilt yet by anybody you follow» |
| different | a followed builder, an own device or a contact got different hashes | red, Install needs an extra tap |
| other | publisher not followed | under «Other versions in your network», with counts, never pushed |

- **Strangers** (neither followed nor contacts) count only as numbers **per network line** (the Sybil rule of 12.12., `node._net_tag`): a thousand keys behind one connection are one line. They can never make a version
 recommended and never turn it red. Names only for own devices and contacts.
- **Cartel** (several followed builders lie together): one honest rebuild by anybody the user follows or knows shows red.
 Unlike an M-of-N list, a majority can never outvote one honest builder, and the user can unfollow anybody.
- **Network view**: «In your network: 0.57 (@dana) 62 % of lines · 0.58 (@anna) 30 % · older 8 %», plus «by confirmer
 stake» (the version label travels with the confirmers' signals, section 6). Lines and stake, never heads.

### the maintainer stops and a better update comes 

Anna publishes 0.58 on top of the maintainer's last version. Builders rebuild it. On a device that follows only the maintainer it shows
under «Other versions in your network: 0.58 by @anna, builds on yours, rebuilt by 2 you follow, runs on 30 % of lines».
The user taps «Follow @anna» and installs. Nobody needs any key of the maintainer; the maintainer's versions keep working next to it.
Test: the hand-over test in `tests/test_open_update.py`.

## 5. Copies: free from the neighbour, paid over relays, the giver decides

Already true in the code (byte-mesh `node._upd_get`, `_upd_fetch_relay`): a piece from a direct neighbour is a free control
message; over relays every piece is an onion paid 1:1 + markup. Proposal: keep exactly that, no sponsoring, and
add what the giver decides:

- `gift` = everyone (default) / contacts / own / off; own devices always free (`versions.may_gift`).
- `gift_price` = the giver's own price per byte for copies (default 0), paid straight to the giver, nobody in between.
- Every device that holds a checked version republishes it to its neighbours (today the phone already serves its
 installed APK). Over relays the holder only sees the last relay, never the downloader's address.

### Order of the free copies (`versions.GiftQueue`): three rules, no number

1. a piece this **line** has not had from me goes before a piece it already had (repeats wait behind every first copy);
2. a higher offered price goes first (idle bandwidth free, contested bandwidth to who pays, the giver earns);
3. first come, first served by the moment the line first asked (a flood of new lines queues behind, it cannot push in).

### The overload attack, calculated (`python -I -X utf8 tools/gift_sim.py`, 15.12.2026)

Giver = phone on Wi-Fi with 2.5 MB/s up, file = 22 MB (the 0.53 APK), pieces of 192 KB. Time until ONE honest
neighbour has the whole file:

| attack | every key in turn (today: fair share per link) | GiftQueue |
| --- | --- | --- |
| no attack | 9 s | 9 s |
| 1000 keys on ONE connection (Sybil) | never within 1 h | 19 s |
| 50 real connections, asking without end | 7.9 min | 7.9 min |
| 1000 keys on 50 real connections | never within 1 h | 7.9 min |
| 50 real connections, 10 min before the honest one | 9 s | 9 s |
| a NEW real connection every second | never within 1 h | 9 s |
| new connection every second, running 10 min before | never within 1 h | never within 1 h |
| same, the honest one offers 1 unit per byte | never within 1 h | 9 s |

Reading:
- Fake keys cost the attacker nothing and bring nothing: one connection = one line.
- 50 real devices that all want a first copy are indistinguishable from 50 honest neighbours: they each get one, then
 they wait behind everybody (7.9 min is 51 first copies at 9 s; it does not grow with time).
- The only attack that still slows a free copy: a NEW real connection (device in radio range, or a new internet address)
 every second, sustained. 600 real connections in 10 minutes cost the attacker far more than the giver; the giver loses
 nothing it needs (copies only use idle bandwidth) and decides alone: «contacts only» or its own price ends it at once.
 The honest neighbour still has every other holder (the more devices hold the version, the more givers), its own devices,
 its contacts, and a tip of 1 unit per byte puts it first again. Nobody in the network pays for the attack.
- Over relays the attack pays itself: the downloader pays every relay 1 BYTE per byte, 1000 copies of
 22 MB over 2 relays = 46 137 344 000 BYTE, all of it to the relays that carried it. Tenfold loading is tenfold price.
- Finding for the build: `node._net_tag` takes the WHOLE public IPv6 address, so one IPv6 connection (a /64 has 2^64
 addresses) could appear as unlimited lines. The line of an IPv6 address must be its prefix (/48, like the /24 for
 IPv4 networks). Same for Bluetooth: one radio with many keys should be one line (radio address). Not fixed here.

## 6. Rule changes: the confirmers switch them on, nobody has a veto

- **Compatible app changes** (screens, ways, speed): every user installs when they like; old and new talk as long as they
 share a protocol version. Each node announces the protocol versions it speaks in its hello, a link uses the highest
 common one. **The network lock below `min_app` / `min_proto` goes away** (today the release key can cut old devices
 off the whole network, byte-mesh `link.py`, `node._manifest_changed`).
- **Rule changes** (ledger, receipts, round reward): a version carries the rule dormant. Confirmers signal the rules their
 software carries with their checkpoint vote (`versions.sign_signal`, free control message). A rule is active from the
 epoch after the one in which confirmers with **more than 2/3 of the stake** signalled it (`versions.active_rules`).
 Once active it stays. A device that does not carry the rule never applies it (it stays on the old rules).

**Is a threshold elegant here? Yes, because it is not a new number.** It is the certificate rule of the confirmers
(`notary.Committee.threshold`, decided 14.12.). A payment is secure with votes of more than 2/3 of the stake. If a
rule switched on with less, the confirmers who refuse would hold more than 1/3, and no certificate under the new rule
could ever form: the network would stand still. Asking for more than 2/3 would let a minority under 1/3 block every
change: a veto. So more than 2/3 is the only value that neither stalls nor gives a veto. No window of 2 016 rounds,
no 90 %, no expiry after a year (those were in the 6a36 draft, they are periods): the signal simply counts in every epoch.

**Split**: a group that wants a rule without 2/3 publishes a version that switches it on regardless. Every user picks a
side by the version they run, as with Bitcoin Cash in 2017. Nobody is forced, nobody can forbid it.

**No veto for the maintainer or a key**: activation counts only stake; installation counts only the user's tap; no key of
the maintainer appears in any rule. Today's `RELEASE_PUB` signs one last bridge version (section 8) and is then just
the maintainer's publisher key, one of many.

### Attack «a rich one buys the majority»

- What it costs: more than 2/3 of all staked BYTE, i.e. more than twice everybody else's stake, locked for at least 21
 days (unlocking period, `notary.UNBOND_S`), slashable all that time. Buying it drives the price up; a successful attack
 makes the coin worth less, so the attacker loses most of what it bought (as with 51 % in Bitcoin).
- What it gains through rules: **nothing it could not do already.** With more than 2/3 of the stake it can today
 certify double payments. Rule activation adds no power: it can only switch on rules that are in the versions users
 installed. A rule «all reward to me» must first be in a version people install; devices without it ignore it.
- What happens if it tries anyway: devices on the old rules see its votes for receipts that break their rules. A vote
 for something invalid is a signed, self-contained proof, like the double vote today (`notary.equivocation`): the old
 side slashes that stake and its committee is honest again from the next epoch. Proposed as part of building this.
- Honest limit: an attacker with more than 1/3 that just stays **silent** stalls online certificates (offline payments
 between contacts keep working, trust class 14.12.). That is the known limit of every proof-of-stake system
 (Ethereum answers with an «inactivity leak»); a rule against it would need a period and is not proposed here.

## 7. The code page: a service like ByteSearch

Like `search_service.py` (9c78): a node switches `code_service.on`, runs on its own account that buys its name normally
(e.g. `@code`, site `code.byte`), no special right, no special fee. It shows publishers, versions, source archives,
change lists, diffs and rebuild notes; anybody can run another one. It serves files like any holder: free to direct
neighbours by its own `gift` setting, over relays at the normal price plus its own price. Because every device that
installed a version republishes it, the code page is a place to **find** versions, not a place everything depends on.
Opening it to people outside the maintainer's devices = BYTE going public = only with the maintainer's yes (11.12.).

## 8. From today to then

| Step | What | Size |
| --- | --- | --- |
| 1 | ✅ reproducible builds (task b278): `SOURCE_DATE_EPOCH` = commit time in every zip entry and the build id, the APK compared BEFORE the app signature (`byte-app-unsigned.apk`), byte-app `tools/repro_build.py` / `repro_compare.py`; evidence section 11 | done |
| 2 | wire `versions.py` into the node: version/rebuild notes on the free control channel, follow list in config, `GiftQueue` + `gift`/`gift_price` in `_upd_get`, IPv6 prefix and radio address in `_net_tag` | 2 days |
| 3 | remove the `min_app`/`min_proto` lock, protocol list in the hello, rule signals with the checkpoint vote, proof «vote for an invalid receipt» | 2 days |
| 4 | app: Update card with the four states, «Other versions in your network», Follow/Unfollow, network view, Settings > Updates «Give copies: everyone / contacts / own / off · my price» | 1 day |
| 5 | code service (`code_service.on`) | 1–2 days |
| 6 | ✅ bridge: `LEGACY_PUB` only reads manifests without `"pub"`; the maintainer's publisher key is an entry in `mesh/start_follow.json` like any other (task b278) | done |

Honest starting point: today there is one person and one builder. The code removes the single key and the lock; the
independence comes with people who rebuild. Until then the card says so («rebuilt by your own devices only»).

**Android limit**: see section 10 (task b278): the app signing key is Android's rule, one key per app id; BYTE answers
with one app id per publisher, the unsigned APK as the thing everybody compares, a planned hand-over by signing lineage,
and the move by backup words when a key is lost. Desktop and Linux phones have no such limit.

## 9. What changes against the 6a36 draft

| 6a36 draft | now | why |
| --- | --- | --- |
| signer list M of N, new signers after 3 releases, active after 14 days, inactive after 6 months | no list at all; whoever builds signs, every device follows whom it chooses | no central instance, no periods (owner rule «no caps»); a majority can never outvote one honest builder |
| updates free over relays too | free only from the direct neighbour's own copy, over relays normal price, no sponsoring | decision|
| activation 90 % over 2 016 rounds, expiry after 1 year | more than 2/3 of the stake, the certificate rule itself, no window | no new number, no period |
| auto-install after 48 h | install by the user's tap; «install by itself» only if the user switches it on, then for «recommended» versions | no period |
| emergency security key | none; a security version is a version like any other, «security» flag in the note, red card | no single key |

Unchanged from 6a36: reproducible builds (section 3 there), no forced update, «Skip this version», going back by the
user's own tap, rollback/freeze traps (an old version is just another version; the card shows its age).

## 10. Android: what the platform forces, and the answer (task b278)

What Android forces, honestly (its rule, not BYTE's):

- An **update** of an installed app (same app id) is installed only if the new APK is signed with the **same key** as the
  installed one, or with a key that the old key handed over to in a **signing lineage** (APK Signature Scheme v3,
  `apksigner rotate`). There is no way around it on a phone that is not rooted. So whoever holds the signing key of an
  app id is the only one who can ship an update under that id. That key is, for that app id, a master key.
- Until task b278 the reference build was signed with the **local debug keystore** of the build machine (`build.sh`,
  `~/.android/debug.keystore`): a key nobody chose and nobody backed up. That is now a decision for the maintainer
  (below), not a hidden fact.
- A lost key is a dead end for that app id: no update, ever. The only continuation is **another app id**.

What BYTE does so that this key decides as little as possible:

| Measure | What it does | State |
|---|---|---|
| **One app id per publisher** | `build.sh` takes `BYTE_APP_ID` (`aapt2 --rename-manifest-package`), `BYTE_KEYSTORE` / `BYTE_KS_PASS` / `BYTE_KS_ALIAS` and `BYTE_LINEAGE`. A second publisher ships `org.example.byte` signed with their own key: a second app on the phone, installable next to the first, no key of the first publisher needed. Android's key then locks only «who updates THIS app id», never «who may ship BYTE» | ✅ built |
| **The unsigned APK is what everybody compares** | `build.sh` writes `build/byte-app-unsigned.apk` (aligned, before `apksigner`); the manifest carries its hash as `unsigned.android`; a rebuild note names it as `android-unsigned`; `versions.outcome` compares that for Android when both sides have it. So a rebuilder with their own key still confirms «same code», and the signed file differs only by the signature block | ✅ built, tests `test_open_update` |
| **The signing key decides nothing about trust** | the installer (`UpdateInstaller.java`) checks the publisher's Ed25519 signature of the version, SHA-256 and size; which publisher counts is the device's follow list. `LEGACY_PUB` only reads manifests without `"pub"` | ✅ built |
| **Planned hand-over** | a publisher who wants to pass an app id to a successor key runs `apksigner rotate --old-signer ... --new-signer ...` once and builds with `BYTE_LINEAGE=<file>`: Android accepts the successor for every device that installed a build with the lineage. Needs the OLD key once; it is the orderly way, not the rescue | ✅ build.sh option; the maintainer's build tool has the rotate step ready (`rotieren`), no rotation done yet |
| **Move when the key is lost** | the continuation is a new app id. The user's data moves the BYTE way, not the Android way: Backup words (Settings > Me > Backup) → install the new app → Restore. Balance, name and contacts follow the account key; the device becomes a new member of the owner's own devices; the chip place is new (the attestation names the new package, so the old place ends and a new one starts, `docs/REWARD.md`) | ✅ path exists (backup / restore / own devices), 🔧 no one-tap flow yet |
| **Core / app split** (`CORE-SPLIT-PLAN.md`) | after the split only the core APK matters for the chip place and for updates over BYTE; the reference app and every other app are equals beside it, each with its own app id and key. The core's signer fingerprint for the place rule is a ledger rule with more than 2/3 of the stake, not a key in the code | 💡 planned (C2, C4) |

What stays true after all of that: on Android, **one signing key per app id** remains. BYTE makes the id cheap to
replace (another publisher = another id, data moves by words), the content checkable without the key (unsigned APK),
and the key irrelevant for trust. It cannot make Android accept two keys for one id.

Decision of the maintainer (21.12.2026, task bb34): **done.** The reference app id `org.bytenet.app` is signed with a
release key of its own (RSA 4096, SHA384withRSA, valid until 2056-12-13, certificate SHA-256
`77ace7cd82b682b91713e1b6a7fad38520aa2eb84223617e40ed1c3ef5261528`, subject `CN=BYTE Release, OU=Android, O=BYTE`), kept
outside every program folder, encrypted, with a backup in the maintainer's vault; the build tool refuses to sign with
anything else, checks the signer after the build, and the release manifest names the unsigned APK (`unsigned.android`).
The debug keystore is not in the lineage: the key change is a clean start, every test phone with the debug-signed build
installs the new build once by hand (done 21.12. on phone A; the second test phone was offline). A planned successor key
goes in by `apksigner rotate` (lineage file, `BYTE_LINEAGE`), the rescue path stays «another app id». Honest gap found
on the way: the Android app has no 12-words backup / restore yet (desktop shell only), so «move by words» is not yet a
path a phone user can take; open item for the maintainer.

## 11. Reproducible builds: the evidence (task b278)

Two independent builds of the same commits on the same machine, each in its own fresh worktree and its own cargo target
folder / Docker cache (`tools/repro_build.py --work A` and `--work B`), compared with `tools/repro_compare.py`:

Commits byte-app `eb5ee9d`, byte-mesh `1377dfa` (version label 0.73, build id date 2026-12-16), 16.12.2026:

| File | Build A | Build B | Size |
|---|---|---|---|
| `byte-app-unsigned.apk` (before the app signature: what rebuilders compare) | `b8d52d3f10c6f871…1015b5` | same | 22 183 892 |
| `byte-app.apk` (signed, same key on both runs) | `4b54989a680979f4…47db9` | same | 22 200 989 |
| `byte-app.exe` (Windows, `/Brepro`) | `9285fd565d373dc5…4452c` | same | 9 524 224 |
| `byte-windows-0.73.zip` | `e2325aada37eba29…a1b7ae` | same | 5 855 501 |
| `byte-app-x86_64` (Linux, Docker `byte-build-x86`) | `92b8a13af2976bfe…a76e87` | same | 9 285 096 |
| `byte-linux-0.73.zip` | `096ad9d3dfd13970…7d82e8` | same | 5 845 294 |

`tools/repro_compare.py`: «ALL SAME», exit 0 (full hashes in the `SHA256SUMS` of each build). A first pair of builds
before the linker flag `/Brepro` differed in the Windows program in exactly 16 bytes, the random PDB id in its debug
directory (RSDS); everything else was already identical. The armv7 Linux build was not part of the evidence (same tool
chain in Docker, not run twice yet).

What makes the bytes equal: `SOURCE_DATE_EPOCH` = the newest commit time of byte-app and byte-mesh (every zip entry of
the APK, the node runtime zips, the desktop bundles; the build id's date), sorted file lists, fixed file modes, the
Windows program built with `--remap-path-prefix` (no folder of the build machine inside), the Linux program in the
pinned Docker image `byte-build-x86`. A rebuilder on another machine needs the same toolchain (JDK 17.0.20.1, build-tools
35.0.0, android-34, the Python-for-Android files pinned by SHA-256 in `node_runtime.py`, the same rustc for Windows,
the Docker image for Linux); a different toolchain gives different bytes and the rebuild note says «different», which
is correct: it IS a different file. The signed APK differs between two publishers by design (their keys).

Repeated on the published commits (30.12.2026, release watch run 11): byte-app `a058bf2`, byte-mesh `b0e69ab`, version
0.144, build id date 2026-12-30, two `repro_build.py` runs (`--work B` and `--work C`, `--what apk,win`, signed with the
release key on both), `repro_compare.py`: «ALL SAME», exit 0.

| File | Both builds | Size |
|---|---|---|
| `byte-app-unsigned.apk` | `f06b6b4f2d42be8b…c77fce3` | 22 503 716 |
| `byte-app.apk` (release key) | `4582df909c5d5cfb…36f9cb2` | 22 529 065 |
| `byte-app.exe` | `886b7c1e1a61d258…2b25b72` | 9 691 136 |
| `byte-windows-0.144.zip` | `f8527a6eb7d7ca29…256ad77e` | 6 157 865 |

The publication build made by the owner's build script the same day has the same two APK hashes (the APK path computes
`SOURCE_DATE_EPOCH` itself); its `byte-app.exe` differed in 397 099 bytes because that script linked in a shared cargo
target folder without `/Brepro` and without the second `--remap-path-prefix`. The script now uses the settings of
`repro_build.py` (own target folder in the build folder, both remaps, `/Brepro`, `SOURCE_DATE_EPOCH`); rebuilt with it (16:16–16:26), its `byte-app.exe` is `886b7c1e1a61d258…2b25b72`, the same as both repro builds.
Lesson for the release tag: the mesh publication branch moved on by a docs merge after the build, and the build id (text
«build a058bf2/b0e69ab») is inside every package, so the tag has to point at the built commits, or the packages are rebuilt
from the tagged commits before they are published.

## 12. Review 21.12.2026: does the model do what the maintainer asked? (task 85ad)

The maintainer's measure (21.12.2026 18:28): *nobody, not even he himself, can push a version into the network; like
Bitcoin anybody can build on it; and he must not dominate the market.* Checked against the code of 0.84
(`mesh/update.py`, `mesh/versions.py`, `mesh/node.py`, `byte-app/ui/update.js`).

### How an update travels today, step by step

1. **Publish.** Anybody with an Ed25519 key builds the files, writes the source archive (`tools/source_archive.py`) and
   signs a manifest (`tools/release_manifest.py`: serial, files per platform with SHA-256, source, commit, parent,
   unsigned APK hash). The node of the publisher takes it from its release folder (`UpdateState.load_release`) and
   serves the files to neighbours. No server, no store, no key with a special role; `LEGACY_PUB` only reads manifests
   of versions up to 0.58.
2. **Spread.** A manifest is a network message (`manifest`): every node forwards a new one to all its open links, and a
   new neighbour gets every version and every rebuild note the node knows (`_send_versions`). A publisher nobody here
   knows keeps **one version per network line** (`stranger`): a thousand keys behind one connection are one voice, and
   a line replaces that voice at most 3 times at once, then once per 20 s (`update.STRANGER_BURST/_REFILL_S`, security
   audit 6373 F5, task 3812; before, two alternating keys made every manifest news and a file write on every node).
   A stranger's rebuild note replaced on a line is rated the same way; followed publishers and builders are never rated.
3. **Rebuild.** Anybody builds the same source archive (`byte-app/tools/repro_build.py`, `SOURCE_DATE_EPOCH`, `/Brepro`,
   unsigned APK) and signs a rebuild note «I got these hashes» (`upd_rebuild`, `versions.sign_rebuild`), which travels
   the same way. Strangers' notes count per line, never by name.
4. **Judge, per device** (`versions.judge`): **recommended** = the publisher is followed and at least one *other*
   followed builder got the same hashes and nobody the device knows got different ones; **check** = followed publisher,
   not rebuilt yet; **different** = somebody known got another file (red); **other** = publisher not followed («not
   checked»). The follow list starts as the build's data file `mesh/start_follow.json` (today one entry) and belongs to
   the user from the first «Keep» / «Follow nobody» on.
5. **Load and install.** Only the target (a followed version, or one the user picked) is loaded, in pieces over BYTE
   links with resume (`mesh/transfer.py`), checked by size and SHA-256. Nothing installs without the user's tap, unless
   the user's own switch «install recommended versions by itself» is on (default off; «check» and «other» never
   qualify). Desktop: the node stages, the shell swaps. Android: the package installer, which demands the same app
   signing key as the installed app.
6. **Rule changes** (ledger, round reward) are not updates: a version only *carries* rules, confirmers with more than
   2/3 of the stake switch them on (§6). A version cannot cut a device off the network (no minimum since 0.59).

### Attacks, and what happens

| attack | today | residue |
|---|---|---|
| **Fake version by a stranger** | «not checked», never loaded or installed by itself, install only after the warning and an extra tap | social engineering: the user taps «Install anyway» |
| **Stolen publisher key** (the first publisher's) | the thief signs «0.86»; devices following that key see **«check» / «not rebuilt yet»** with a plain **Install** button in the window; nothing installs by itself, but one ordinary tap installs it. A high serial from the thief also blocks later honest manifests of that key (`offer` takes only rising serials) | **the biggest hole**: an unverified version of a followed key looks like a normal update; and there is no way for a key to retire itself, every user has to unfollow by hand |
| **Sybil rebuilders** (many keys say «same») | strangers count per network line and never towards «recommended»; only followed builders do; differences from strangers show as a number and cannot turn a version red | none worth naming |
| **Downgrade / replay** | per publisher only a rising serial is taken; the target must be newer than the running app; a «new» publisher shipping old code is «other» | none |
| **Two keys, one person** («recommended» by rebuilding own release) | `judge` demands a builder other than the publisher key, but cannot know that two keys sit on one desk | the user's follow list is the trust decision, as with Bitcoin's attestation signers; the fix is more *independent* builders, not more code |
| **Android: another builder's APK** | Android refuses an APK signed by another key for the same app id; the unsigned APK hash is what rebuilders compare (§10) | platform-forced: an installed Android app can only be *updated* by the signer it came from; a change of publisher means reinstall (new app id + restore) |
| **Build poisoning** (source archive differs from the repo) | the archive is what everybody rebuilds; the commit label is in the manifest; a reviewer sets `reviewed` in the note | a rebuild proves «same bytes from this archive», not «this archive is honest code»; that needs readers, like Bitcoin's reviewers |

### Compared with Bitcoin Core

Bitcoin Core: reproducible (Guix) builds, several independent people attest the same hashes in a public repository,
the user downloads by hand, verifies as many attestations as they like, and **nothing ever auto-updates**; alternative
clients (Knots, btcd, …) coexist; consensus changes need adoption by the network, not by the maintainers. BYTE has the
same four pieces (reproducible source archive, rebuild notes by anybody, the user's own follow list, rule changes gated
by the confirmers) and adds two conveniences Core does not have: distribution over the network itself and an optional
«install recommended by itself». The second is the larger attack surface; it is off by default and «recommended» needs
a second followed builder, so it is defensible, as long as «recommended» really means two parties.

### Where the maintainer holds too much today

- He is the **only publisher**, the **only builder** and the **only entry of the start list**, so «recommended» can
  never occur and every device installs his versions after one tap in the «check» state. The mechanism is neutral; the
  first day is not (said already in §11).
- The label «BYTE releases (first publisher)» reads like an authority. It is a key like any other.
- He holds the **Android app signing key** of every installed `org.bytenet.app`: on Android nobody else can ship an
  update to existing installs without a reinstall. That is Android's rule, not BYTE's, but it is real market power.
- He runs the **release-holder node**; harmless (any node holding the files serves them, the giver decides).

### The variants side by side (the maintainer's question «is this even the right variant?»)

| variant | who can push a version | who can build on it | the maintainer's weight | convenience |
|---|---|---|---|---|
| **A · today (0.84/0.85)**: follow list, rebuild notes, «check» installs after one plain tap | nobody by itself; **but** a followed key (the maintainer's, or its thief) is one plain tap from an install, because «not rebuilt yet» looks like a normal update | anybody (publish, rebuild, fork the start list) | large on day one: only publisher, only builder, only start-list entry, Android signer | high: one tap, optional self-install of recommended versions |
| **B · unverified means unverified** (proposal 1, plus 2 and 3) | nobody, not even the maintainer: a plain «Install» exists only after a second party rebuilt the same bytes; a stolen key gets the warning path and can retire itself | anybody, same as A; a second person in the start list from the start | the same rule binds him; his key is one of two or more | one extra tap with a warning until a second builder exists, then as A |
| **C · pure Bitcoin Core**: no install from the app at all, the app only shows versions and hashes, the user installs by hand | nobody | anybody | smallest, but also no network distribution, every phone user must side-load | low: no updates for people who never read a hash; in practice most would stay on old versions, which is its own risk |

A is what is built. C throws away the free copies over BYTE and the one-tap update, which the mesh needs on phones. B
keeps everything of A and closes the one hole that A leaves open against the maintainer and against a stolen key; it is
one rule for every key, without a list or a limit. Recommendation: B.

### Verdict and three improvements (proposals, the maintainer decides)

The model fits the measure: no master key, no admission list, no forced install, the user chooses, builders attest,
Sybil counted by line. What is missing is that it does not yet protect against the maintainer himself or against his
stolen key, because an unverified version of a followed key is one tap away from installation.

1. **Unverified means unverified, also for the first publisher.** A version in the state «check» (nobody independent
   rebuilt it yet) gets the same path as «not checked»: no plain «Install» in the window, install only after the warning
   and «Install anyway». Then no single key, stolen or not, pushes code with one tap; the only way to a plain «Install»
   is a second party that rebuilt the same bytes. One rule for everybody, no list, no limit. Cost: until a second builder
   exists, every update needs the extra tap. That is honest, and it is the incentive to get the second builder.
2. **A key can retire itself.** A signed note «this key is retired, successor X» (`upd_retire`, same transport as the
   rebuild notes) that devices following the key honour: unfollow at once, the successor only after the user's tap.
   Protects against a stolen or lost key without any central list; also the clean way to rotate.
3. **Two people in the start list before the public start.** At least one independent person rebuilds 0.8x on their
   own machine with `repro_build.py`, signs the note, and their key ships in `start_follow.json` beside the first
   publisher's. Then «recommended» is reachable, the list is not one person, and the first two tables above lose their
   sting. This is work with people, not code.

The most important one is the first. Recommendation: yes.


## 13. Variant B built (0.108, task 5194, the owner's yes 24.12.2026)

The owner said yes to variant B of §12 («not checked means not checked»). What is in 0.108:

1. **«check» installs like «not checked».** A version of a followed publisher that nobody followed has rebuilt yet shows
   the warning and «Install anyway» before anything is loaded or installed (`byte-app/ui/update.js`: the pick in the list
   and the banner's «Install»). A stolen publisher key is one tap plus a warning now, not one tap. «Recommended»
   (rebuilt by a second followed builder) keeps its plain «Install».
2. **A key retires itself** (`upd_retire`, `mesh/update.py` `sign_retire` / `check_retire` / `UpdateState.take_retire`,
   `tools/retire_key.py`, owner API `POST /api/update {"what": "retire", …}`). The signed note («this key signs no more
   versions», optional successor key, optional note) travels like a rebuild note: every node passes it on once, a new
   neighbour gets every retirement with the versions. On every device: the retired key is never a target again, new
   manifests of it are dropped, its known versions show as «not checked» (`retired: true`), a device that FOLLOWED it stops
   following and sees the suggested successor with a «Follow» button (`state.retired`); nothing follows the successor by
   itself. Devices that never followed the key see nothing but the dropped versions.
3. **A second independent person in `mesh/start_follow.json`:** NOT done. It needs a real second builder with its own key
   who rebuilds the releases; the file still names one key. Open for the maintainer (whom), not a code change.

Tests: `tests/test_open_update.py` `test_a_retired_key_is_never_a_target_and_names_its_successor`.

## 14. «Up to date» only on evidence (task 2b66, 30.12.2026)

Finding: the Phone C (0.138, «Following nobody») showed «Up to date» while 0.144 was published. The target is only ever a
version of a followed publisher (§3), so a device that follows nobody, or that has heard of no release, had no target and
`available` was false; the app turned that into «Up to date». Fix in `UpdateState.state()`: `newer` (newest known version
above this app, any signer, not a target), `known_n`, `up_to_date` (some version known and none newer). The app says
«known, but nobody you follow checked it» / «No release heard of yet» / «Up to date» accordingly. The follow model is
unchanged: a stranger's version is still never loaded or installed by itself.

## 15. One line: trusted publishers install on one tap (0.168, task 8e40, owner 31.12.2026 16:38)

The owner saw on a phone (0.163, follow list empty since a «Nobody» tap on 0.138): «Version 0.167 is known, but nobody you
follow checked it · open the details to pick it · no release known yet: it comes from one of your devices over BYTE», and
asked for one simple thing: either the app can install an update, or it cannot; best: it sees the new version, loads it,
and one button «Install» installs it.

What changes (the model of §1-§4 stays, the words and one default change):

1. **The publishers that came with the build are trusted by themselves** (`UpdateState.followed()` = start list minus
   `muted`, plus the own list). This is the Bitcoin Core analogy of §3 taken literally: the user who installed this build
   took its builders. A device whose follow list is empty from a build before 0.168 (no `muted` saved) trusts the build's
   list again. «Follow nobody» and an unfollow of a shipped key write `muted`, so the choice holds across builds; «Trust
   again» (follow) clears it.
2. **`plain`**: a version of a trusted publisher (or an own device) that nobody known found different («check» or
   «recommended») is offered with a plain «Install»: no warning, no second tap. This supersedes §13 point 1 for trusted
   publishers (the owner's decision of 31.12. over the one of 24.12.): a stolen publisher key is one tap again, as it is
   for every signed-release scheme; the counterweights stay (rebuild notes, «different» turns the version red and off the
   main line, retirement §13.2, the user's own list). Strangers keep the warning and «Install anyway» under Advanced.
3. **Auto mode `trusted`**: the switch «install new versions by itself» installs every plain version; `recommended`
   (a second followed builder) stays for those who want it, over the API.
4. **GitHub releases** as a second source behind a switch, off (docs/UPDATE.md «GitHub releases as a second source»).
5. The app: one line, «Advanced» for the rest, no Keep / Nobody on Welcome (byte-app `docs/UPDATE.md`).

Tests: `tests/test_update_simple.py` (10: trusted start key, legacy heal, mute across builds, strangers never plain, auto
trusted, GitHub source with a stand-in API, node API), byte-app `tools/update_ui_test.py` (47).

## 16. One switch: «Receive beta versions» (0.181, task de75, owner 31.12.2026 22:00; 0.170 had two channels Stable/Test)

The owner's decision for the public repositories: every version that runs on the maintainers' devices is published as a
GitHub pre-release («BYTE 0.x (beta)»); no final release before the network launch. So a version needs a word for what
it is, and a device ONE switch for what it wants. The two channels of 0.170 (task 1084) were too complicated (owner
31.12.2026 22:00); there is no test network and no separate genesis: beta and stable versions run on the one main network.

1. **`channel` in the signed body** (`sign_manifest(channel="beta")`): "beta" = a beta version, absent = a finished
   release; "test" is the word 0.170-0.180 builds signed and reads as beta (never written again). Nobody can relabel a
   version without the publisher's key; nodes before 0.170 do not know the field and treat the version like any other
   (they also ask only `/releases/latest`, which never returns a pre-release).
2. **The device's switch** (`UpdateState.beta`, default off, `POST /api/update/beta {"on"}`): off, a beta version is
   never the target by itself, whichever way it came; it is listed, the app says «beta version 0.181 is out · «Receive
   beta versions» under Advanced», and installing it is the user's own pick (`choose`) after a soft note, not the stranger
   warning (the publisher is trusted, the version is just a beta). On, every version counts, at once.
3. **GitHub**: off asks `/releases/latest`, on the release list (drafts skipped, the newest release carrying
   `byte-update.json`). The same manifest and the same checks as from a neighbour.
4. **Switched off again**: the beta target drops at once; the installed beta version stays until the next stable version
   (Android never installs an older version), the wallet stays; the app says so under the switch.
5. **Migration**: a device that chose the Test channel on 0.170-0.180 (update.json `channel: test`, or config
   `update_channel: test`) comes over with the switch on; Stable comes over as off. The file is written in the new form.

Tests: `tests/test_update_beta.py` (16), byte-app `tools/update_ui_test.py` section 9 (14 checks).
