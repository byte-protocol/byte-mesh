# One identity: paths under a name, the short address, chat per identity (node side)

decision of 16.12.2026 («like the web»; plan in byte `docs/IDENTITY-AND-NAMES.md`, built in tasks c1d7/0218, BYTE 0.72).
Code: `mesh/names.py` (path mounts), `mesh/identity.py` (short address, identity cards, other identities' devices),
`mesh/idnode.py` (the node's part: messages, chat and contact sync between own devices), `mesh/livestream.py`
(`mount`, `watch` by address). Tests: `tests/test_identity.py` (unit + four real nodes).

## 1. Paths under a name (web-like)

A name's `set` record carries **path keys** next to the sub-level keys it had before:

| Address | Entry key | Target kind | Who serves it |
|---|---|---|---|
| `name.byte` | `""` | `content` (site card) | the device(s) hosting the site |
| `name.byte/about.html` | (none: a file inside the main site) | | |
| `name.byte/<folder>` (also `blog/2026`, up to 4 segments) | `"<folder>"` | `content`, `app`, `service` | another Publish of the owner |
| `name.byte/app/<prog>` | `"app/<prog>"` | `app` (value = program id) | the device that runs the sandbox |
| `name.byte/live/<channel>` | `"live/<channel>"` | `stream` (value = `<device id>/<channel>`) | the device that publishes the channel |
| `sub.name.byte` | `"sub"` | any (as before) | = `name.byte/sub`: one entry, two spellings |

Rules (`names.path_key`, `mount_ok`, `mount_of`): a path key is lower-case labels joined by `/`; `app/…` takes only a
program, `live/…` only a channel, and a plain folder may not start with `app`, `live` or `id` (reserved first segments,
so a program is never confused with a page). One path = one target. **Longest matching prefix wins**: `app/shop` before
`app`, `blog/2026` before `blog`, and nothing matching = the main site serves the whole path (as before). `resolve()`
returns `mount` (the key that matched) and `path` (the rest, the file inside the site or the program's path).
`names.split()` takes `byte://`, `http(s)://`, query and fragment off. The `@word` name (one name for everything) carries
the same path keys below its person entry (`nick_entries_ok`).

Node: `names_mount(name, key, kind, value)` (`POST /api/names/mount`, value `null` takes the path off),
`live.mount(name, channel)` (`POST /api/live/mount`) for the stream value, `live.watch({"address": "shop.byte/live/cam"})`
resolves the address and watches the device + channel it names. A channel's `address` in `/api/live` reads
`shop.byte/live/cam` once mounted. `aliases()` lists path mounts as `shop.byte/blog` for the browser and the search.
Fees: a `set` record pays nothing (as before), so paths are free; only claim and renewal cost.

## 2. The short address `three-words.id.byte`

Every identity has one, for free, without buying anything: the three words of the **identity key** with the derivation of
`mesh/address.py` (BYTE-address-v1, 7776 words, 38.8 bits) and four check characters for the rare mix-up. The identity
key is the key of the own-devices group (`owndevices.group()`, opened by the first device with its account key), or the
account key of a device that is paired with nothing. So all own devices share one short address; pairing a device to a
group moves it to the group's address.

`id` is a reserved apex label (`names.RESERVED`): nobody can claim `id.byte`, so `*.id.byte` never collides with a bought
name. Resolution: a signed **identity card** `{v, idn, by, t, t0, entries, certs?, revokes?, sig}` (`identity.make_card`),
signed by the identity key or by a member device with its certificates as proof. `entries` are the same path mounts as
under a name (`""` = main site, `<folder>`, `app/<p>`, `live/<c>`). Rules:

- a card is published only once something is shown there (`identity_mount`); a phone used only for chat never appears;
- newest `t` per identity wins; own devices start from the newest card they know, so they never undo each other;
- two identities with the same three words: **first claim wins** (`Cards.rank`: the card's `t0`, never earlier than first
 seen here minus `WINDOW` = no back-dating); the other stays reachable with its check characters
 (`lime-river-fox-7r4z.id.byte`, `identity_status()["full"]`), `mix_up` is shown;
- gossip: `idcards` on every new link and on change, `idcard_query` / `idcard_reply` with TTL 3 to the neighbours when an
 address is unknown, kept in `idcards.json` (offline cache); flood guards 4 cards per three words, 5000 cards;
- `names_resolve("x-y-z.id.byte/live/gps")` answers like a bought name (`status, targets, mount, path, proof, short: true`).

Honest limit (as for device addresses, `docs/ADDRESS.md`): the address **finds**, it does not **prove**. Trust comes from
the key, first contact by QR or invitation. A bought name is nicer, not safer; both point to the same key.

## 3. Chat and contacts per identity

- A contact message (`contact_req`, `contact_accept`, `contact_profile`) and the first chat message to a peer carry
 `own`: my own-devices certificates (`idnode._own_proof`, at most `PROOF_MAX` bytes). The receiver checks them
 (`identity.members_of`, same rules as `owndevices`) and keeps **device -> identity** in `identities.json`
 (`identity.Peers`); the contact entry gets `idn`.
- **A friend of one device is a friend of all** (`identity_accepted`): `may_talk(dev)` is true when `dev` is another device
 of a person I accepted. The contact book syncs between own devices (`contacts.sync_out/sync_in`: accepted, blocked,
 declined entries and removals; the newer entry wins, a removal not older than the entry removes it: times are whole seconds, and a removal in the
 same second as the entry wins, as it does against an incoming entry), so the Tablet counts a
 friend accepted on the PC as a contact without a second request, and a removal on one device removes everywhere.
- **A message goes to the person**: `send_chat(dev)` sends to `identity_reach(dev)`, whichever device of that identity is
 in the topology (the contact's device first). `chat_list()` adds `person` = the contact entry that stands for the
 message's device, so the app shows one chat per person.
- **Own devices share the chat**: every new or changed entry (`_save_chat` -> `_own_changed`, fingerprint per entry) goes
 to my other devices as `own_chat` (over the direct link at once, else as an onion `kind: own_chat` to a proven own
 device, 20 entries per onion); on every new link with an own device the last 200 entries and the contact book are
 compared. A copy (`copy: true`, `on: <device name>`) is never sent again by the device that holds it; ticks follow the
 original (delivered, read: reading a copy on the PC marks the original on the Tablet read).
- Relays see nothing new: the proof rides inside the onion, never in the relay layer (`docs/PRIVACY.md`).

## 4. API

| Call | What |
|---|---|
| `GET /api/identity` | `{idn, address, full, words, check, first, mix_up, entries, devices, public}` |
| `POST /api/identity/mount` `{key, kind, value}` | show a site / program / channel at the short address (`value: null` = off) |
| `POST /api/names/mount` `{name, key, kind, value}` | the same under a bought name (`@word` or `word`) |
| `POST /api/names/resolve` `{text}` | a name or a short address with a path -> `targets, mount, path` |
| `POST /api/live/mount` `{channel, name?, remove?}` | a live channel at `name.byte/live/<channel>` (name empty = short address) |
| `POST /api/live/watch` `{address}` | watch by address |
| `GET /api/chat` | entries carry `person` (and `copy`, `on` for copies from own devices) |
| `GET /api/names` | carries `identity` (= `GET /api/identity`) |

Messages: `idcards`, `idcard_query`, `idcard_reply` (control, free), `own_chat` (direct link) and onion kind `own_chat`.

## 5. Limits and open points

- Pending requests (`pending_in`/`pending_out`) are not synced: a request is answered on the device it reached.
- The person's other devices are learned from messages; before the first message from a device, only its own entry counts.
- A new device pairing into a group changes its short address to the group's (one identity): mount paths after pairing.
- Profile fields (stage E5) and recovery wiring (E6) are not part of this change.

## 6. Membership rule (API audit 25.12.2026, task dc24)

Who belongs to an identity is decided by ONE rule everywhere, the founder-only rule of the wallet audit (22.12.2026,
`owndevices._members_of`): only the device that opened the group adds a device, a revocation counts from that first
device or from the removed device itself. Until 0.116 the third-party check `identity.members_of` (contact and chat
proofs, `may_talk`, the first checkpoint of a fresh node, `identity_reach`, the identity card) still used the old rule
«any member adds, any member revokes»: a stolen, already removed phone could certify the thief's device and everybody
else took it for the owner's. Now `identity.members_of` calls `owndevices._members_of`. Learned revocations win: what a
node learned from the owner's other devices (`Peers.groups[idn]["revokes"]`) counts against every later proof and every
identity card (`Cards(peers=…)`, `card_valid(revokes=…)`), so a card or proof that leaves its own revocation out does not
pass. Honest limit: a card accepted before the revocation arrived stays until the owner's remaining devices publish a
newer one (newest `t` wins). Tests: `tests/test_audit_dc24_api.py` (StolenPhoneSeenByOthers).

## Junk never shields a stolen phone (security audit 26.12.2026, task 6373)

`identity.members_of` cut the lists at 32 entries BEFORE the signature check, and `Peers.learn` kept unsigned
revocations: 32 junk revocations sent ahead of the founder's real one (by the stolen phone itself, or by anyone who had
seen a proof of the owner) pushed the real revocation out of the cut for good on every contact; the thief stayed a
member there (chat, contacts, the first checkpoint on trust). Now only entries whose signatures verify are counted, kept
and cut, and a revocation is kept only for a known device and only from a root or the device itself. The identity card
store, full with 5000 free cards, refused every new identity for good; now a card without entries makes room.
`docs/SECURITY-AUDIT-6373.md` D2/D3, `tests/test_security_6373.py` IdentityJunk, IdentityCardsRoom.
