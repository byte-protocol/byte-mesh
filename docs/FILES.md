# Files for a contact: nobody sends, the contact gets it

decision of 12.12.2026: «You cannot send files, you can only fetch files.» A file is never pushed to anybody.
The owner **shares** it with one contact (Share = to a person); the contact gets a **card** in the chat (icon, name, size)
and **gets** (downloads) the file from the owner's device when it wants to. 08:37: the owner has to be online while the
file is fetched; nobody keeps a copy in between. A provider that keeps files ready (Republish / Hosting) is a later step
and not built.

Code: `mesh/filegrant.py` (`FileGrants`, one per node as `node.files`), hooks in `mesh/node.py` (`_destination` kinds
`file`, `file_card`, `file_revoke`; `/api/files*`). App: byte-app `ui/files.js` («Share file» in a conversation, the cards).
Sending balance (BYTE) is unchanged; this is only about files.

## How it works

| Step | What happens |
|---|---|
| Share | The app hands the file to its own node in pieces (`begin` / `put` / `finish`). The node keeps its own copy, signs a **grant** and sends only the small card to the contact. |
| Grant | `{v, gid, owner, to, name, size, mime, sha256, chunk, exp, t}`, signed by the owner's node key over `"BYTE-grant|" + canonical(grant)`. `to` is the contact's device id: the card is bound to it. `exp` = 0 (until stopped) or a time (1 hour, 1 day, 1 week, picked in the app). |
| Card | Goes to the contact as an onion request of kind `file_card` over the normal route (privacy slider). Only contacts (`may_talk`); the contact checks the signature, that `owner` is the proven sender and that `to` is itself. If the contact is out of reach the card waits on the owner's node («The card waits until X is online») and goes out once a route exists. |
| Get | The contact taps **Get**. Its node fetches piece by piece (`CHUNK` = 64 kB) with requests of kind `file` `{gid, i}` over the route of the area `send` with the privacy slider (`routes_for`, `docs/PRIVACY.md`). |
| Bound, not transferable | The owner serves a piece only if the request is signed by the device in `to` (the onion's `BYTE-direct` proof over the one-time reply key) and that device is still a contact. Anybody else with the same card or file id gets «This file is shared with another contact». |
| End to end | The request is sealed to the owner's node; the reply is encrypted with the one-time reply key that only the two ends know. Relays see ciphertext only. Each piece carries its SHA-256 in the reply header, the whole file is checked against `sha256` from the grant at the end. |
| Who pays | The one who gets the file pays the relays on the way: 1:1 per byte plus each relay's markup, or nothing over free relays (`docs/PRICING.md`). The owner takes nothing for its file (direct = free). Prices only in BYTE. The small card itself is paid by the owner like a chat message. |
| Resume | Common transfer layer `mesh/transfer.py` (`docs/TRANSFER.md`, since 0.47): pieces land in `data_dir/files/in/<gid>.part`, the list of checked pieces in `<gid>.part.json` (shown in `files.json` `have`). After a break (link gone, owner offline, app closed) only the missing pieces are fetched. |
| Owner offline | The card says «Waiting until X is online»; after Get the download starts by itself once X is reachable (loop every 3 s). |
| Stop sharing | The owner revokes: its copy is deleted, every later piece is refused («revoked»), and a signed `file_revoke` (`"BYTE-grant-revoke|" + gid`) turns the contact's card into «No longer shared». A download that already finished stays with the contact. |
| Expiry | After `exp` the owner refuses pieces («expired»); the card shows «Expired». |
| Done | The file is moved to the downloads folder (cfg `downloads`, default `data_dir/files/downloads`); the app's **Save** reads it back in pieces (`/api/files/data`) and hands it to the system. |

## API (app <-> own node)

| Call | Body | Answer |
|---|---|---|
| `GET /api/files` | – | `{files: [card…], expiry: [never, hour, day, week], piece}`; a card has `gid, mine, peer, peer_name, name, size, mime, exp, t, state` and for the owner `card` (waiting/delivered), `fetched` %, `note`; for the contact `owner_online, pct, cost, relays, note, saved_as` |
| `POST /api/files/begin` | `{to, name, size, mime, expiry}` | `{up, piece}` (only to a contact) |
| `POST /api/files/put` | `{up, data}` (base64, up to 4 MB) | `{got, size}` |
| `POST /api/files/finish` | `{up}` | the owner's card |
| `POST /api/files/pull` | `{gid}` | the contact's card (`queued`, then `loading`, `done`) |
| `POST /api/files/revoke` | `{gid}` | the owner's card (`revoked`) |
| `POST /api/files/remove` | `{gid}` | the contact drops a card (and a partial download) |
| `POST /api/files/data` | `{gid, off}` | `{data, off, size}` (base64, up to 4 MB) |

States of a card at the contact: `offered` → `queued` (waiting for the owner) → `loading` → `done`, or `revoked` / `expired`.
At the owner: `shared` (card `waiting` / `delivered`) → `fetched` (every piece served once), or `revoked` / `expired`.

## Tests and real run

- `tests/test_files.py` 6/6: Owner -Wi-Fi- Relay -Wi-Fi- Getter, Other at the relay: card arrives, nothing is fetched
 before Get, pull over the relay (relay earned, owner nothing, getter paid), not transferable (Other refused), resume
 after three pieces + waiting while the owner has no route (only pieces 3, 4, 5 fetched afterwards), revoke + expiry,
 forged / foreign cards refused, only contacts, upload in pieces and Save.
- byte-app `tools/files_ui_test.py` 23/23 against three real nodes (sheet, cards, waiting, loading by itself, Save gives
 the same bytes, stop sharing).
- Real 2026-12-12 (internal test notes), report `reports/byte-dateien-holen/`): PC test node (owner)
 -127.0.0.1- PC relay test node -USB cable (adb reverse)- test node on the phone A (the app's own Python, separate
 folder). 8 MB video: card on the phone A after 1 s; owner stopped, Get = «Waiting until PC is online», 0 %; owner back:
 loading started by itself after 8.4 s; owner killed at 26 %, the phone A kept 27 %; owner back: only the rest went
 through the relay (2.25 MB before, 6.22 MB after the break), sha256 equal, cost 8,514,724 BYTE over 1 relay, the
 relay earned it; a second file stopped by the owner showed «No longer shared» on the phone A.

## Not built yet

- A provider that keeps a shared file ready while the owner is offline (Republish / Hosting, decision 08:37: later).
- Sharing one file with several contacts at once (today: one card per contact, share again for another one).
- Files from the app are read through JSON in 1 MB pieces; very large files (several GB) work but are slow to hand over.
