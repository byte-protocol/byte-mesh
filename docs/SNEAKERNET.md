# USB stick way (sneakernet)

Messages travel on a USB stick (or any folder: memory card, shared folder). No network, router or internet.
Code: `mesh/sneakernet.py`, tests: `tests/test_sneakernet.py`.

## What lies on the stick

```
BYTE/<folder>/<id>.byte one sealed message for one recipient
BYTE/cards/<node id>.json signed address cards of the nodes that used this stick
BYTE/done/<id> empty marker: this message was delivered
```

- `<folder>` = 16 hex characters derived from the recipient's X25519 key. Whoever finds the stick does not see
 whose messages these are.
- A message is sealed for exactly one recipient (X25519 + ChaCha20-Poly1305, as in `mesh/crypto.py`) and signed by the
 sender inside the seal (Ed25519), like the SMS way. Nothing is plaintext; a changed byte is refused.
- `<id>` = SHA-256 of the sealed bytes (first 16 bytes). Duplicates are recognised by it.

## Sync

When a stick is plugged in (the node checks every 5 s, Windows `GetDriveTypeW == 2`, Linux `/media/$USER`,
`/run/media/$USER`, `/media`) or when the owner taps the button:

1. Cards: read the cards on the stick (a node met only by stick can be written to next time), leave the own card.
2. Done markers: messages marked delivered are dropped from the own bag and from the stick.
3. Import: open every file in the own folder, put it into the chat («received via USB stick»), delete the file,
 leave a done marker. Already seen: deleted, not shown again. Not openable: left lying.
4. Carry: files for other nodes are copied into the own bag (`data_dir/stick-bag`): store and forward like a relay.
5. Write: everything in the bag (own outgoing and carried) goes onto the stick unless it is there or delivered.

The way is off until the owner switches it on (app button or `POST /api/stick {on: true}`): a node never writes onto
a stick nobody asked it to use.

Bag limits: 500 files, 50 MB, 14 days (oldest go first). Message size at most 64 kB, text at most 2000 characters.

## Interface (127.0.0.1, token)

| Call | What |
|---|---|
| `GET /api/stick` | `{on, present, sticks, waiting, line}`; `line` is the plain status, e.g. «No USB stick plugged in» |
| `POST /api/stick {on}` | switch the way on or off (on: syncs at once when a stick is in) |
| `POST /api/stick/sync` | sync now |
| `POST /api/stick/send {to, text}` | `to` = node id (from offers or cards) or X25519 key; queued in the bag, written at once when a stick is in |

The app (`byte-app/ui/connect.js`) shows a round «USB stick» button on the Connect page with the node's `line`.

## Limits

- A done marker is not signed: whoever writes on the stick can make carriers drop a message (not the recipient: it
 still opens it when the file is there). Accepted for now.
- The sender does not learn that its message arrived unless it plugs in a stick that carries the done marker.

## Evidence

- `tests/test_sneakernet.py`: 7 tests (off by default, A to B over a folder, wrong recipient and tampering refused, duplicate ignored,
 carry over a third node and a second stick, answer by node id from the card, switch and no stick, app interface).
- 2026-12-11 on the PC: two real node processes (own data folders, ports 19641/19642, no links, nearby and hotspot
 off), A to B and B to A through a folder as the stick, duplicate ignored, 0 links. A real USB stick: not tested yet.

## BYTE files: one message or payment as one file ✅

Code: `mesh/offline.py`, tests: `tests/test_offline.py`; app: byte-app `ui/offline.js`, `tools/offline_test.js`.

The folder sync above moves many messages between nodes that both use the stick way. A **BYTE file** is simpler for a
person: one sealed message or one payment in one `.byte` file that travels however it likes (USB stick, memory card, a
shared folder, sound). The app offers «Save to a file» in the chat of a contact and on Send BYTE, and «Open a BYTE file»
under Settings › Ways to connect.

```
b"BYTE1" | version 1 | kind (1 message, 2 payment) | tag (8 bytes of the recipient's X25519 key, as the folders above) | sealed
sealed = crypto.seal(recipient X25519, sender id 32 | Ed25519 signature 64 | body JSON, purpose "BYTE-file-1")
```

- The same primitives as the stick folders and the SMS way; nothing is plaintext, a changed byte is refused, the
  signature covers the recipient key, the kind and the body. The body carries the sender's signed address card, so the
  recipient can answer by file without ever having met the sender over a network.
- A payment is the ledger's own signed receipt (`Ledger.pay`), its purse history and a certificate when the payer had
  one online. The recipient takes it exactly like a payment over a link (`Node._accept_payment`): with a chip or a
  certificate it is secure, otherwise an **offline payment** that the existing online check makes secure later
  (`check_waiting`, `pay_status`/`pay_ok`). No rule is new.
- The same file twice is a no-op (`offline.json` keeps the ids). A file for another device is kept in
  `data_dir/offline-carry` (200 files, 20 MB, 14 days) and handed on over the normal send path (request kind
  `offline_file`) once a device with that tag is in reach.

| Call (owner only) | What |
|---|---|
| `POST /api/offline/pack {kind: "message", to, text}` | `to` = node id or @name known on this device → `{data: base64, bytes, name, id, kind, to, to_id}` |
| `POST /api/offline/pack {kind: "payment", to, amount, note?, gift?}` | `amount` in units (number or digits); the money leaves the balance now, booked as an offline payment |
| `POST /api/offline/unpack {data}` | `{kind, id, from, from_id, result: {state: added / secure / offline / duplicate / carried, …}, line}`; errors 400 with a plain reason |

Android: the WebView shell has no downloads and no file picker yet, so the app hands the file to the system share menu as
text (`byte-file:<base64>`) and opens it by pasting that text («Paste instead»). A shell change for real files is open.

Evidence: `tests/test_offline.py` 6 tests (message and payment without a link, offline then secure by the existing
check, duplicate, tampered and foreign refused, carry and forward over a third node, owner only and the HTTP interface);
lab 2027-01-01 with real nodes from source and the headless app, 22 of 22 checks (see `docs/STATUS.md`).
