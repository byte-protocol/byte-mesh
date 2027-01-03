# Transfer layer: everything bigger than one packet loads in pieces

decision of 15.12.2026: «Load in pieces with a checksum per piece, resume after a break instead of from zero, several
sources in turn, total signature at the end» – for every way that loads or sends a file over BYTE, not a fix for updates only.
Code: `mesh/transfer.py`. Tests: `tests/test_transfer.py`.

## The rules

| Rule | How |
| --- | --- |
| Pieces with a checksum | The source sends each piece with its SHA-256 (`h` / `piece_sha`); the receiver checks length and checksum before it writes. A damaged piece is asked again, never written. |
| Resume, not from zero | Pieces land in `<file>.part`, the list of pieces that passed their check in `<file>.part.json`. A broken link, a source that goes away, an app restart: the next attempt asks only for the missing pieces. |
| Several sources take turns | `Sources`: the source that delivered last is asked first; one that fails rests 2, 4, 8 … up to 300 s and the next one continues at the same piece. |
| Whole file at the end | The SHA-256 the caller trusts (signed release manifest, signed file card) decides. A file that fails is deleted, never installed or handed on. |

`PieceFile(final, size, sha256, piece)` · `pull(piece_file, sources, keys, fetch)` · `piece_reply(path, index, piece)`.
The layer knows nothing about links, onions or prices: the caller passes `fetch(source, index)`.

## Which ways run over it (15.12.2026, 0.47)

| Way | Over the layer | Sources |
| --- | --- | --- |
| Updates over BYTE (`mesh/node.py` `_peer_update`) | ✓ since 0.47 | every open neighbour link that holds the file (`upd_get`/`upd_part`, piece = `update.PART` 192 KB, `h` = piece SHA-256), and when no neighbour holds it, devices over relays (onion kind `update`, own devices and contacts first, at most 8). An updated phone serves the APK it runs (`update.installed_apk`). |
| Files shared with a contact (`mesh/filegrant.py`) | ✓ since 0.47 (before: own resume code) | the owner (only it may serve a grant) |
| Shares / Publish (`mesh/shares.py`) | own equivalent since 0.x: content-addressed pieces (name = SHA-256), every seeder serves, resume from the piece store | all seeders |
| Chat, payments, friend requests, card messages | one packet each, no pieces needed; they wait in the outbox and are sent again until confirmed| – |
| Pages of hosted sites, ByteSearch, program calls (`site`, `page`, `app`) | one request per file/answer; open: a large site file (picture, download) should load in pieces over the layer | the host |
| Live channels | samples, each request stands alone | the owner|

## Why (phone E at 0.44, 15.12.2026)

the maintainer's phone D phone E hung at 0.44 while 0.46 was in the network. The update over BYTE asked one neighbour after the
other and started at byte 0 again on every break; behind the hotspot of the phone D (hub, `docs/HUB.md`) the direct
links to the PC and the phone A were closed again and again (fellow hub clients talk through the hub), so a 22 MB APK never
finished (state on the phone: `[Errno 9] Bad file descriptor` = a piece asked over a link that had just been closed). The
hub itself (0.42) did not hold the file, and an update did not travel over relays. Since 0.47: pieces are kept, sources take
turns, relays carry pieces when no neighbour has the file, and a neighbour that comes back within 15 minutes gets only the
ledger receipts it has not seen yet (before: the whole list, megabytes, on every reconnect, which kept the old hotspot
phone busy and its links flapping).

Older receivers (before 0.47) start at zero after any break and continue at offset + length: over slow ways (Bluetooth,
sound, radio, call) a 0.50 sender gives them 32 KB pieces (`SLOW_UPD_PART`), a 192 KB send held the Bluetooth link past
its 15 s send limit (phone E 0.44 at the PC: the link died after ~75 KB every 25 s).

Costs: pieces over relays are paid to the relays like every delivery (1:1 plus their wage, `docs/PRICING.md`); the holder
takes nothing. Config `update_over_relays: false` keeps updates on direct links only.
No credit: a 22 MB APK over one relay at 1.01 BYTE per byte costs about 22.3 million BYTE. A balance below one piece
stopped every round in silence and the app showed «Loading» for ever (phone E with 30 102 BYTE, 15.12., task 605f); since
0.62 the update state carries the reason (`error`: the cost and that the file comes free from a directly connected device).
A directly connected device that holds or hands on the file (`_seed_soon`, 0.58+) serves it free.
Route: the Relays setting first; when no chain of that length exists, the shortest route (0.60). The piece is the same
signed public file for everybody, it tells nothing about the user; with the factory setting (3 relays) a small network had
no route at all (phone E at 0.58 behind the hotspot of a 0.57 phone that does not hand files on, 15.12., task f678).

## Slow ways and handing on (15.12.2026, task f678)

the maintainer's phone E (0.54, mobile data) stood for hours at «Loading over BYTE 0%» while the PC held 0.55. Its only link
was Bluetooth to the PC (~13 kB/s). The PC sent each 192 KB piece from the reader thread of that link (longer than 15 s),
read nothing meanwhile and closed the link as silent («no sign of life for 15 s», PC events, every ~25 s);
the share gossip of the Wi-Fi links waited behind the same busy link and those fell every 8 s too (py-spy of the PC node).

| Rule | How |
| --- | --- |
| A piece that leaves is a sign of life | `Link` sends a big frame in pieces of 16 KB (`link.SEND_PIECE`); each piece of a big frame that left sets `last_tx`, the heartbeat looks at `last_life` = newest of bytes in and pieces out. Small frames (pings) never count: the socket buffer takes them also when the other side is gone. A way that is really gone still stops the send (send limit 15 s) and then the link. Since 0.57 (task c14c) a reader busy with a message is not judged at all (`l.busy`). |
| No reader sends a piece | `upd_get` is answered in its own thread (`_upd_get_soon`); a repeated ask for the piece that is leaving right now is not sent twice (the receiver takes that one). Heartbeat answers (`pong` to `hb`) and share gossip (`Link.send_soon`) never wait for a busy link: what waits goes into one queue per link (newest 32, `link.SOON_MAX`) with ONE sender thread. 0.58 started a thread per waiting frame; behind one hung link ~3000 threads piled up in 30 minutes and the PC node stopped answering (15.12.), fixed in 0.59. |
| The receiver waits while the piece arrives | `_upd_fetch_link`: `update_part_wait_s` (20 s) counts from the last bytes of that link, not from the ask. |
| A short rest does not end the round | `pull`: when the only source rests (2, 4, 8, 16 s after a miss), the round waits for it (up to `rest_wait` 30 s) instead of stopping until the next minute. |
| Handed on like a torrent | A neighbour asks for a file of the current release this node does not hold (another platform, or the own version installed without the file): the node loads it once (`_seed_soon`, same pieces and sources, also over relays), checks it against the signed SHA-256 (`UpdateState.keep_for_others`) and serves it from then on; older files of that platform go. So an update walks over every device of a chain, also over a computer between two phones. Config `update_seed: false` = off. |

A 0.54 phone profits as soon as the device that serves it runs this code: the sender no longer drops the link. Tests:
`tests/test_update_slow.py` (slow way with a 2 s silence limit: phone gets the APK, no link lost; laptop between holder and
phone carries the APK; a wrong file is never kept). In 0.58. Counter-test against main 6de43e4: the slow-way case fails (phone at 0 %).
