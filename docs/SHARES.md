# BYTE Shares: own content in the network

A **Share** is something you put into the BYTE network yourself: a song, a video, pictures, documents, a whole folder.
Others **listen or watch** (streaming), **save/download** it and **Forward** it. The words are kept in one place each
(`NAMES` in `netz/shares.py` / `mesh/shares.py`, `SHW` in the app's `ui/shares.js`); working name was «Drops».

*Status levels as in the [README](../README.md#status-levels).*

**Since app 0.7 (2026-12-11): Hosting.** The app no longer offers a general file upload. Its Hosting tab puts ONE web site
(with `index.html`) into the network as a public Share (topics `site`, `site:<name>`) and points a BYTE name to it (entry
kind `content`); the card's kind is `page`, so ByteSearch (`/api/find`) finds it like any page. The node needs no change
for this; the old upload API stays (older Shares keep working). Details: byte-app `docs/HOSTING.md`.

| Feature | Level | Evidence |
|---|---|---|
| Pieces of 256 KiB named by SHA-256, signed manifest, Share id = hash of the signed part | ✅ working | `tests/test_shares.py` (tamper, range, dedupe) |
| Visibility public / contacts / private link (sealed with ChaCha20-Poly1305, key only in the link) | ✅ working | test: ciphertext, title and names unreadable without the key |
| Distribution over the neighbours (any link: Wi-Fi, Bluetooth PAN, cable), relay cache, seeding by everyone who saved | ✅ working | test: phone C → the laptop → PC, relay holds the pieces afterwards |
| Streaming (range reads fetch only the needed pieces; node HTTP with `Range`) | ✅ working | test `2b`, UI test: audio plays while it arrives |
| Resume of interrupted transfers (pieces stay on disk, `resume` at start) | ✅ working | test `3` |
| Offline hand-over as one file (`.byteshare` bundle: export/import) | ✅ working | test `bundle` |
| Forward to contacts (chat message with the link), inbox; the recipient gets only the card and downloads when it taps Download (since 12.12.2026 nothing is fetched automatically, files are never pushed: [FILES.md](FILES.md)) | ✅ working | test `4` |
| Same signed card as a web page (BYTE Search `search_select.make_card`), feed of cards | ✅ working | test: `card_valid` of BYTE Search accepts it |
| Creator credit through BYTE Search | 🔧 in development | `simulate_credit` uses the simulation ledger; payment rules of BYTE Search apply (text only), no real coins |
| Report: hidden locally at once, hidden for all after 3 different reporters | ✅ working | tests `reports_hide`, `7` |
| Bluetooth/Wi-Fi Direct hand-over without any node (phone to phone) | 💡 planned | needs the radio code of the apps; the bundle file is the manual way |

## How it works

- **Content addressing.** Every file is cut into pieces (`CHUNK` = 256 KiB). Each piece is stored under its SHA-256. The manifest
 lists the piece hashes per file, the owner signs it, the **id of the Share is the SHA-256 of the signed part**. Every piece
 that arrives is checked against its name, so no relay can change content.
- **Sealing.** `contacts` and `private`: each piece is encrypted with a random 32-byte key (nonce = file no. + piece no.), the title,
 text and file names are sealed too. The key only travels in the link `byte-share:<id>#<key>`. Relays and seeders see ciphertext.
 `public`: plain pieces, plain title, announced in the feed (only to neighbours of the same network since 0.134, `sh_karten`
 in `node.NET_BOUND`; a node whose data dir changes its network drops the feed cards it held, `Store.drop_feed`, task 383a).
- **Network.** Requests go to the neighbours with a time to live (3); answers come back the same way. Messages: `sh_karten` (cards),
 `sh_frage`/`sh_antwort` (manifest), `sh_stueck_frage`/`sh_stueck` (piece), `sh_melden` (report). The relays keep what passes
 (cache, `shares_cache_mb`, default 256 MB, never touches own or saved Shares).
- **Card.** A public Share publishes the signed card of BYTE Search (`search_select.make_card`: title, description, language, topics,
 size, hash, fingerprint, 32×32 icon of at most 1 KB) with `url = https://<id[:20]>.share.byte/<id>` and the real size.
 `search_select.card_valid` accepts it unchanged, so BYTE Search finds Shares with the same code as pages.
- **Player.** The node serves `GET /api/shares/<id>/file/<n>` with `Range` (token as header or `?token=`; HTML/SVG are sent as plain text,
 `Content-Security-Policy: sandbox`). The app has an audio/video/image/text player; MP3 plays while it arrives (MediaSource).
- **Rights.** Creating needs the confirmation «own or permitted content» (`rights: true`, a checkbox in the app); every Share has a Report button.

## Node API (`/api/shares...`, token header)

| Call | Data | Reply |
|---|---|---|
| `GET /api/shares` | - | `mine`, `saved`, `feed` (views), `inbox` (forwarded to me), `names`, `notice` |
| `GET /api/shares/<id>` | - | view: `title`, `text`, `icon`, `vis`, `files [{i,name,mime,kind,size}]`, `have`/`total`, `complete`, `link`, `state` (`own`/`saved`/`feed`) |
| `POST /api/shares/create` | `{paths, title, text, vis, icon?, rights}` (paths on the node's device, folders allowed) | view |
| `POST /api/shares/upload/begin` → `/file` → `/part` (≤ 1 MB base64) → `/finish` | for the app (the content comes from the app's file picker) | view |
| `POST /api/shares/resolve` | `{link}` or `{id}` | view (manifest fetched from the neighbours) |
| `POST /api/shares/save` / `unsave` / `delete` | `{id}` or `{link}` | view / ok |
| `POST /api/shares/read` | `{id, file, start, end}` | `{data: base64}` (fetches the missing pieces first) |
| `POST /api/shares/forward` | `{id, to: [node ids]}` | `{sent: {node: state}}` |
| `POST /api/shares/report` | `{id, reason}` | `{reports}` |
| `POST /api/shares/export` / `import` | `{id, path}` / `{path, key?}` | bundle file |

## Price to view (prototype, test coins only)

Concept: byte `docs/SEARCH.md` section 11. In the code:

- `Builder(store, "paid", price=units, pay_to=account)`: pieces sealed with one random key like a private Share, but **title, text, file list and icon stay plain** in the signed manifest together with `price` and `pay_to` (the publisher profile's account). The card carries the signed topic `price:<units>` (`card_price(card)`).
- Prices: integer ledger units, `UNITS_PER_BYTE = 100` (= `mesh/units.py`, since 0.36), `PRICE_STEPS = (0, 100, 500, 1000)` = Free / 1 / 5 / 10 BYTE,
 `MIN_PRICE` 1.00 BYTE (the smallest receipt), `MAX_PRICE` 1000 BYTE. Price 0 = ordinary public Share. Until 14.12.2026 the module said 1000 units
 per BYTE while `ledger.pay` took the number as whole BYTE: a «0.10 BYTE» page charged 100 BYTE (W23 in the internal decision log); the
 steps 0.10 / 0.50 were dropped because a receipt is at least 1.00 BYTE.
- `Store.read` refuses sealed content without a key («locked»); `view` has `price` and `locked`; `link` and `forward` of a paid Share never contain the key.
- Messages: `sh_kauf_frage` (`phase: ping|buy`, flooded like piece requests); only the owner node answers with `unlock` + `usig` (signed). `buy` carries the receipt (reference `unlock:<id>`), `buyer_x` (the buyer's X25519 key) and a signature of the paying account over `{id, buyer_x, receipt}`.
- Publisher `_grant` checks: signature of the request, `to == pay_to == own account`, reference, amount >= price, ledger `accept` (signature, network, coverage; offline rule as everywhere), records `buyers[account]`; then `crypto.seal(buyer_x, key)`. A profile that already bought gets the key again without a new charge.
- Buyer `unlock(id)`: ping first (nothing paid when the publisher is unreachable), `ledger.pay`, store the receipt as `purchase` before asking, verify the owner's signature on the answer, open the envelope, check the key against the first piece, store it. Retry reuses `purchase`. A lock serialises purchases (no double click double payment).
- API: `POST /api/shares/create` and `upload/begin` take `price` (units, 1 BYTE = 100, at least 100); `POST /api/shares/unlock {id}` -> view.
- Tests (`python -m unittest tests.test_price`, 10): public card with signed price tag, tampered tag refused, republisher stores/serves but cannot read, pay + unlock + balances, no double payment (also after a lost answer), eight kinds of wrong receipt refused (too cheap, other content, no reference, wrong recipient, other network, changed amount, foreign signature, uncovered) plus a request signed by a stranger, a stranger's answer not accepted, unreachable publisher costs nothing, folder = one package, price checks, no key in forwards.
- Not done: key copy for the publisher's own devices (needs own-devices sync of the item key), publisher reputation, refund.

## Limits and open points

- Requests are flooded with a time to live (3 hops), fine for a neighbourhood; real Kademlia-style placement is the next step, as for addresses.
- The app's player loads piece by piece through the shell; the real Rust shell forwards only JSON (20 MB cap), so a streaming route in the
 shell is a later improvement (the node itself already streams with `Range`).
- The English checkout (`mesh/`) takes the node hunks from `docs/shares_node_en_patch.py` (shares.py itself runs unchanged on both trees).
