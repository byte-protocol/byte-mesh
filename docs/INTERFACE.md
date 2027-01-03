# App interface of the mesh node (for the platform apps)

**Two lists since 0.92:** the calls a foreign app may rely on are the **core API v1** in [`CORE-API.md`](CORE-API.md)
(frozen, changed only with a version step; a token and bounded rights per app, pairing without the owner's token, event
stream, own receipts, messages of an own kind). Everything else below is the **service API** of the reference app and may
change any day.

The node listens only on `127.0.0.1:8480`. Every request except `GET /` needs either the header `X-Byte-Token` (the node's
own page in a browser; compared in constant time) or a signed request (the Android apps, since the audit fix of 11.12.2026,
`mesh/appauth.py`): `X-Byte-Nonce: <unix seconds>.<32 hex>` and `X-Byte-Auth: HMAC-SHA256(token, "BYTE-app-req\n" + method + "\n" + path with query + "\n" + nonce + "\n" +
sha256(body) hex)`. A signed request counts once and only within 300 s; its reply carries
`X-Byte-Proof: HMAC-SHA256(token, "BYTE-node-resp\n" + nonce + "\n" + status + "\n" + sha256(body) hex)`.
Reason: on Android any app can listen on 127.0.0.1:8480 while the node is not running. The apps (`NodeAuth.java` in byte-app
and byte-mesh/android) therefore never send the token itself and drop every reply without a valid proof: an impostor learns
nothing and cannot order SMS, updates or data. Tests: `tests/test_appauth.py` (7).
Wording in interfaces: "Send"/"Receive", never "Pay". Errors are returned as `{error: text}` (HTTP 400/403/404).

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ working: every call in this table is served by the node and used by the apps on real devices.

Internet exit (the node that serves `{type: "web"}` for others, `mesh/internet_exit.py`): since the audit of 11.12.2026 it
fetches only `http`/`https` on public addresses. `file:`, `ftp:`, `data:`, loopback, private (10/8, 172.16/12,
192.168/16), CGNAT (100.64/10), link-local (169.254/16, cloud metadata) and multicast are refused for the page, for
every image/stylesheet inside it and for every redirect; the socket goes to the checked IP (no DNS rebinding); gzip is
decompressed only up to the page limit; at most 32 prepared pages are cached. A BYTE page folder cannot be left (also
not into a sibling folder). Tests: `tests/test_internet_exit.py` (local servers only). Route search
(`POST /api/routes`) skips relays with a negative, non-integer or between free and 1:1 price and returns at most 200 routes per destination
(`tests/test_route_guard.py`).

| Call | Data | Reply |
|---|---|---|
| `GET /api/status` | - | name, id, account, chip note, online, network_id, balance, total_supply, receipts, waiting, price (rate, units per byte: 0 free, 1 BYTE per byte = 1:1), `wage` (whole percent), `wage_bp` (basis points, 0.182: 10005 = 100.05 %), `relay_free`, `exit` (`active` always a bool, `markup`, `markup_bp` (0.182), `free`, `price` = rate always an int, `direct_only`), `internet_transport` (bool), `internet` (`up`, `via`: `wifi`\|`cable`\|`mobile`\|null; this device's normal internet, display only), `gateway` (`reachable`, `name`, `via`: way of the first hop, e.g. `wifi`, `cable`, `bluetooth`, `internet`, or null; a foreign exit reachable over BYTE ways; `usable`: a route the privacy slider allows right now, `note`: the node's reason when it is not, e.g. «Only 1 relay matches your filter, 3 needed …»), `services` (`name`, `title`, `folder`, `price`), `settings`, `links` (`name`, `kind`, `way`: what the link really runs over, `hotspot` (one side opened it) \| `wifi` \| `lan` \| `bluetooth` \| …, `kbit`, `rtt_ms`, `bytes`, `since`), `counters`, `receivables`, `payables`, `events` (`time`, `type`, `text`, ...), `targets` (`exits`, `pages`, `recipients` as a selection list), `kinds`, `profiles`, `mesh` (node names), `net` (`nodes`, `relays`, `exits`: how many devices, relays passing data on and internet exits the node knows right now, this device included; the Home «Devices» sheet since app 0.106, never a name), `free_on`, `command`, `chat`, `held`, `p2p` (internet way between own devices: `on`, `port`, `group`, `endpoints`, `meet`, `meet_ok`, `peers` with `eps`/`linked`, `stats`, `error`; [`INTERNET-P2P.md`](INTERNET-P2P.md)), `crawler` (`on`, `known`, `indexed`, `last`, `totals`; [`SEARCH.md`](SEARCH.md) §12), `host` (`rate`, `sites`, and since 0.182 `wage_bp`, `wage`, `free`: what visitors pay per byte of the own sites), `clock` (task 909d: `drift_s` = median of this clock against the neighbours' heartbeat times over the open links, seconds, positive = this clock runs behind; `n` links measured; `warn` past 60 s; the app shows «Check this device's clock»; a display, no rule) |
| `GET /api/live` | - | BYTE Live (`docs/LIVE.md`): `mine` (own channels: name, kind, title, who, wage, rate, on, seq, last, viewers, demand_kbit, pulls, bytes_served, earned, address), `watching` (state, note, last, samples, frame_b64, fps, cost, bytes, kbit, rtt_ms, route, relays, slow), `available` (live channels of the topology with owner, rate, who), `slow_kbit` |
| `POST /api/live/channel` | `{channel, on?, kind?: sensor\|video, title?, who?: anyone\|contacts, wage?: 0-500, remove?}` | the channel as in `mine`; switching on puts it into the signed offer |
| `POST /api/live/publish` | `{channel, data?: any JSON ≤ 4 kB, blob?: base64 JPEG ≤ 512 kB}` | `{ok, seq, viewers, demand_kbit}` (only for a switched-on channel of this node) |
| `POST /api/live/watch` | `{node, channel, on, forget?}` | the subscription as in `watching`; the node's pull loop fetches over the privacy route and pays per byte |
| onion request `{kind: "live", channels: {name: since, …}, kbit?}` | between nodes, not an app call | head `{channels: [{channel, kind, seq, samples, frame_seq, frame_len, rate, viewers} or {channel, error}]}`, content = the frames one after the other; single form `{kind: "live", channel, since}` stays |
| `POST /api/live/pull` | `{node, channel, since}` | the subscription with the samples newer than `since` (a script reads a watched channel without the app) |
| `POST /api/search/crawl` | - | runs the crawler now (only on a node that runs a search since 0.56, else `{on: false}`): `{sites, read, unchanged, pages, bytes, cost, errors, skipped, services, ms}` |
| `POST /api/search/query` | `{q, kind?, n?, offset?, engine?, relays?}` | a search at the selected search over BYTE, paid: hits + `{engine, bytes, cost, route, ms}`; `fallback` + `note` (+ `privacy`) when not reachable; web search: `web_url` ([`SEARCH-SERVICE.md`](SEARCH-SERVICE.md)) |
| `GET/POST /api/search/engines` | `{add}` \| `{remove}` \| `{select}` \| `{reset}` | the searches of this browser: `{list, selected, choices, own}` |
| `POST /api/search/submit` | `{site, engine?, quote?}` | submit an own site: 1 BYTE per byte, read at once (`{accepted, pages, text, payment}`); `quote` = `{size, price, balance, engine}` |
| `GET/POST /api/search/service` | `{on, title?}` | run a search on this device: `{on, title, handle, stats, submissions, crawler}` |
| `GET /api/explorer`, `POST /api/explorer` | `{q, limit}` (POST) | Explorer view of the own ledger: `me`, `net`, `network`, `tx` / `tx_mine` (receipts with kind, direction, status, first-heard time, fee 0), `events`, `accounts`, `found` for a search; see [`EXPLORER.md`](EXPLORER.md) |
| `POST /api/site/quote` | `{id, relays?}` | `{id, own, size, hosts: [{node, name, rate}], node, host, price_per_byte, cost (BYTE, the whole site), route, relays, note, privacy?}`: what a visit of another device's site costs before it is loaded (the app's question «About N BYTE for this site · Load»; `own` = hosted here, nothing to pay; no `node` = nobody in reach hosts it, `note` says so; task 37d2, 0.193) |
| `POST /api/site/file` | `{id, path, node?, relays?}` | `{head: {path, files, title}, data (base64), stat: {bytes, cost (BYTE), route, duration_ms, price_per_byte, cached?, own?}}`: one file of another device's site over the paid way (request kind `site`: the host earns its visitor price per byte, relays their wage); `cached` = read from the visit cache (10 min), cost 0; `own` = a copy on this device, cost 0; 400 `{error, privacy?}` when no host is in reach or the balance does not cover the page (task 37d2, 0.193) |
| `POST /api/browser` | `{target: {type: "web", node?, max_response?} \| {type: "page", node, service}, address, form: "size"\|"reader_mode"\|"full"\|"auto"\|"source"\|"hits", hops?}` | `{head: {sizes, original_bytes, url, shrunk?}, html, stat: {route, bytes, cost, duration_ms, shares, choice, form}}`; `source` = the page without scripts, styles and pictures; `hits` = a search engine's result list as JSON (0.74, the gateway reads the page); a `full` page bigger than `max_response` comes first as the same page without pictures (`stat.form` still `full`, `stat.pictures: false`, `shrunk: true`; layout and text intact), and only if even that is too big as reader mode with `shrunk: true` (22.12.2026, task gp7-browse); `stat.max_response` = the limit used: when the balance cannot cover the app's limit (the promise covers the largest allowed reply) the node retries once with 400 kB instead of «Balance is not enough» |
| `POST /api/pay` | `{to: node, amount, gift, hops?}` | `{head: {accepted, ...}, stat: {route, signature_ms, duration_ms, cost, choice}}` |
| `POST /api/chat` | `{to: node, text, mid?}` | `{state: "delivered" \| "stored at X" \| "outbox" \| "failed", mid, note?}`; the same `mid` twice = one message (0.22) |
| `GET /api/chat` | | `{chat: [{mid, direction, peer, peer_id, text, state, read?, note?}]}` the last 500, kept in `chat.json` over a restart (0.22) |
| `POST /api/chat/read` | `{peer}` | `{read: n}`: messages of this contact count as read, the sender gets a «read» note (0.22) |
| `GET /api/call` · `/call/peers` · `/call/history` | - | voice call state `{call, last, codecs, opus}` · callable devices · last 20 calls; fields in `CALLS.md` |
| `POST /api/call/start` · `/accept` · `/decline` · `/hangup` · `/mute` · `/audio` | `{to, name?}` · `{}` · `{}` · `{}` · `{on}` · `{mic: base64 PCM}` | call state; `/audio` answers `{play: base64 PCM}` (16 kHz mono 16 bit); see `CALLS.md`. `start` only to contacts (error «Only contacts can be called …»), the callee's node drops invitations of non-contacts |
| `GET /api/contacts` | - | `{id, profile, contacts[], incoming[], outgoing[], blocked[], declined[], fee, balance, phone_way, contacts_only}` (no `near`/`visible` since 0.44: no list of people nearby, decision of 15.12.; `outgoing[].send` = `{state: underway\|delivered\|failed, note, privacy?, tries}`; `declined[].by` = `me`/`them`; `incoming[].fee` = `{amount, state: secure\|offline}`); a contact: `{id, name, pic, state, own, online, ways[] (`hotspot`, `wifi`, `bluetooth`, … or `mesh` over relays), phone, since, code, route[]}`; `route` = hop by hop `{id, name, way}` from this device; see `CONTACTS.md` |
| `POST /api/contacts/request` | `{id}` (a device found by @name) or `{text}` (QR text `byte-contact:1:…`, short code, `@name`), `pay` = the confirmed price | friend request; without an invitation it costs the receiver's price: no or too small `pay` -> error «costs N BYTE»; returns `/api/contacts` with `request {id, state: accepted\|delivered\|underway\|failed, note, privacy?}` (the real state, never «sent» before it arrived, 0.44) |
| `POST /api/contacts/price` | `{id}` or `{text}` (`@name`) | `{id, fee, name, balance}`: what a request to it costs (0 for a contact, an own device, or one that asked me) |
| `POST /api/contacts/retry` | `{id, relays?}` | «Try now» / «Send with X relays» on my waiting request (X from `send.privacy.possible`); returns `/api/contacts` with `request` (0.44) |
| `POST /api/contacts/visible` | - | gone since 0.44 (no list of people nearby): answers with an error |
| `POST /api/contacts/invite` | `{qr: true\|false}` or `{link: true}` | `{qr, text}` (QR text, 10 min, single use), `{qr, code}` (`ABCD-EFGH`) or `{link, text: "byte://add/<id>/<secret>"}` (invitation, 7 days, single use, no address, no name; 0.22) |
| `POST /api/contacts/accept` · `/decline` · `/block` · `/unblock` · `/remove` | `{id}` | `/decline` keeps the sender as `declined` (its next requests are dropped, the fee stays) and also withdraws an own request; `/unblock` = «Allow again» (blocked or declined); returns `/api/contacts` |
| `GET /api/profile` · `POST /api/profile` | - · `{name?, pic?, fee?}` (pic: `data:image/…`, max 64 kB; fee = my friend-request price in units, 0 = free, no upper limit, number or digits as text) | own name and picture shown to contacts, own price for a stranger's friend request (default 10 MB, docs/CONTACTS.md) |
| `GET /api/bluetooth` | - | classic Bluetooth way (`mesh/bt_rfcomm.py`): `{running, address, channel, line, line_state, links, known[{address, name, linked, src, ok_ago}]}`; see `NEARBY.md` |
| `POST /api/bluetooth/peer` | `{address, name?}` | add a BYTE device by its Bluetooth address (first meeting without any other way); returns `/api/bluetooth` |
| `POST /api/settings` | `{profile}`, `{free}`, `{wage_bp}` (basis points, 0 to 20000 = 200 %, 0.182) or `{wage}` (whole percent) or `{markup}` (percent on 1:1), `{relay_way_wage_bp: {way: bp\|null}}` (or `relay_way_wage` in percent), `{relay_free}`, `{exit: {markup_bp (0 to 10000 = 100 % on top) or markup, free, active, direct_only}}`, `{host: {wage_bp (0 to 20000 = 200 %, 10000 = 1:1) or wage or markup, free}}` (what visitors pay per byte of the own sites, 0.182) (an old `price` counts as `markup`, [`PRICING.md`](PRICING.md)), `{internet_transport: bool}`, `{send\|browse: {toggles: {internet, satellite, cellular, bluetooth, wifi, radio, cable, nearby}}}` | new status |
| `POST /api/exit` | `{on: bool, markup_bp?: int (0.182, basis points), markup?: int, free?: bool}` (standard: free; a markup alone means 1:1 + markup; an old `price` > 0 counts as `markup`) | new status (`exit.active`, `exit.price`): «Share my internet» |
| `GET /api/wifi/scan` | - | `{networks: [{ssid, signal (0-100 %), secure, byte, connected}]}` (connected first, then BYTE, then signal); `error` when the scan failed; see `HOTSPOT.md` |
| `POST /api/wifi/join` | `{ssid, passphrase?}` (none = open network; a BYTE name without one uses the offered or computed password) | `{ok, error?}`; only on the user's tap |
| `POST /api/routes` | `{area: "browse"\|"send", target, bytes}` | `{chosen, list, fair, profile, allowed, note}`: all routes with `rate`, `price_per_byte` (BYTE per byte, 1.0 = 1:1), `cost` (BYTE), `bottleneck_kbit`, `duration_ms`, `separate`; the chosen route |
| `GET /api/nearby` | - | surroundings scan: `on`, `scanning`, `background`, `target`, `next_scan`, `ways` (`id`, `title`, `allowed`, `present`, `state`, `planned`), `nodes` (`key`, `id`, `name`, `connected`, `way`, `signal`, `bars`, `ways`, `rtt_ms`, `kbit`, `since`, `cost`, `pinned`), `links`, `empty`, `bootstrap`, `mobile` (`limit_mb`, `used_mb`, `month`, `paused`, `until`); see `NEARBY.md` |
| `POST /api/nearby/on` · `/scan` · `/ways` · `/background` · `/link` · `/report` | `{on}` · `{}` · `{allowed: [...], limit_mb?}` · `{on}` · `{key, on}` · `{way, present, state, found: [...]}` | new nearby state |
| `GET /api/info` | - | `{id, account, name, genesis}` |
| `GET /api/address` | - | my three-word address: `en`, `check` (check characters), `idx`, `qr` (text for the QR code), `share` (text to pass on) |
| `GET /api/address_book` | - | `contacts` (stored locally), `nearby` (direct neighbors with address), `known` (cards in the directory) |
| `POST /api/resolve` | `{text}`: three words or `BYTE1:` code | `{status: unambiguous\|mix_up\|unknown, cards: [{id, en, check, contact}], warning}`; forged code = error 400 |
| `POST /api/suggestions` | `{text}`: typed so far | autocomplete `[{word}]` for the last word |
| `POST /api/contact` | `{id, name}` or `{qr, name}` | save the contact locally (name is free; required only for contacts); returns `address_book` |
| `POST /api/contact_delete` | `{id}` | remove the contact; returns `address_book` |
| `GET /api/map` | - | `{nodes, devices, regions, cells}` (cells only while this node shares its region) |
| `POST /api/map/share` | `{cell: [lat, lon] \| null}` | opt in/out of the rough region map |
| `GET /api/measurements` | - | list of timing measurements |
| `POST /api/demo` | demo command for the app UI: `page`, `target`, `url`, `to`, `route`, `amount`, `gift`, `action` (`check`, `reader_mode`, `full`, `send`, `chat`), `text`, `scroll` | `{ok: true}` |
| `POST /api/genesis` | genesis document | `{ok, balance}` |

**Internet as a transport**: `false` = no route over an edge of kind `internet` (`route_selection.allowed_kinds` removes it for
every profile and both areas, also two hops away), no BYTE link over the internet (a link counts as internet when its
kind is `internet` - seeds, tunnels, mobile data - or the other end has a public address; checked in `Node._new_link`
for every path, `_connect` does not dial such fixed addresses, the seed driver touches nothing), open internet links
close at the switch, `update_url` is not fetched (updates still come from BYTE neighbours). The own internet exit is
never the owner's own way out (`routes_for` leaves the own node out of the exits), so the browser goes out only through a
foreign gateway reachable over BYTE ways (`gateway`). Sharing the own internet (`POST /api/exit`) is a switch of its
own and works also with the setting off. Tests: `tests/test_internet_transport.py`.

Event types: `relayed`, `earned`, `paid`, `sent`, `received`, `gift_in`, `gift_out`, `chat`, `browser`, `target`, `connected`,
`disconnected`, `reconcile`, `invoice_out`, `stored`, `error`, `settings`, `rejected`, `refused`, `listen`, `address`, `contact`.
Chat entries: `{seq, time, direction: "in"|"out", peer, peer_id, text, state, route}`.

One profile for the user (`cheapest`, `fast`, `offline`); sending and chat always take the cheapest allowed route in the
background, browsing takes the profile. Toggles per area only under "Advanced". Addressing is never done by typing an
ID: targets and recipients come as a list from `targets` or from words/code via `resolve` (see `ADDRESS.md`).

## Internet exit: TLS roots, gateway choice, credit (12.12.2026)

- `target.node` on `type: "web"` names the gateway the user picked in the app; only that exit is a destination. Without it
 every foreign exit is a candidate and the profile (cheapest/fast) decides.
- https pages: the exit verifies certificates against the system roots **plus** the shipped Mozilla bundle
 `mesh/cacert.pem` (certifi, 143 roots; `internet_exit.ssl_context`). The Python inside the Android app has no system
 store: before, every https page through a phone as gateway failed with `CERTIFICATE_VERIFY_FAILED`. The check is never
 switched off (`tests/test_internet_exit.py` TlsRoots).
- Upstream follows what is paid for (0.130, security audit 6373 E7, task 3812): the exit pulls at most
 `8 × max_reply` from the internet for one page request (at least 4 MB so the page itself always fits, never more than
 32 MB, also when the asker names no limit; `node.exit_upstream_budget`, `internet_exit.Fetcher(budget=…)`). Pictures
 and style sheets beyond the budget are left out, the page comes without them. Until 0.129 a 64 kB promise could make
 the exit fetch 30 pictures × 2 MB and 12 sheets × 400 kB (~70 MB) while only the reply was paid. The upstream bytes
 count in the asking link's fair share (`docs/FAIRSHARE.md`), and one link gets at most 64 destination requests worked
 on at once (`DEST_PER_LINK_MAX`; the 65th is answered with an error «busy», never dropped in silence; a relay link that
 carries many users' requests stays far below). Tests: `tests/test_security_3812_node.py` ExitBudget, ExitAccounting.
- No credit: the requester promises `rate × (request + max_response)` from its own balance before a
 page is fetched, and every relay advances the next hop's share from its own balance. Too little on either device gives a
 clear error: «Balance is not enough for this request (no credit): up to N BYTE promised for B B over H hops, X BYTE here»
 or «<relay>: own balance does not cover the relaying (this relay holds X BYTE, N BYTE needed to pay the next hop forward;
 the asker's balance is not the issue)» (the numbers since 0.134, task 383a). `node.browse` retries once with the 400 kB
 limit on both errors; if the relay still cannot front it, the browser gets «Relay <name> cannot pay this page forward from
 its own balance (...): your balance is not the issue», and the app shows «A relay cannot pay this page forward» (never
 «Not enough BYTE» for the surfer: 27.12.2026 the Phone A phone with 29.9 EB read the 12-BYTE dial-in relay's error as its
 own). The app asks pages with `max_response` 1 000 000, so a device needs about 1 000 000 × (relays + 1) × rate BYTE to
 load one page, and EVERY relay on the way needs rate × (request + 1 000 000) of its own.

