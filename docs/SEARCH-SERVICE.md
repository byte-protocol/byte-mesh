# ByteSearch as a service in the network (0.56, task 9c78)

decision of 15.12.2026: ByteSearch is no longer built into the app. It is a web site and service in the BYTE network
(bytesearch.byte); in the BYTE browser it is the search selected from the start, like Google in an ordinary browser; more
searches can be added and switched, also ordinary internet searches (DuckDuckGo, Bing; internet over BYTE). 16:52: ByteSearch runs on its own
account «ByteSearch» that buys its name like everybody else (no special right, the name fee is not touched). 16:56: every
search fetches the hit list at the selected search over BYTE and pays its few bytes, visibly. Code `mesh/search_service.py`,
tests `tests/test_search_service.py` 7/7. It is a service over relay + ledger, not part of the core (`docs/LAYERS.md`).

## Why Browse showed the same two links and cost nothing (before 0.56)

The app asked `/api/find` of its own node: the local index of that device. The crawler of the PC node had read one site
(Garden World) once; the index held that page plus the published card of the same site, so every search showed «Garden
World» twice (card + page). Nothing went over the network, nothing was paid. Checked on the PC 15.12.: `/api/find
garden` -> `source: finder`, `indexed: 1`, `shares: 2`, no counter moved.

## How it works now

- **A search is a node** with `search_service: {"on": true, "title", "handle"}` in its config (App: Settings > Advanced >
 Run a search, expert). Its offer carries `search: {title, handle, rate, submit}`; its crawler runs (on all other nodes
 the crawler is off since 0.56: `crawler.on` follows `search_service.on`, cfg `crawler.on` overrides).
- **The browser** keeps `search_engines: {list, selected}` in the node config. Default: ByteSearch (`@bytesearch`).
 `GET /api/search/engines` gives the list, `selected`, `choices` (searches found in the network + DuckDuckGo and Bing;
 Google and Mojeek not since 0.74, see the last section) and the own service state; `POST /api/search/engines {add|remove|select|reset}` (only ids from the lists,
 nothing typed).
- **A search** `POST /api/search/query {q, kind, n, offset, engine?, relays?}`: the device behind the handle (by the name
 record, never by what an offer claims) gets an onion request `kind: search`; route type `search`, the search earns its
 rate for the answer bytes, relays their rate. Answer: the hits + `engine`, `bytes`, `cost` (units, 1 BYTE = 100, since
 0.105/task 909d; before, whole BYTE cut down), `route`, `ms`. The app shows «ByteSearch · 1.2 kB · 24.84 B · 1 relay»
 above the hits; the node logs «Search: search:@bytesearch via …, cost …».
 The own search answers locally for free. Not reachable: `fallback: true`, `note`, the hits this device holds itself,
 marked «showing only what this device knows»; too few relays for the Relays setting: `privacy.possible` -> «Search with
 X relays» once. A web search returns `web_url`; the app opens it through a gateway.
- **The search's answer** shows a read site once (`one_per_site`: the card of a site whose pages are in the list is dropped).
- **Getting found**: wait for the crawler, or submit. `POST /api/search/submit {site, engine?, quote?}`: `quote` gives
 size, price, balance; the submission pays **1 BYTE per byte of the site** (`submit_price`, at least 1 BYTE) as a receipt
 bound to `search_submit:<sid16>:<nonce>`, sent inside the request together with the signed site card. The search checks
 receipt, amount and reference, takes it like a friend request fee (secure or offline payment; an offline fee must be
 covered by the payer's money in the search's list, else «The submission fee is not covered by the payer's balance»,
 0.130, security audit 6373 A6, task 3812), reads the site at once
 (`crawler.read_now`, waits up to 15 s for the host's offer) and answers «read N pages». One submission per receipt; a
 paid submission whose answer got lost is sent again with the same receipt (`search_submits.json`), never paid twice.
- **bytesearch.byte**: the site of the search (`sites/bytesearch/`). Links `byte:submit` and `byte:add-search` are buttons
 of the app (Get found / use this search).

## Honest limits

- The submission fee pays the content bytes; reading also pays onion overhead and every relay per byte, so a small site
 over a relay costs the search more than the fee (unit test: 738 B site, fee 738 BYTE, balance of ByteSearch still 1,075 BYTE lower right after the read). the maintainer's rule
 stays as he said it; adjusting it is his decision.
- A search with a handle only counts when the name record names its device; a search without a name is listed by its
 anonymous device name.
- The real ByteSearch account must run somewhere: a node with its own keys (own profile or own device) that stays online.
 Until it does, every browser shows «ByteSearch is not in reach right now» with the device's own hits.
- A crawler read promises the largest allowed answer (`PAGE_MAX` 512 kB at the host rate, «no credit»): a search needs
 about 525,000 BYTE available before it can read even a 10 kB site, although the read itself costs about its size
 (Garden World: 2,216 B, 2,216 BYTE). A new search cannot earn that with its answers (about 18 BYTE each).

## The running ByteSearch

On the PC runs a second node «ByteSearch» beside the app's node, with its own keys and account (not a profile of the
app): `%APPDATA%\BYTE\servicesytesearch` (config, data, log, own copy of the node code), kept running by the
scheduled task `ByteSearchNode` (at logon and every 5 min, ` (internal test notes)sicherstellen`,
no window). Its own copy of the code follows the app's `mesh-code` (a node running out of `mesh-code` would hold the
folder and break the app's update). Locked like every node on the PC: `hotspot.json` with `lock`, no nearby scan, no
Bluetooth, no welcome page, no internet way, no gateway, nothing listening outside 127.0.0.1.
- It earned its first BYTE with a search of the PC (17.25 BYTE) and bought `@bytesearch` the normal way (1 BYTE fee to
 the relay pot, confirmed). Garden World was submitted by its owner (10,385 BYTE). To pass the read promise above, the
 Genesis account gave it BYTE as a contact (friend request, then a gift).
- The PC's app node does not relay (its Relay is off in that profile), so other devices reach ByteSearch only over a
 link of their own: the node dials the laptop (the PC's hotspot) and the phone A (USB) directly, plus the Wi-Fi addresses the
 app node dials. Checked 15.12.: the laptop «the laptop → ByteSearch, 18.78 BYTE», phone A app «ByteSearch ·
 1.8 kB · 18.78 BYTE · direct link», hits Garden World.

## Web searches through a gateway (0.68, task b17c)

Before 0.68 a web engine (Google, DuckDuckGo, Bing, Mojeek) in the search list only opened the engine's result page
through a gateway as a normal page: Google answers plain clients since 2025 only with «Update your browser» / a
JavaScript-only page (measured 16.12.2026: 93 kB of script, 462 bytes of reader text, no links), so the user saw an empty
page. Now `Engines.find` runs a web search itself: `node.browse(web, <engine url>, "source")` asks a gateway for the
engine's page without scripts, styles and pictures (`internet_exit.source_page`, a few dozen kB instead of a reader page
with images), `web_hits(engine, html)` reads the hits (DuckDuckGo html version, Bing; Mojeek when it does not show a
captcha) and the answer looks like a BYTE search: hits with address, title, text and domain, `gateway`, `bytes`, `cost`,
`route`. Until 0.74 Google stayed in the list, marked `blocked` with the reason; a search with it asks no gateway and pays nothing,
the app offers DuckDuckGo with one tap. Honest notes travel with the answer: Internet over BYTE off, no gateway, too few
relays («Search with X relays»), captcha, JavaScript-only page. Tests `tests/test_web_search.py` on pages saved on
16.12.2026 (`tests/samples/web_search/`).

## Fast lists, hits from the gateway, only searches that answer (0.74, tasks f6a4 and 10b2)

Measured 16.12.2026 on a test net User - Relay - Gateway (real internet behind the gateway), node calls:

| | before | after |
|---|---|---|
| `GET /api/search/engines` (the «Search with» list) | 4.4 s | 0.002 s |
| add or switch a search | 8.8 s | 0.004 s |
| a Bing search | 1.5 s, 5 hits, 6.5 kB | 0.3-1.0 s, 10 hits, 2.2 kB |
| a DuckDuckGo search | 1.5 s, 10 hits, 5.5 kB | 0.8-1.0 s, 10 hits, 2.2 kB |
| Wikipedia article in reader mode through the gateway | 19.4 s | 1.1 s |
| a news site's weather page in reader mode | 13.7 s | 0.7 s |
| Wikipedia full page | 14.2 s | 1.6 s |

- **The list never waits for the network.** `Engines.state` and `change` asked the neighbours for the name behind every
 handle (`nick_devices`, 2 s each) at every call. Now the list comes from what the node knows; unknown handles are asked
 in the background, at most once a minute each, and the next look shows the answer.
- **Form «hits»:** the gateway reads the engine's result page itself and sends back only the list (gzip JSON, a few kB;
 the promise shrinks from 400 kB to 48 kB, so a small balance is enough). A gateway before 0.74 does not know the form
 and says so: then form «source» as before (the page without scripts, read by `web_hits` on the searching node).
- **Bing really answers:** asked as a desktop browser (`DESKTOP_UA`) it sends its full list (10 hits); the addresses
 inside `bing.com/ck/a?u=a1<base64>` links are decoded, «Read more» is cut from the snippet. With a phone or bot name it
 sent 0-5 odd hits.
- **Only searches that answer are offered.** Google (and Startpage, which shows Google's results) answers every client
 without JavaScript with «enablejs» or a proof-of-work page, whatever the browser name; Mojeek answers a gateway with a
 captcha page (0 hits, Chrome and Firefox names alike). Both are gone from the choices and dropped from saved lists
 (`REMOVED`), instead of an empty page or a blocked entry. Bing and DuckDuckGo stay.
- **One error, said once:** the same reason from every gateway («Balance is not enough») is shown once, with the names.
- **Pages:** `internet_exit.prepare` builds only the form asked for (reader mode no longer waited for the full page with
 every picture), pictures and style sheets are fetched 8 at once; a full page bigger than the browser's `max_response`
 comes as reader mode with head `shrunk` instead of «larger than allowed»; reader mode shows the title once when the
 page's first heading repeats it.
- App (byte-app `ui/finder.js`, `ui/app.js`): the «Search with» sheet opens from what the app knows (0.06 s headless) and
 redraws when the node's list arrives; a choice counts at once (pill, field, search), the node is told alongside; while a
 page comes a glass card shows the host, the gateway, the seconds and a running line; the price question is asked once
 per gateway while the app runs; errors are one icon and a few words with «Try again» (no raw node text); the way line
 shows gateway, price, time and relays with icons. Test byte-app `tools/surf_test.py` against four real nodes.

