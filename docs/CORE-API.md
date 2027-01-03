# Core API v1: what a foreign app may use of the node

Since 0.92 (task a046, 22.12.2026). Plan: byte `docs/CORE-SPLIT-PLAN.md` (16.12.2026, owner 17:29: a Core Wallet and
our app as one proposal on top, «jeder kann anders machen, aber auf das gleiche Core zugreifen»). This file is the
promise to foreign apps: the calls below are the **core API**, versioned, changed only with a version step and a
transition; everything else on `127.0.0.1:8480` ([`INTERFACE.md`](INTERFACE.md)) is the **service API** of the reference
app and may change any day. Code: `mesh/apps.py`, `node.app_server`, tests `tests/test_core_api.py` (12).

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ working by tests on one and two local nodes (pairing, rights per path, limits, events, receipts, message of an
own kind from the app on A to the app on B, core-only node); since 0.93 the first app on it is the **BYTE App** on Android
(byte-app `docs/CORE-WALLET.md`: 0.93–0.97 its own APK without a node, `CoreLink.java` pairs it with a core next to it; since 0.98 the standard BYTE app carries the node itself, the maintainer's decision 22.12.2026 15:21, the API stays open for foreign apps) and the
owner's Core Wallet shows the **Apps** card (allow, decline, rights, withdraw); 🔧 real-device evidence in byte-app CHANGELOG 0.93.

## 1. Pairing: an app gets its own token, never the owner's

Until 0.91 every interface on a device used the node's one token (`appauth.py`); a program that had it could do
everything, empty the balance included. Now every app has its own token and only the rights the owner approved.

| Step | Who | Call | Reply |
|---|---|---|---|
| 1 | app, **no token** | `POST /api/apps/pair {name, rights, secret}` (`secret`: 16+ characters the app made up and keeps) | `{id, state: "pending", name, rights}` (rights as the node understood them, bounded) |
| 2 | owner (the node's page or a wallet with the owner's token) | `GET /api/apps` → `pending[]`; `POST /api/apps/approve {id, rights?}` (lower rights win) or `POST /api/apps/decline {id}` | the apps list |
| 3 | app, **no token** | `POST /api/apps/pair {id, secret}` | `{state: "approved", token, rights}` once; later `{state: "collected"}`; before the owner's answer `{state: "pending"}`, after a no `{state: "declined"}` |

From then on the app signs every request like the owner's apps do (`X-Byte-Nonce`, `X-Byte-Auth`, `INTERFACE.md`) with
its own token and names itself with `X-Byte-App: <id>`; replies carry `X-Byte-Proof` made with the app's token. The
owner's token under an app's name, or an app's token without the header, is refused (403). The owner can lower rights
(`POST /api/apps/rights {id, rights}`) or revoke the app (`POST /api/apps/revoke {id}`) any time; the token dies with it.
At most 8 pairing requests wait at once, each for 10 minutes; after that the app's step 3 answers «unknown or expired pairing request» (400) and the app asks anew (0.95; 0.92–0.94 said «pending» forever while the owner's list hid it). The node notes a request as an event `apps` («App «X» asks to
be paired»).

**Honest limit:** on 127.0.0.1 the app cannot know whether the real node answered step 1 and 3 (the same limit as for
the owner's apps before the node is running, `appauth.py`): an impostor on the port could hand it a token of its own. The
app then talks to the impostor only; the real node and the owner's balance are untouched, because the impostor holds no
right on the real node. An app that wants certainty checks the `X-Byte-Proof` of its first signed call against the
token it got, and the owner sees every pairing under Apps.

## 2. Rights

Pattern of `mesh/programs/rights.py`: nothing is granted by itself, every number is bounded, the owner sees what is
asked before approving.

| Right | Default | Opens |
|---|---|---|
| `read` | true | the core's state (table 3, group read) |
| `pay` | `{on: false, per_day: 0, per_call: 0}` | `POST /api/pay` from the owner's balance and paying for `POST /api/send`; units (the unit of the network, `UNITS.md`: 10^8 per BYTE with «units:8», 100 before; `/api/status` `unit` says which); `per_call` = at most this per payment, `per_day` = at most this per local day; 0 with `on: true` = no limit |
| `send` | false | `POST /api/send` (a message of an own kind to another device; its way costs by the one price rule and counts against `pay`) |
| `kinds` | `[]` | the message kinds this app takes from the network (1-32 of `a-z 0-9 . _ -`, at most 16); the node hands them to it as events `app_message` |
| `settings` | false | changing the node's settings (table 3, group settings: `POST`); reading them needs only `read` |
| `services` | false | the service API (chat, contacts, browser, search, shares, files, programs, live, names, calls, map, …): it belongs to the reference app and may change without a version step |

Pairing decisions (`/api/apps`, `/api/apps/approve|decline|revoke|rights`), the UI demo channel (`/api/demo`), a new
genesis (`POST /api/genesis`) and the thread dump (`GET /api/debug/threads`) stay with the owner's token whatever an app
asks (`apps.OWNER_ONLY`); so do, for now, the service paths that move BYTE or hand a name to somebody else
(`POST /api/names/claim|renew|transfer`, `apps.OWNER_SERVICE`, §7). A refused call
answers `403 {error: why, app: id}`; a refused payment names the limit («this app may send at most 100 units at once»,
«this app's daily limit of 300 units is used up (250 spent today)»).

## 3. The core API (byte-core v1)

Exact paths and prefixes in `mesh/apps.py` (`CORE_READ`, `CORE_SETTINGS`, `CORE_PAY`, `CORE_SEND`); fields of the
existing calls as in [`INTERFACE.md`](INTERFACE.md). New in 0.92 marked **new**.

| Group | Calls | Right |
|---|---|---|
| State | `GET /api/status`, `GET /api/info`, `GET /api/measurements`, **new** `GET /api/events?since=&wait=&limit=`, **new** `GET /api/receipts?since=&limit=`, **new** `GET /api/kinds`, **new** `GET /api/apps/me` | read |
| Keys, identity | `GET /api/address`, `POST /api/resolve`, `POST /api/suggestions`, `GET /api/identity` | read; `GET /api/own` (0.124: `devices[].chip` true / false / null = verified chip place known here, `shared_money: false` = the group shares trust, never money; `wallet` is only the group's name, the account of the first device), `POST /api/own/*` (incl. `POST /api/own/preview {text}` since task 3812, security audit 6373 D5: reads a `byte-own` invitation WITHOUT joining and says whose it is — `kind: qr`, `device`, `short`, `name` = the inviter's real name when it is a neighbour or known in the topology, else its anonymous BYTE name, `known`, `reachable`, `addresses`, `member`; a short code gives `kind: code, neighbors: N` — so the app can ask «Join the devices of <name>?» before `/api/own/join`), `POST /api/identity/*` **owner only** (wallet audit 22.12.2026: an invitation is a new member of the owner's devices without a tap, the identity card names where payments to the short address land); `GET /api/account/words`, `POST /api/account/restore` **owner only** (the account key itself in words, 0.112: see below) |
| Link, ways | `GET /api/nearby`, `GET /api/bluetooth`, `GET /api/wifi/scan`, `GET /api/hotspot`, `GET /api/phone` | read; `POST /api/nearby/*`, `/api/bluetooth/*`, `/api/wifi/*`, `/api/hotspot/*`, `/api/sms/*`, `/api/stick*` settings, except `POST /api/sms/confirm`, `/api/sms/number`, `/api/sms/send` **owner only** (security audit 26.12.2026, task 6373: carrier SMS cost the owner money; the cost confirmation is the owner's, not a setting) |
| Relay, price, route | `POST /api/routes`, `GET /api/privacy`, `GET /api/update` | read; `POST /api/settings`, `POST /api/exit`, `POST /api/privacy` settings; `POST /api/update/*` **owner only** (what the device follows and installs) |
| Ledger | `GET /api/explorer`, `GET /api/place` (the balance is in `GET /api/status` `balance`, the network in its `network`; `GET /api/wallet/balance` and `GET /api/genesis` stood here until 0.116 but the node never served them) | read; `POST /api/place/sign` settings; `POST /api/stake` (locks the balance for 21 days), `POST /api/wallet/*` (`/balance {address?}` included), `POST /api/place` (the attestation record) **owner only**; `POST /api/pay {to, amount, ref?}`, `POST /api/pay_check` pay |
| Messages | **new** `POST /api/send {to, kind, body, relays?}` | send (+ pay for the way) |
| Services that spend at the other side's price | `POST /api/site/file` (a site's visitor price), `POST /api/browser` (site and exit targets), `POST /api/search/query` (the engine's price), `POST /api/live/watch|media|pull` (the channel's price), `POST /api/programs/install|grants` (a program may get a pay right of its own) | `services` **and** `pay` without a limit (`apps.PAID_SERVICE`, group `paid`; run 27, 1.1.2027: a paired app with `services` but without `pay` passed the gate of each of them at the PC node 0.195 and could make the node pay a host of its maker's choice). A limited pay budget cannot be reserved for a price known only after the call, so an app with a limit is refused here and keeps `POST /api/pay`; the reference app asks `pay` without a limit (CoreLink.java) |
| Services that move BYTE | `POST /api/names/claim|renew|transfer` (API audit dc24), `POST /api/search/submit` (pays the site's size to the engine's account), `POST /api/contacts/request`, `POST /api/contacts/retry` (pay the fee the other side asks), `POST /api/visitpay/set` (the budget every visitor is paid from; run 27) | **owner only**, whatever right an app holds (`apps.OWNER_SERVICE`; security audit 26.12.2026, task 6373: with «services» alone an app paid strangers outside its pay budget) |
| The node's inside | `GET /api/debug/stall`, `GET /api/debug/threads`, `POST /api/resync` (the ledger starts over from the network's certificates) | **owner only** (`/api/debug/` prefix; until 0.196 the stall watch and the resync were service API, run 27) |
| Pairing | **new** `POST /api/apps/pair` (no token), `GET /api/apps`, `POST /api/apps/approve|decline|revoke|rights` | owner only (pair: anyone) |
| Seller mode (task 6d91, `docs/SELLER.md`) | `POST /api/seller/preview {text}` (what a payment code means, nothing paid), `POST /api/seller/lookup {account \| name}` (a seller's rating) | read; `GET /api/seller`, `POST /api/seller {on}`, `POST /api/seller/request`, `POST /api/seller/rate` **owner only** (signed with the account key); `POST /api/pay {…, request}` pay |

**The account's words (0.112, `mesh/words.py`).** `GET /api/account/words` answers `{words: [24 words], count: 24, account}`:
the 24 words are the account seed itself in the BIP39 English list (256 bits + 8 check bits), so every account has them
from its first second and nothing new is stored on the device. `POST /api/account/restore {words}` checks typed words
(12 words of a desktop profile: BIP39 seed → SLIP-0010 ed25519, exactly byte-app `platforms/desktop/src/words.rs`; or 24
words) and answers the preview `{ok, account, count, same}` without changing anything; the plain error texts are
`{ok: false, text: "7 of 12 words" | "Word 3 is not on the list" | "These words do not fit together. …"}`. With
`confirm: true` the node writes the account key into `keys.json` (same scheme at rest, `mesh/keystore.py`), notes the
event `account`, leaves `restore_sync.json` in the data folder and leaves the process; the app's watchdog starts it
again with the restored account (Android `NodeRunner`, desktop `node_watchdog`). From then on (0.189) nothing is signed
from the restored account, no payment, stake, unlock or collect (error text «This account was just restored from its
words: BYTE waits for a neighbour's records …», ledger reason `sync`, `GET /api/status` `restore_sync: true`), until a
neighbour's signed list head arrives while the own list holds at least as many receipts and none of the own stake
statements waits for its money; then the event `account` «Restored account in sync with …» and the file is gone
(`tests/test_restore_gate.py`). Both calls are **owner only**: no right an app can ask for opens them, and the
words never appear in a log, an event or the diagnosis folder. Honest limit: whoever can read the data folder of the
device (root, the same user) can read the key and so the words; the words protect against a lost or broken device, not
against somebody who holds it unlocked.

Everything else under `/api/` is the service API (right `services`). A `POST` on a read path (`/api/hotspot`, …) changes
state and needs `settings`; reading (`GET`) needs `read` only (`apps.group_of(path, method)`). Two exceptions, both
listed by name in `mesh/apps.py`: `POST /api/resolve`, `/api/suggestions`, `/api/routes` are reads whose question rides in
the body (`READ_POST`, right `read`), and `GET /api/sms/out` takes the SMS frames out of the queue (`MUTATING_GET`, right
`settings`).

**`POST /api/pay` with `ref`** (wallet audit 22.12.2026): an app gives every payment a reference of its own (up to 64
characters of letters, digits, `- _ : .`). Asked again with the same `ref` (a lost answer, a second tap) the node returns
the payment made before (`stat.repeat: true`, same `rid`, `state`, `amount`) instead of paying twice; while the first is
still on its way the second ask is refused with HTTP 400 «This payment is already on its way». A foreign app's budget
(`pay.per_day`, `per_call`) is checked and booked in one step; a payment that fails, a repeat of a reference and a payment the node could not place (`state: failed`) cost no budget.

### `GET /api/events` (event stream)

`{events: [{seq, time, t, type, text, …}], seq, oldest, gap}`: the node's events with `seq > since`, oldest first, at most
`limit` (200). `wait` (0-25 s) makes it a long poll: the call returns as soon as a new event comes, or empty after the
wait. Every event carries a running `seq` since 0.92. The node keeps the last 200 events only: an app that reads less
often than they come misses some and sees it as `gap: true` (`oldest` is the first seq still held). Types as in
`INTERFACE.md` plus `apps` (a pairing request), `app_message` (a message for an app: `app`, `kind`, `body`, `sender`,
`sender_name`, `direct`) and `app_sent` (an own message delivered: `kind`, `cost`). Every paired app sees the events of
the device (one owner, one device), except the messages of the other apps: an `app_message` for app X reaches app X only
(wallet audit 22.12.2026; before, a reader app could read the orders of a shop app). Money events (`sent`, `received`,
`gift_out`, the fee of a friend request) carry `state` (`secure` | `offline`) and `rid`.

### `GET /api/receipts` (the own books)

`{receipts: [...], ledger, account}`: the receipts that touch this account, newest first, the rows of `/api/explorer`
`tx_mine` (`id`, `rid`, `from`, `to`, `amount` in units, `amount_text`, `kind`, `ref`, `t` = when this node first heard
it, `status` confirmed|waiting, `dir` in|out); `since` (unix seconds) leaves out the older ones, `limit` at most 200.
Without a ledger (no network yet) `{receipts: [], ledger: false}`.

### `POST /api/send` and `GET /api/kinds` (messages between apps)

An app sends `{to: <device id>, kind: "poll", body: <JSON ≤ 4 kB>, relays?}`. The node builds an onion like for a chat
message over the route the Relays setting allows (or `relays` for this message), pays the way by the one price rule,
and on the other device the node hands the body to every app that holds `kind` in its `kinds` (event `app_message`),
answering `{state: "delivered", stat: {route, cost, duration_ms, …}, takers}`. Nobody there takes the kind:
`{state: "failed", note: "no app here takes messages of kind «poll»"}` (the way was still paid). No route:
`{state: "failed", note, privacy}` like the chat's «not in reach» (no store-and-forward: the device has to be in reach,
unlike chat). The wire kind is `app:<kind>` (`apps.KIND_PREFIX`; plain `app` is a hosted program). `GET /api/kinds`
lists the kinds the apps on this device take. The owner's own token sends without limits; a foreign app needs `send`
and pays within `pay` (the route's estimated cost is checked and booked in one step before the way, the real cost
replaces it after; a way that fails gives the estimate back).

Not in v1 (on purpose, docs/CORE-SPLIT-PLAN.md §5): a reply body from the taking app to the sender (apps answer with a
message of their own), gossip of app topics through the free control channel (names, search and offers still run in the
node), and `POST /api/kinds` at runtime: the kinds are part of the rights, so the owner approves them.

## 4. What the owner sees

The owner's interface (the Core Wallet or the BYTE app on the desktop, owner's token) has **Settings › Apps** since 0.93
(byte-app `ui/apps.js`): a request stands on top with the app's name and its rights in words («send BYTE up to 1 B at
once, 10 B a day · take messages: poll · read balance and state»), ✓ allows, ✗ declines; allowed apps below with their
rights and today's spending, one tap (+ a confirming tap) withdraws. A new request is announced with a toast and the
event «App «X» asks to be paired». Without the interface, `curl` with the owner's token does the same:

```
curl -H "X-Byte-Token: <token>" http://127.0.0.1:8480/api/apps
curl -H "X-Byte-Token: <token>" -d '{"id":"<id>"}' http://127.0.0.1:8480/api/apps/approve
```

### byte-core only (0.93)

A node started with `python -m mesh.node --config … --core-only` (or `"core_only": true` in its config) is byte-core without
the reference app's services: it answers every call of table 3 and refuses the service API with
`404 {error: "service API off: this node runs as byte-core only …"}` for everybody, the owner's token included. The module
cut behind it is `mesh/layers.py` (`core_modules()`: the four layers, the assembly and the update modules `update`,
`versions`, `transfer`, `buildinfo`, which the core needs to spread itself; `python -m mesh.layers --core` prints the list).
The files are not moved into sub-packages (byte `docs/LAYERS.md`, on purpose); the list is the contract.

## 5. A foreign app in 20 lines (Python)

Runnable: `apps/core_sample.py` (pairs as «Core sample», read only, prints status and the event stream; run 22.12.2026 against the PC node: pending → approved under Apps → `status 200`, `/api/apps/me`, service call 403, 55 events).

```python
import hashlib, hmac, json, secrets, time, urllib.request
BASE = "http://127.0.0.1:8480"
def post(path, body, headers={}):
    raw = json.dumps(body).encode()
    r = urllib.request.Request(BASE + path, raw, {"Content-Type": "application/json", **headers})
    return json.load(urllib.request.urlopen(r))
secret = secrets.token_hex(16)
p = post("/api/apps/pair", {"name": "Poll", "rights": {"kinds": ["poll"], "send": True,
                             "pay": {"on": True, "per_day": 1000, "per_call": 100}}, "secret": secret})
# … the owner approves under Apps …
c = post("/api/apps/pair", {"id": p["id"], "secret": secret})          # {"state": "approved", "token": …}
def signed(method, path, body=b""):
    nonce = "%d.%s" % (time.time(), secrets.token_hex(16))
    mac = hmac.new(c["token"].encode(), ("BYTE-app-req\n%s\n%s\n%s\n%s" % (method, path, nonce,
                   hashlib.sha256(body).hexdigest())).encode(), hashlib.sha256).hexdigest()
    return {"X-Byte-Nonce": nonce, "X-Byte-Auth": mac, "X-Byte-App": p["id"]}
events = json.load(urllib.request.urlopen(urllib.request.Request(BASE + "/api/events?since=0&wait=25",
                                                                 headers=signed("GET", "/api/events?since=0&wait=25"))))
```

## 6. Why this is the cut (and what it is not)

- One token per app with bounded rights is what Bitcoin Core's RPC cookie and wallet permissions never had on a phone:
  a shop app may send up to its limit, a reader app may not send at all, and the owner sees it.
- The split of the module list (core = four layers, services above, `mesh/layers.py`) stays as it was; this file splits the
  **HTTP calls** the same way. Moving files into `mesh/core/` and `mesh/services/` is plan step C5 and waits for the open
  branches (LAYERS.md «not done, on purpose»).
- The chip proof needs no app rule since 0.74: the place of a phone is its chip's attestation key, whatever app made the
  key (owner 16.12.2026 17:55, `attest.py`); on phones with remote key provisioning only the app named
  `org.bytenet.app` holds a place, a name every build keeps (no key). A core APK of the split must keep that name.

## 7. API audit 25.12.2026 (task dc24)

What changed for apps, all in `mesh/apps.py` and the node's HTTP handler, tests `tests/test_audit_dc24_api.py`:

- **Owner-only money and name paths.** `POST /api/names/claim`, `/api/names/renew`, `/api/names/transfer` move BYTE from
  the balance (outside any `pay` budget) or hand the owner's names to somebody else; with `services` alone an app could
  do both. They answer 403 to every app token for now (`apps.OWNER_SERVICE`); the standard BYTE app is the owner's
  interface, no foreign app exists yet. When one needs them, they get a bounded right of their own, not `services`.
  `GET /api/debug/threads` (the node's inside) is owner-only as its comment always said.
- **A mutating GET.** `GET /api/sms/out` pops the outbox: right `settings`, not `read` (`apps.MUTATING_GET`).
- **Reads asked with a POST.** `POST /api/resolve`, `/api/suggestions`, `/api/routes` are `read`, as table 3 promised
  (the code grouped them as `settings` until 0.116, `apps.READ_POST`).
- **`/api/send` budget in one step.** The estimate is reserved before the way and corrected to the real cost after (like
  `/api/pay`); two sends at once cannot both pass the daily remainder any more.
- **The token-less path.** `POST /api/apps/pair` takes a JSON object only (a list, a number or no JSON answer 400, no
  traceback), at most 1 MiB (413 beyond, nothing is read), and refuses a browser page: a request with an `Origin`
  header that is not the node's own page (loopback on the node's OWN `app_port`; until 0.129 any `localhost:<port>`
  passed, so any local web app could fill the slots, security audit 6373 F8, task 3812) or the shells' origin
  (`https://app.byte.invalid`) answers 403, so a web page on the same machine cannot fill the 8 pairing slots.
  Programs never send `Origin`. Every connection
  may stay silent for 30 s at most while its request is read (`H.timeout`); the long poll of `/api/events` (≤ 25 s)
  runs inside the handler and is not affected.
- **Secrets on disk.** `config.json` (token, join key), `apps.json` (every app token), `own-devices.json`, `p2p.json`
  (group secret) are written owner-readable only (0600) like `keys.json`, via `keystore.write_private`.
