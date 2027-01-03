# Programs: hosting code that runs (server side)

Version 0.26 (2026-12-14, decision «both ways, like the web»). Code: `mesh/programs/__init__.py` (programs, rights
checks, API), `mesh/programs/sandbox.py` (the WebAssembly sandbox), `mesh/programs/rights.py` (grants and quotas),
`node.py` (request kind `app`, host offer `apps`, route price), `names.py` (name kind `app`). App: byte-app
`ui/programs.js` (Host > Program, the Browser view). Examples and SDK: byte `examples/programs/` (Rust, builds to wasm32).
Tests: `tests/test_programs.py` (16: sandbox, rights, three nodes), byte-app `tools/programs_test.py` (24 checks against two
real nodes, pictures), `tools/exchange_bot_live.py` (a real chain). Security model: byte `docs/PROGRAMS-SECURITY.md`.

## In short

Hosting on BYTE has two ways, like the web has static sites and backends:

| | **Web site** (docs/HOSTING.md in byte-app) | **Program** (this page) |
|---|---|---|
| What you drop in | HTML, CSS, pictures: a ZIP or folder | a package: `program.json` + a WebAssembly module (+ `www/` static files) |
| What the network gets | the files, as they are | answers computed on request: forms, JSON APIs, dynamic pages |
| Runs by itself | no | yes: wakes up every N seconds (a bot), reacts to events |
| Can send BYTE | no | yes, only within the owner's limit per day and per payment (limits and amounts in units, 1 BYTE = 100, see UNITS.md; a payment is at least 1.00 BYTE) |
| Can reach the internet | no | yes, only to the hosts the owner lists (an RPC, an API) |
| Where it runs | served from your device | runs on your device, in a sandbox |
| Name | `yourname.byte` | `yourname.byte` (the name points to the program) |
| Who pays | the reader pays the relays and the host rate per byte | the same: per byte of the answer |

**Who runs programs:** the owner's own node (Windows/Linux computer). Running other people's programs for BYTE
(`programs.host_for_others`) is a switch that exists, is OFF from the factory and does nothing yet (not built: it would
need the owner's grants to travel with the package and a price for compute; see «Not built yet»). The Android app and the
armv7 build have no engine: the Host page says so, web sites work there as before.

## A program, from the outside

1. **Write it** in any language that compiles to WebAssembly (Rust, C, AssemblyScript, Go/TinyGo, Zig). The contract is
 tiny (ABI 1, below); the Rust SDK `byte-sdk` (byte `examples/programs/byte-sdk`) hides it: one function
 `handle(Event) -> Answer`.
2. **Pack it:** `python tools/program_pack.py FOLDER` makes the ZIP (program.json, main.wasm, www/) and checks it the
 way the node does.
3. **Drop it in:** Host > Program, pick the ZIP. The node reads the manifest and shows **what it may do** in plain words,
 each with a switch (send BYTE: on/off with limits; internet: on/off with the host list). Name it, tap the arrow.
4. It runs. Its page is at `yourname.byte`, found like a site; its log, settings, start/stop are under «My programs».

### program.json

```json
{
 "abi": 1,
 "name": "exchange-bot", letters, digits, hyphens (2-32); one program per name on a device
 "title": "USDT to BYTE exchange",
 "version": "0.1.0",
 "description": "...",
 "wasm": "main.wasm",
 "tick_seconds": 15, 0 = never woken; at least 5
 "wants": { rights it asks for; the owner grants (and can lower them later)
 "pay": {"per_day": 5000000, "per_call": 1000000},
 "net": {"hosts": ["example.org"], "per_day": 52428800},
 "store": {"bytes": 1048576}
 },
 "config": {"rpc": "https://...", "token": "0x...", "...": "..."}, defaults, edited by the owner in the app
 "config_schema": [{"key": "rpc", "label": "Chain RPC address", "type": "text", "help": "..."}] optional: fields in the app
}
```

`www/` files are served first for GET (a stylesheet, pictures, even a whole static front end); everything else is an
event for the program. A package is at most 8 MB / 200 files; one file at most 4 MB.

## ABI 1 (what the module must offer)

| | |
|---|---|
| export `memory` | the module's linear memory |
| export `byte_alloc(len: i32) -> ptr: i32` | the host puts bytes into the module through this |
| export `byte_handle(ptr: i32, len: i32) -> i64` | one event in (JSON), one answer out (JSON); return = `ptr << 32 \| len` |
| import `byte.call(ptr: i32, len: i32) -> i64` | ONE host call: JSON op in, JSON answer out (allocated through `byte_alloc`) |
| import `byte.log(ptr: i32, len: i32)` | a log line |

Nothing else is importable: a module that asks for WASI, files, sockets or a clock does not load (`sandbox.check_module`).

### Events (JSON to `byte_handle`)

| kind | fields | answer |
|---|---|---|
| `start` | | ignored |
| `tick` | `now` | ignored (shown in the owner's test result) |
| `http` | `method`, `path`, `query`, `headers`, `body` (or `body_b64`), `from` (`local` or the asking node's id) | `{"status", "headers", "body"}` or `body_b64` or `json` |
| `config` | | the owner changed the settings |
| `test` | whatever the owner typed, plus `owner: true` | shown to the owner|

### Host calls (JSON to `byte.call`)

| op | fields | answer | checked against |
|---|---|---|---|
| `now` | | `{"now"}` | |
| `random` | `bytes` | `{"hex"}` | |
| `log`, `status` | `text` | `{"ok"}` | status: one line under the program in the app |
| `config`, `me`, `balance` | | the config / `{node, account, name, pid}` / `{balance}` | |
| `store_get/set/del/list` | `key`, `value`, `prefix` | `{"value"}` … | `store.bytes` (the whole store as JSON) |
| `pay` | `to` (device id, `@name` or `name.byte`), `amount`, `memo` | `{"ok","paid","route"}` or `{"error"}` | `pay.on`, `per_call`, `per_day` (counted per UTC day; a refused or unaccepted payment gives the quota back) |
| `net` | `method`, `url`, `body`, `headers` | `{"status","body"\|"body_b64","headers","ms"}` or `{"error"}` | `net.on`, `net.hosts` (host or sub-host), `net.per_day`; the owner's master switch `programs.net`; never private/loopback/.byte hosts, checked on every address the name resolves to and on every redirect (below); 12 s, 2 MB |

Every refused call is counted (`denied`) and logged for the owner.

## Rights and quotas (mesh/programs/rights.py)

| grant | default | ceiling | meaning |
|---|---|---|---|
| `pay.on / per_day / per_call` | off / 0 / 0 | 10^12 | BYTE the program may send from the owner's balance; no limit = no pay |
| `net.on / hosts / per_day` | off / [] / 20 MB | 20 hosts, 1 GB | outgoing HTTP(S) to listed hosts only, public addresses only; no hosts = no net |
| `store.bytes` | 1 MB | 64 MB | its key-value store (the only thing it keeps) |
| `http.on / response_max` | on / 1 MB | 8 MB | answers from the network; longer answers are cut (`x-byte-truncated`) |
| `cpu.fuel_per_event` | 200 M | 5 G | instructions per event (wasmtime fuel): the budget an endless loop burns in ~0.1 s |
| `cpu.ms_per_event` | 2000 | 30000 | wall clock per event (host calls paused): a hung program is interrupted |
| `cpu.events_per_minute` | 600 | 6000 | requests + ticks; above it the network gets `429` |
| `cpu.memory_mb` | 16 | 256 | the module's memory ceiling (grow is refused) |
| `tick_seconds` | 0 | 86400 | how often it wakes up (min 5) |

What a program asks for (`wants`) is shown with switches; everything is bounded by the ceilings whatever it asks. The
owner changes rights later in the settings sheet (the sandbox limits apply from the next start).

**A trap** (out of fuel, deadline, memory, a panic, a bad pointer) ends only that event: the instance is thrown away and
made fresh, the program's state lives in its store. Five traps within ten minutes stop the program as «crashed»; the
owner can start it again. Logs: 300 lines in memory, 512 kB on disk, at most 200 program lines per event (a flood is cut).

## Through the network

- A running program with `http.on` is announced in the host offer (`host.apps`, pid[:16]) like a site (`host.sites`).
- A visitor's node sends a request of kind `app` (`pid`, `method`, `path`, `query`, `headers`, `body`) through the normal
 onion route; the host runs the event and answers (status, headers, bytes). The route is priced like a site:
 relays 1:1 and the host rate per byte of the answer (`routes_for` type `app`). Own programs are free and local.
- The app: `POST /api/programs/fetch {name|pid, method, path, query, body, headers}` -> `{status, headers, body|body_b64,
 where}`; `where` says own or the host, the route, cost and bytes. The Browser renders HTML in the same sandboxed frame
 as a site (same CSP; the package's stylesheets/pictures are fetched and put in as data: addresses); links and FORMS
 come back as messages and are answered by the program (POST over BYTE). JSON and text are shown as they are.
- Names: `yourname.byte` with an entry of kind `app` -> pid. Typing it in the address bar opens the program.

## Under a name: `name.byte/app/<prog>` (16.12.2026, 0.72)

`POST /api/names/mount {"name": "@word", "key": "app/shop", "kind": "app", "value": "<pid>"}` mounts a program below a
name (or `/api/identity/mount` below the short address). `names_resolve("word.byte/app/shop/buy")` answers the `app`
target with `path: "buy"`; the Browse page opens the program with that path. The apex of a name may still point to a
program directly (as before). Details: `docs/IDENTITY.md` §1.

## Owner's API (`/api/programs…`, token like every call)

| call | |
|---|---|
| `GET /api/programs` | engine (available, name), switches, `mine` (summaries: status, status_text, grants, grant_lines, config, counters, today, memory) |
| `GET /api/programs/<pid>` and `/<pid>/log?n=` | one program, its log |
| `POST …/inspect {zip_b64}` | what a package is and asks for, before installing |
| `POST …/install {zip_b64, grants?, config?, start?}` | install or replace (same name: store, config and today's quota carry over) |
| `POST …/start`, `/stop`, `/delete {pid}` | |
| `POST …/config {pid, config}` | the program gets a `config` event |
| `POST …/grants {pid, grants}` | new rights (restart if running) |
| `POST …/event {pid, event}` | the owner's test event (the app's «Simulate a transfer») |
| `POST …/fetch {…}` | a request to an own or a remote program |
| `POST …/settings {net}` | the master switch for programs' internet; `host_for_others` stays off |

## Example: USDT to BYTE (byte/examples/programs/exchange-bot)

A merchant automaton. Buyers register on its page (their BYTE address + the chain address they send from). Every tick it
asks the chain (`eth_blockNumber`, `eth_getLogs` for ERC-20 `Transfer` to the merchant address, through its `net` grant),
matches the sender with an order and pays `value × bytes_per_usdt / 10^decimals` BYTE through `pay`. A transfer without an
order is kept as unmatched; a payment the network refuses stays open and is retried next tick; the same tx hash never pays
twice. `GET /status` JSON, `POST /test/transfer` and the owner's test event simulate a transfer when `test_mode` is on.

**Real run on a test chain (14.12.2026, `tools/exchange_bot_live.py`, report assistant
`reports/byte-programs-311d/exchange-bot-live-97097.json`):** chain 97097 (the own test chain, no value), token «Test USDT»
`0x0000000000000000000000000000000000000001` (6 decimals, deployed for this test), Merchant and Buyer two real nodes on
one PC. The Buyer registered its order over the BYTE link, a real signed transfer of 0.5 tUSDT was mined in block 764188
(tx `0x1efe4b31…`), the program saw it on its next tick and paid 500'000 BYTE to the Buyer 2.2 s after mining; the same
tx a second time paid nothing. `test_mode` was off. **Switching to real USDT later = the same program with a new config**
(mainnet RPC + its host in the `net` grant, the USDT contract, 6 decimals, the rate) and the maintainer's explicit yes; nothing
of that is set up. `exchange_bot_live.py` refuses mainnet chain ids.

Second example `hello-api`: a dynamic page with a form, a visit counter in the store, `/api/time`, `/api/echo`, a static
stylesheet from `www/`. Both packages: byte `examples/programs/dist/*.zip` (built with
`cargo build --release --target wasm32-unknown-unknown`, 88 kB and 144 kB of code).

## Evidence (14.12.2026)

- `tests/test_programs.py` 16/16: endless loop stopped by fuel in < 3 s, memory eater capped at its ceiling, deadline
 trap, WASI/other imports and missing exports refused at install, pay without grant / above per-call / above daily
 refused with nothing paid, refused network payment gives the quota back, net only to listed hosts (and the master
 switch, and no private hosts), store quota, unknown host call, bad pointer, big answer cut, log flood bounded, five traps
 -> crashed, 429 above the per-minute limit, ZIP path traversal ignored, state survives a restart; three real nodes
 Visitor-Relay-Host: the dynamic page and a POST over the relay, paid; exchange-bot pays a registered buyer, not twice,
 not above the per-call limit.
- Whole byte-mesh suite 551 tests green (one run; a second full run had three timing flakes in old tests that pass alone).
- byte-app `tools/programs_test.py` 24/24, (internal test notes); `hosting_test.py` unchanged
 (the same 3 old FAILs as main).

## Not built yet (honest)

- Running strangers' programs for BYTE (the switch exists, off): needs signed grants that travel with the package, a
 compute price (fuel + memory per hour) and a way to stop a program that misbehaves on someone else's device.
- No engine on Android/armv7 (wasmtime has no wheel there): programs run on computers.
- Forms inside a program's page work through the app (scripts off on Android, on elsewhere); file uploads in forms do not.
- WebSockets/streams, scheduled jobs finer than 5 s, program-to-program calls.

## Package paths (security audit 26.12.2026, task 6373)

A zip entry or a `"wasm"` name with a drive letter (`C:/...`) passed the `..` filter, and on Windows `os.path.join`
dropped the package folder: `install()` wrote the module to that absolute path before the sandbox ever ran. Now entries
with `:` or an absolute path are dropped, the module name must match `[a-z0-9_][a-z0-9_./-]*`, and the real path of
the module must stay inside the package folder. Open (F4 in the audit file): `net.hosts` is checked by name, the request
goes wherever the name resolves; the exit's public-address check should be used here too.

## The host list holds for the address, not only the name (security audit 6373 F4, task 3812)

Up to 0.130 `net` checked the owner's host list by **name** and then opened the connection with `urlopen`, which went
wherever the name resolved: a listed host whose DNS answered 127.0.0.1 or the router's address (a hosts file, a rogue
or rebinding DNS, a captive portal) received the program's request with its headers inside the owner's own network.
Since task 3812 the program's client is built from the internet exit's handlers (`internet_exit._PublicHTTPHandler`
/ `_PublicHTTPSHandler`, the same SSRF guard the gateway uses for pages, `programs._opener`): **every address the name
resolves to** must be a public internet address (`internet_exit.public_ip`: no loopback, private, shared, link-local,
multicast or reserved range) and the socket opens to the checked IP itself, so a second lookup cannot switch the
target. A **redirect** is checked like the first URL (`programs._Redirects`): its host must be in the owner's list,
public and http(s), else the request stops with `only public internet hosts: ...` and counts as `denied`. No proxy
from the environment, no `file:`/`ftp:`/`data:`. Honest programs see no difference: a listed public API answers as
before. Test: `tests/test_security_3812_rand.py` `F4ProgramNet` (a listed name resolving to the loopback never reaches
the inner server; a redirect off the list is refused).
