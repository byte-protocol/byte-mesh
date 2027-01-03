# Web gateway (`mesh/webgate.py`): BYTE for browsers

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ working: `tests/test_webgate.py` (5 tests) and a live run on 2026-12-11 (web app in WebKit iPhone
emulation ↔ gateway on the server ↔ PC app «Genesis»: chat both ways, sending both ways).

A normal mesh node that also hosts **web users**: browsers (the iPhone web app `byte-app/web`) that hold only an
Ed25519 key and no node. The web user's public key is its id and its account.

- **Offer:** the gateway lists its web users (seen in the last 30 days, at most 200) in its signed offer as
 `members: [{id, name}]`. Every node shows them as recipients (`targets.recipients` with `web: true, via: gateway`).
- **To a web user:** a node sends chat and payment onions to the gateway with `to: <web user id>`
 (`Node.member_host`, `send_chat`, `pay`). The gateway keeps messages for the browser and takes receipts addressed to
 the web user by the ledger's rules (`_take_receipt`, below). Nodes without this code simply do not list web users.
- **From a web user:** the browser signs receipts itself; the gateway checks them like every receipt
 (`wallet_submit`: signature, network, coverage, number once), lets a web user spend only its SECURE money
 (`Ledger.available`, like the node's own `pay`) and spreads them. Chat goes as an onion from the gateway with
 sender = the web user's key and the name «NAME · web».
- **Receipts by the ledger's rules (0.130, security audit 6373 A1, task 3812).** Until 0.129 a receipt for a web user
 was booked «accepted» by `absorb_list` alone (the gossip rule: covered by the payer's incoming, unconfirmed money
 included, no certificate, no online check) and the wallet showed `balance()`: two gateways, the same number, two web
 users, both «received», both spendable on. Now the receipt is listed by the gossip rule and becomes FINAL only as the
 node's own payments do (`Ledger.accept`): with confirmers by their certificate (the gateway collects it itself,
 `collect_cert`, and asks again every 60 s, `_web_waiting_tick`), without confirmers by the online check; until then it
 is an offline payment (chat entry «Received … (offline payment, not confirmed yet)», the payer's node gets
 `accepted: false, reason: offline, state: offline` and asks later as with any offline payment). `Ledger.accept` takes
 receipts to the node's own account only, so the gateway applies the rule with the ledger's own pieces (`_cert_for`,
 `_make_final`, `complete`). Tests: `tests/test_security_3812_node.py` WebReceipts (4).
- **Honest:** chat for web users is readable by the gateway. Receipts are not forgeable by it.

## Web calls (`web_port`, only 127.0.0.1; the web server forwards `/api/*`)

Every POST carries `X-Byte-Id` (public key hex) and `X-Byte-Sig` (Ed25519 over `BYTE-web|` + path + `|` + body);
the body has `t` (ms, ±120 s) and `n` (nonce). Each signature counts once. 90 calls per minute per web user and per IP.

| Call | Data | Reply |
|---|---|---|
| `GET /api/info` | - | `testnet`, `network`, `network_name`, `gateway`, `online`, `links`, `nodes`, `web_users`, `welcome` |
| `POST /api/hello` | `{name}` | registers the web user (or renames), welcome test balance once; returns the state |
| `POST /api/state` | - | `me` (`id`, `name`, `adr`, `check`), `balance` (what the web user may spend: its secure money, `Ledger.available`), `pending` (received but not confirmed yet, never spendable), `total` (the list figure), `counter` (next receipt number), `recipients` (`id`, `account`, `name`, `kind`: device/web, `adr`, `check`), `chat` (a received payment carries `rid` and `state` received / offline), `gateway` |
| `POST /api/send` | `{receipt}` signed by the web user | `{accepted, text?, fingerprint?, balance}`; refused with «Balance is not enough: X BYTE available» when the amount is above the secure balance (unconfirmed payments do not count yet) |
| `POST /api/chat` | `{to, text}` (`to` from `recipients`) | `{state: delivered \| stored at X \| outbox, route, note}` |

## Config (besides the usual node fields)

`web_port` (default 8490), `web_host` (127.0.0.1), `welcome` (test balance for new web users from the gateway's own
account, at most 3 per IP and day; 0 = off), `web_root` (only for local tests: serve the web app itself).

## Not running anywhere public (since 2026-12-11)

Project rule: no public BYTE website, gateway or tunnel until the project lead explicitly allows it. The testnet
gateway on the server (2026-12-11, unit `byte-gateway.service`, Cloudflare quick tunnel `byte-tunnel.service`,
web server site on 127.0.0.1 only) is stopped and deleted, including `cloudflared` and `/opt/byte-gateway`; a
private backup of its data stays offline. Run it only locally for tests (`web_host` 127.0.0.1, optional `web_root`).

Start: `python -m mesh.webgate --config CONFIG.json`
