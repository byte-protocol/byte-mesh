# Explorer interface (mesh/explorer.py)

What the Explorer tab of the app shows, read from this node's own ledger. No extra server, no chain, nothing leaves the device.

BYTE has no blocks. A transaction is a signed receipt `{network, from, to, amount, counter, reference, chip, sig}`; the list of
redeemed receipts is gossiped on every link (`mesh/balance.py`). The explorer shows that list as transactions, the node's own
events instead of blocks, the balance of every known account and network figures.

## Calls

| Call | Body | Answer |
|---|---|---|
| `GET /api/explorer` | - | the view below without a search |
| `POST /api/explorer` | `{ "q": text, "limit": n (1-200, default 60) }` | the view; with `q` also `found` |

POST because the desktop shell passes no query string to the node. Same token as every app call (`X-Byte-Token`).

## Answer

- `me`: `account`, `name`, `node`, `balance`, `earned` (relaying), `paid`, `sent`, `received`, `price`, `relaying`
- `net`: `nodes` (known in the topology, with this one), `links` (open), `relays` (nodes with links that do not pause relaying),
 `exits`, `kbit_s` (bytes over all open links, sampled at each call, over the last up to 60 s; `null` until two samples are 2 s apart),
 `link_bytes`, `relayed_bytes`, `kinds` (ways of the open links), `online`
- `network`: `id`, `name`, `supply`, `tx` (the receipts this device still keeps, incl. genesis: the same number as status
 `receipts`; an adopted checkpoint folds older receipts into per-account sums, so the count differs from device to device and
 shrinks after a checkpoint — task 909d, G12), `checkpoint` (epoch of the adopted checkpoint, `null` without one), `waiting`,
 `accounts` (with a balance or a transaction); `null` and `ledger: false` without a ledger
- `tx`: newest first. Per row `id` (receipt fingerprint, 16 hex), `rid` (`from:counter`), `from`, `to`, `from_name`, `to_name`,
 `amount`, `kind` (`pay` | `relay` | `name` | `genesis`), `ref`, `t` (unix time or `null`), `status` (`confirmed` | `waiting`),
 `fee` (always 0: BYTE takes no transaction fee), `dir` (`out` | `in` | `null` from this node's view)
- `tx_mine`: the same, only rows with a direction
- `events`: the 40 newest events of this node plus the 20 newest round events, newest first (`t`, `type`, `text`, `amount`); after a
 restart the last ones come from the tail (512 KB) of `events.jsonl`.
 Since 0.130 (task 6329) the `round` events of the rule are part of it (`Round 66 settled (certified): 2 relay(s) on the closing
 list, …`, also empty, dead, stuck and replaced rounds), with `round` (number) and `how` (`certified` | `empty` | `dead` |
 `stuck` | `unstuck` | `healed` | `replaced` | `stake`); the «open» lines («no certificate yet …», repeated while a round
 waits) and the `self_certified` step right before a settled line stay out (`explorer.shown`), one line per round; once the network runs, rounds settled before its start (the log survives a restart from zero) stay out too. BYTE has no blocks, a settled round is what a chain would show as a block
 Since 0.140 (release watch run 5, task 0251) every settled round event ends with «· digest <12 hex>» and carries the full digest of the certified body in the field `digest`: two devices on one chain show the same digest for a round, `tools/fleet/divergence.py` compares them.
- `accounts`: up to 30 accounts by balance (`account`, `name`, `balance`, `tx`, `me`), the Genesis issuer left out
- `found` (with `q`): `accounts` whose key starts with `q` or whose device name contains it, and `tx` whose id or `from:counter` starts
 with `q`, whose reference contains it, or that touch a found account; newest first

## Kind, names and time

- Kind from the reference: `""` payment or gift, `note:<text>` payment with the payer's note (`POST /api/pay {note}`, up to 80 characters, signed into the receipt, shown in the History of both sides, 0.103), `name:x` / `renew:x` / `namefee:<record>` name fee to the rule account without a key (since 15.12.2026; burned there since 0.67, task 85c1; the Team fund before), `relay:<round>:<32 hex>` (fair network, `lottery.relay_reference`) or 32 hex characters alone relay settlement
 (an invoice reference, see `_send_invoice`), from the Genesis issuer: genesis allocation.
- Names: account → device name from the signed offers (topology), remembered in `explorer_seen.json` so a device that left keeps
 its name; the rule account («Round reward (mints, fees burn here)», since 0.67) and the older Team fund account are named.
- Time: a receipt carries no time. The node notes when it first heard each receipt (the ledger's `_record` is wrapped, `watch`
 after every new ledger) and keeps it in `explorer_seen.json` in the data folder (saved at most every 10 s). Receipts heard before:
 own payments get the time of the matching `sent`/`gift_out` event when all amounts match one by one; payments to me the next
 `received`/`gift_in`/`earned` event with the same amount, in the order heard. Otherwise no time (the app says "earlier").

## Tests

`python -m unittest tests.test_explorer -v`: genesis only, a payment PC → the laptop on both sides (kind, direction, status, time,
names), accounts and network figures, search by id, account and name, time kept across a save, the HTTP call, round events (7 tests).

## Kinds and exact amounts (0.65, task 27a7)

- `kind` «reward»: a receipt of the rule account (`reward:<r>`), with `fee_part` (units of it that came from fees, the rest is
  issuance, `docs/REWARD.md` §33, task e5bb) and with `role` from its chip: relay (drawn relays), confirm
 (stakers by stake), route (wage tickets paid out), start (equal shares at the start on networks before 0.89; since 0.89 every
 chip place holds a free place lot and gets role relay, `docs/REWARD.md` §18). `kind` «ticket»: a wage ticket into
 the rule account (`route:<r>`). Before, both showed as payments.
- Every amount has a text twin with the exact digits: rows `amount_text`, accounts and `me` `balance_text`, network
 `supply_text`.

- Since 0.67 (task 85c1): `network.supply(_text)` is the **circulation** (starts at 0, grows with every round, `Ledger.total_supply`), `network.max_supply(_text)` the cap of the network's rule (**none since 0.133: `null`**, the fine halving has no upper bound: 1 YB after 17.1 months, then 1 EB a round for ever; 1.585 ZB in 0.125–0.131, 21 YB in old networks; `Ledger.max_supply`); the app shows «In circulation» and, on a network without a cap, «No upper bound · 1 YB in 17 months, then 1 EB a round» instead of «Max supply». `/api/status` carries `max_supply(_text)` next to `total_supply(_text)`.
