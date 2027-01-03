# Prices: the receiver gets 100 %, a relay only its fee (`price:fee`); before 0.197 relay wage 100 % = 1:1, gateway 1:1 plus markup

## The price rule: the receiver gets 100 %, a relay only its fee (`price:fee`, 0.197, task 0d96)

owner 1.1.2027 19:12/19:13 (HART, «the core idea of BYTE, I wanted it this way from the start»): **whoever receives gets
100 %, every relay on the way gets ONLY its fee, paid by the sender on top.** The fee is a percentage of what passes
through the relay: of the bytes for data, of the amount for a payment.

| Example (one relay at 1 %) | receiver | relay | sender pays |
|---|---|---|---|
| a site of 100 MB at the host's price of 1:1 | 100 MB of BYTE (its own price on every byte) | 1 MB of BYTE (1 % of the bytes) | 101 MB of BYTE |
| a payment of 1000 BYTE | 1000 BYTE in full | 10 BYTE (1 % of the amount) | 1010 BYTE |
| a web page of 2 MB through a gateway | (the internet) | gateway 1 % of the bytes, each relay its fee | 20 kB of BYTE per 1 % |

- **A network rule, bound to the block like the unit.** A genesis whose name carries «price:fee» (`units.PRICE_TAG`,
  `fairnet.price_fee`, `fairnet new` writes it by default since 0.197, `--price wage` leaves it out) follows this rule; a
  block without the tag keeps the rule of the sections below (relay wage 100 % = 1:1 by default, gateway 1:1 + markup,
  flat payments), so a running network never changes its prices under its users. The start network of 31.12.2026 has no
  tag; the rule arrives with the reset of the start network (the same reset as the root lists). `units.apply(genesis)`
  sets `units.PRICE`, `pricing._rescale` derives `DEFAULT_WAGE` (1 %), `MAX_WAGE` (100 %: a fee above the data itself is a
  toll), `GATEWAY_BASE_BP` (0: the gateway is a relay and gets its fee alone) and `FEE_ONLY`; `/api/status` says
  `price_rule: "fee"` and the app's words follow («Your fee», «1 % · default», never «1:1»; byte-app `CNX.fee()`).
- **Data.** Nothing changes in the booking: every hop counts rate x bytes; the host's rate is its own (1:1 by default,
  `pricing.host_rate`), a relay's rate is its fee of 1:1 (`relay_rate`: 1 % = 0.01 BYTE per byte). What changed is the
  default and the gateway: `pricing.rate(markup)` is the markup alone, no 1:1 underneath (`gateway_default()` = 1 %).
- **Payments.** A payment counts as as many bytes as it moves whole BYTE (`pricing.pay_units(amount)`, rounded up, at least
  1), so every relay's fee is its percentage of the amount. The number stands in every layer of the onion (`bytes`) and in
  the header, every relay checks layer against header as always (`node._data`), and the **receiver refuses a payment that
  announces fewer bytes than its amount asks** (`node._destination`, reason `fee`, text `PAY_UNDERPAID`): only the receiver
  can read the amount, so the rule holds without trusting the sender (`tests/test_fee_rule.py`
  `test_4_a_payment_announcing_less_than_its_amount_is_refused`). `pay_quote(to, relays, amount)` and `POST /api/pay/quote
  {to, relays, amount}` name the fee for the amount (`unit` = the bytes it counts as, `rule`), the Send sheet asks again
  when the amount changes; `routes_for(type payment, amount)`, `_relay_can_pay` and the fee cap use the same number. The
  history packets of a first payment count the same bytes each (the cap of the Send sheet still bounds them). Honest limit:
  a relay learns the amount of a payment it carries to the whole BYTE (the fee is a share of it); until 0.196 it learned
  nothing (a flat packet). A contact request or a chat line over relays stays a small packet (`PAY_UNITS`).
- **Old configs.** A config of 0.76-0.196 wrote its wage 1:1-based. When the node joins a `price:fee` network
  (`pricing.adopt`, once, marker `price_rule: "fee"` in the config): 0 stays free, 1:1 (the factory setting nobody chose as a
  fee) becomes 1 %, «1:1 + m %» becomes m % (the part on top WAS the fee the owner meant), anything below 1:1 becomes 1 %;
  the same for the wage per way; the gateway fee was «on top» already and stays; the host price (the receiver) stays. A
  config born under the rule carries the marker from the start. Ceilings: fee 0-100 % (`FEE_MAX`), gateway fee 0-100 %,
  host 0-200 % as before.
- **What the round reward does not change.** The relay pot (`reward.py`, 80 % of the reward by receipted work) is split by
  weight, not by the rate, so the relay share of the issuance is the same under both rules; the name price
  (`nameprice.py`: seconds of the wage of ONE verified relay place from the round reward) reads the rule receipts, not the
  per-byte rate, so it is the same too.
- **Tests.** `tests/test_fee_rule.py` (13: the invariant receiver 100 % / relay fee for every fee and amount, defaults and
  ceilings, the gateway's rate, `pay_units`, the mapping of old configs, the texts, the tag in the block and on the command
  line, and three real nodes Visitor - Relay - Host on a tagged lab genesis: a page fetched over one relay at 1 % pays the
  host exactly 1:1 on every byte and the relay exactly 1 % of the same bytes, the visitor both; a payment of 1000 BYTE
  over one relay: receiver +1000, relay +10, sender -1010, the quote named 10; the relay at 2.5 % is quoted 100 for 4000;
  an understated payment is refused and nothing credited, the honest form of the same receipt is taken). Every older test
  below runs on untagged blocks and measures the rule before 0.197 unchanged.
- **How the wrong rule was built** (for the record, so it does not happen again): 11.12.2026 22:08 (commit 5fac3ec, the
  decision log 21:34/21:41) the relay price became «1:1 plus a markup»; 12.12. 08:52 (bf1a949) the default markup of 1 %
  sat ON TOP of 1:1; 17.12. 13:40 (124d53a, the decision of 12.12. 10:57 read as «100 % = 1:1») the wage model made 1:1
  the default again (14.12. 16:30 a turned the preselected «1 %» into 100 %). The 1:1 base for relays was never the idea;
  the 1 % was.

## The rule of the blocks before 0.197: relay wage in percent (100 % = 1:1), or free; gateway 1:1 plus markup

the maintainer's decision of 2026-12-11 (the internal decision log). Code: `mesh/pricing.py`, used by
`mesh/node.py` (offer, relay check, invoices, settings) and `mesh/route_selection.py` (route price and order).

| Part | Status | Evidence |
|---|---|---|
| A relay earns 1:1: as many BYTE as it relays bytes | ✅ working | `tests/test_relay_price.py` `test_1_one_to_one` (three real nodes on 127.0.0.1) |
| Factory setting: relaying off (`relayways.DEFAULT_ON = False`, config without `pause_relay` = paused) until the owner answers the app's first-start question; then the wage 100 % = 1:1 (`pricing.DEFAULT_WAGE`, W21; until 0.75 1:1 + 1 %) | ✅ working (node) | `test_factory_setting_relay_off_and_one_to_one`; app: byte-app `connect_test.js` (first start) |
| Relay wage = a freely chosen percentage of what is relayed (the maintainer's decision of 2026-12-12 10:57, in the node since 0.76, task 7bad; before only on the unmerged branch `wage-a72f`): 0 % free, 50 % = half a BYTE per byte, 100 % = 1:1, up to `MAX_WAGE` 200 % (0.182; until 0.181 the node took 1100 and the app slider 500) | ✅ working | `test_relay_rate_is_the_wage`, `test_6_half_wage_is_half_a_byte_per_byte` (three real nodes: R earns exactly 0.5 per byte), `test_relay_below_one_to_one_is_a_cheaper_route` |
| **Fine steps and a realistic ceiling** (0.182, task ce08, owner 31.12.2026 23:34: «100.05 %», steps of 0.1 / 0.01 %, a number field with − / + instead of the slider to 500 %): the wage and the gateway markup are kept in **basis points** (1 bp = 0.01 %, `pricing.BP` 10000 = 1:1) in `wage_bp`, `relay_way_wage_bp {way: bp}`, `exit.markup_bp`; the whole-percent fields `wage`, `relay_way_wage`, `exit.markup` stay next to them, rounded (`bp_to_percent`), so an app or node before 0.182 reads the same price to the percent, and an app that still sends `wage` / `markup` is understood as before. The rate in the offer is unchanged in kind (a whole number of units per byte, `rate_bp`): under «units:8» 100.05 % is exactly 100,050,000 units, so every node in the network already prices such a relay right (no protocol change); under the two-decimal rule a rate is whole percent and a fine wage rounds to the nearest percent. Ceiling `MAX_WAGE_BP` = 20000 (200 %) and `MAX_MARKUP_BP` = 10000 (100 % on top, the same 200 % in all): more is clamped, also in an old config that still carries 500 %; what OTHER nodes ask is not judged by it (the crawler's fairness line for hosts stays 1:1 + 1000 %, `crawler.FAIR_HOST_MARKUP`). Why 200: twice 1:1 is the most a lone relay can justify (battery, mobile data); the route choice takes the cheapest path, so in competition anything far above 1:1 never gets traffic, and where a relay is the only path a cap of 2x keeps a dead-zone hotspot from becoming a toll gate; 150 would leave no room for a mobile-data hotspot above the per-way default of 105 % | ✅ working | `tests/test_wage_fine.py` 13/13 (bounds, exact rates under eight decimals, rounding under two, migration of old configs, the ceiling clamps 500 %, one node: bodies of the new app, of 0.76 and of 0.75, wage per way, the gateway fee by `/api/settings` and `/api/exit`, restart); byte-app `tools/connect_test.js` (the field, the chips, the bodies) |
| **Earn for every visit** (0.193, task 37d2, owner 1.1.2027 16:01): the visitor price is charged. The app's browser reads a site of another device over the paid way (`/api/site/quote`, `/api/site/file` = request kind `site`, the crawler's way since 0.55): the host gets its rate per byte delivered, the relays their wage, the visitor pays per byte; asked once per site before the first page («About N BYTE for this site · Load»), nothing asked at 0; a page fetched again within 10 min comes from the visit cache (no second payment); a copy on the own device (own site, full copy) costs nothing. The host's Share flood hands out no piece of a priced site (the owner's other devices excepted). | ✅ working | `tests/test_visitor_pay.py` 4/4, byte-app `tools/hosting_test.py` |
| **Hosting, what visitors pay** (0.182, task ce08, owner 1.1.2027 00:42): cfg `host` {wage_bp, wage, free} in the wage unit (`pricing.host_bp_of` / `clean_host` / `host_rate`), 1:1 by default (a visitor pays as many BYTE as the page sends bytes), 0 = free, up to 200 % like the relay wage, set by `POST /api/settings {host: {wage_bp \| wage \| markup, free}}`, reported in `/api/status` `host` (`wage_bp`, `wage`, `free`, `rate`, `sites`); an old block {markup, free} reads as 1:1 + markup. The same field in the app (Browse > Publish, «Visitors pay»). NOT in this version, follow-up (owner 00:43 / 00:44): a negative price (the site pays the visitor), the site carrying the relay fees at 0 or below, pay once per content hash per visitor (a repeat visit free from the local copy, a changed page only its changed parts), payout at most once per visitor and page version, and the bot guards (daily budget of the site, a cap per visitor / device and day, payout only to devices with a checked chip) | ✅ working | `tests/test_wage_fine.py` `HostPrice` 3/3 (model and migration, settings and status, restart), `test_guestweb.py` 5/5 (the guest page sells a copy at the host rate, free hands it out) |
| Wage per way: `relay_way_wage {way: %}`, the offer carries `way_prices {way: rate}`, a relay is paid by the way the request came in over | ✅ working | `test_price_per_way` (route choice), `test_5_price_per_way_is_paid_by_the_way_in` (three real nodes: 120 % over Wi-Fi, 1:1 when only Bluetooth is dearer) |
| Old unit still understood: `markup` m (1:1 + m %) = wage 100 + m, in configs (`pricing.migrate`) and from an app of 0.75; 110 % = 1.1 times | ✅ working | `test_old_configs_migrate`, `test_2_ten_percent_is_one_point_one_not_ten_times` |
| Completely free (below 1:1, i.e. nothing), e.g. an open hotspot | ✅ working | `test_3_free_relay_costs_nothing` |
| Sharing the internet (exit, gateway): 1:1 plus markup, default 1 % on top, not free; on from the factory while relaying is on (0.84, `GATEWAY_DEFAULT_ON`, `tests/test_gateway_default_on.py`) | ✅ working (`test_gateway_default_one_percent_on_top`, `test_internet_transport` `test_status_and_switches`) | `tests/test_mesh.py` `test_1_web_over_two_hops_cheapest`, `test_7_free_internet_direct_only` |
| One unit in app and node (the app shows and sends the wage in percent, the node announces it as the rate) | ✅ working | byte-app `tools/connect_test.js` (wage body, wage per way); node accepts `wage`, `markup` and the old `price` |
| Route choice prefers cheap relays nearby; the user picks "Cheapest" or "Offline" | ✅ working | `tests/test_relay_price.py` class `RouteChoice` |
| Payments are a small packet at a flat price: a receipt onion counts as `PAY_UNITS` = 1 byte for every relay, reply included; at 1:1 one BYTE per relay, with 1 % on top 1.01, free relays nothing; direct = free | ✅ working | `tests/test_payment_fee.py` 9/9 (four real nodes: gift of 1000 costs 0 / 1 / 2 BYTE with 0 / 1 / 2 relays, each relay's ledger +1; the route preview names the same fee; a 6 kB onion that claims the flat price is refused by the relay; a big payment pays by size); measured before/after (internal test notes)|
| Over relays the destination layer of a payment carries no device id (option A); the event text says what the device saw («direct from X (its address seen)» / «over relay X (sender device hidden)») | ✅ working | `test_payment_fee.py` tests 1-3 (`seen_log.sender` None behind a relay) |
| A payment never becomes expensive because of its confirmers' certificate (task 1fe5, 2026-12-17): the certificate grows about 420 B per vote, from about six votes the onion no longer fit `PAY_MAX` and the payment was priced by size (12 votes, two relays: 13,806 BYTE instead of the 2 BYTE the Send sheet showed). It now travels with the receipt only while the payment stays flat (`request(flat_only=True)` raises `NotFlat` before anything is sent or booked); otherwise the payment goes without it and the certificate reaches the recipient by free gossip | ✅ working | `test_payment_fee.py` `test_9_a_big_certificate_never_makes_the_payment_expensive` (fails on the old code with cost 13806.0) |
| A payment never becomes expensive because of its history either (task 6246, real devices 2026-12-19): when the recipient misses part of a TPM purse's history (`offline` / `coverage`), the receipt went again with the whole history in one onion; 1 BYTE PC -> phone with «1 relay» carried 18 old receipts (14.8 kB) and cost 14,992 BYTE, the relay got 14,991. Now the history goes in as few packets as needed, each small enough for the flat price (`request(probe=True)` finds the longest part that fits, `flat_only=True` sends it), money received first, then the purse's own numbers in order; the payer stops as soon as the recipient accepts. Each packet costs the flat fee (that payment now: 1 + about 6 packets, about 7 BYTE instead of 14,992); a single receipt too big for any packet spreads by free gossip; `stat.history_packets` counts the extra packets | ✅ working | `test_payment_fee.py` `test_10_history_over_a_relay_stays_at_the_flat_price` (18 receipts over one relay: 7 flat packets, 7 BYTE; on the old code one 15,263 B onion priced by size) |
| The announced onion size is its real size (before: +64 bytes of slack every relay charged for) | ✅ working | `test_payment_fee.py` `test_5_announced_size_is_the_real_size_without_flat` |
| Rust core (`byte/src/node.rs`, `set_price`) | 💡 planned | still a whole price per byte; not used by the devices (they run this Python node) |
| **What the Relay page shows as earned is the relay's own margin** (0.97, task e4bf): the node's `earned` counter holds every receipt that answered an invoice, for a relay in the middle that includes the next hops' money (the sender promises each relay the next hop's price plus its wage; with the default three relays the first one showed three times its wage). The node books the relayed part of its debts (`onward`) and counts what it pays on from it as `forwarded`; `relay_state()["income"]` = {earned, forwarded, net} and the app shows net (`ui/home.js EARN`) | ✅ working | `tests/test_relay_income_net.py` 2/2 (A–R1–R2–T, R1 at 50 %: balance +50 x bytes, `earned` 150 x bytes, `forwarded` 100 x bytes, net = balance) |
| **A gateway that cannot reach the internet never strands the browser** (0.97, task e4bf): the exit in the offer says `up` (TCP to 1.1.1.1 AND a name lookup every 20 s, `Node.internet_check`, a change is announced at once); an exit with `up: false` is left out of the route choice while another remains; a gateway that answers «cannot reach» (`internet_exit.unreachable`: no DNS, no uplink) is remembered (`exit_bad`, `EXIT_BAD_S` 10 min) and the page is fetched over the next gateway in the same call; a gateway picked by hand is still asked | ✅ working | `tests/test_gateway_fallback.py` 4/4; real: the laptop's cheapest route landed on a Linux phone with a route but no DNS («[Errno -3] Try again» on every page, 22.12.2026) |

## The rate

- The node announces one number in its offer, `price` = the **rate** in hundredths of a BYTE per relayed byte; for a
 relay that is its wage in percent: `0` = free, `50` = half a BYTE per byte, `100` = 1:1, `110` = 1.1 times. Since 0.76
 1-99 are valid (below 1:1, decision 12.12. 10:57); `route_selection.price_ok` skips only negative or non-whole rates.
- The owner sets only two things (`POST /api/settings`): `wage_bp` (basis points, 0 to 20000 = 200 %, 0.182; an app before
 0.182 sends `wage` in whole percent, 0 to 200) and `relay_free` (keeps the wage for later); for the exit `exit.markup_bp`
 (0 to 10000 = 100 % on top; older apps `exit.markup`) and `exit.free`. The node derives `price` and
 `exit.price` from them (`pricing.sync`). An app of 0.75 sends `markup` m: the same price as the wage 100 + m. An older
 app that still sends `price: 10` or `exit.price: 10` means a markup of 10 % (bug W2: before, the node took this as 10 BYTE
 per byte, ten times the data). `/api/status` and `relay` report `wage` and `way_wage` (no `markup` since 0.76) and, since 0.182, `wage_bp` and `way_wage_bp`.
- Defaults: relay off until switched on, then 100 % = 1:1 (a config without `wage`, `markup` and `price`; older configs
 keep their price: markup m becomes wage 100 + m). Wage per way: `relay_way_wage` (`POST /api/settings
 {"relay_way_wage": {"hotspot": 105}}`, `null` = the general wage again; an old app's `relay_way_markup` is turned into
 it); the node writes `way_prices` (only the ways that differ) and announces them in its offer; the
 route price and the onion promises take each relay's rate for the way it is entered over (`route_selection.hop_rate`,
 the way as that relay names its link, offer `links[].way`). Internet sharing (the gateway) is not free since 11.12.: 1:1 + 1 % by default
 (`pricing.GATEWAY_MARKUP`), the markup is put on top and never taken off; the user pays everything, the gateway and
 every relay in between, and picks the route «fast» or «cheapest». The app shows this as a slider in the role «Share
 internet» and sends the markup with every switch-on, so an exit that was free from the old default becomes
 1:1 + markup. Since 0.84 (owner 21.12.2026 17:36) the exit is ON from the factory: a config without `exit` gets
 `pricing.gateway_default()` (`active` true, 1:1 + 1 %), it works only while relaying is on (`Node.exit_on`), and a saved
 `exit.active` (the owner's «BYTE only») is never touched. The node still takes an explicit `free` (tests, older apps). The switch `free` (app "Share for free") makes relay and exit free and restores the previous choice when off.
- Old configs (only `price`): the number is read as a markup (wage 100 + it); an old relay price 0 was the default and becomes 1:1; an
 old exit price 0 was "share for free" and stays free (`pricing.migrate`, at every start, changes nothing a second time).

## Booking

The route price is the sum of the rates of the relays plus the destination's rate (exit or page; a direct neighbour
as the destination of a chat or payment costs nothing). Each hop counts rate x bytes for its neighbours in hundredths.
Since 0.36 a hundredth of a BYTE **is** the ledger unit (`mesh/units.py`, 1 BYTE = 100 units,
[UNITS.md](UNITS.md)): a count is an amount, no rounding anywhere. An invoice asks the whole count as soon as it reaches
the smallest receipt (1.00 BYTE = 100 units, `pricing.invoice_units`); below that it waits for the next invoice. A receipt
that the relay can only hold as an offline payment (payer without a chip, too few witnesses) answers its invoice all the same:
it waits in the ledger until it is secure, and the next invoice bills only the new debt (task 4de8; before, the relay billed
the waiting amount again and its receivable only grew, while the debtor never pays more than its own count). Balance
checks compare the own balance (units) with these counts directly. `GET /api/status` shows `receivables`, `payables` and
`relay.earned` in BYTE (floats, display only); `balance`, `amount` fields and prices are whole units.

**Gross and net (0.97).** `counters.earned` is gross: every receipt that answered one of my invoices. A relay in the
middle invoices the previous hop for its own wage PLUS everything it owes the next hop (the sender promised z[i] =
rate[i] + z[i+1] per byte), so its gross receipt holds the next hops' money. `onward[next hop]` keeps how much of my
debt to a neighbour is such relayed money (booked with the request and with every reply part); when I pay that
neighbour's invoice, `min(amount, onward)` goes into `counters.forwarded`. `earned - forwarded` is the margin = wage x
bytes, what «Relay for others» shows as earned today / 7 days / in total (`relay.income` in `/api/status`). A gateway or
host (the last hop) passes nothing on: net = gross. Own requests over a neighbour are own spending (`paid`), never
`forwarded`.

**What was passed on and what runs right now** (0.105, task 451b, owner 23.12.2026): `relay.live` in `/api/status` = {bytes, requests} in total (the counters `relayed_bytes` / `relayed_requests`, kept over restarts), `rate` = bytes passed on per second over the last `RELAY_FLOW_S` = 10 s (`node.relay_flow`, request and reply parts), `open` = relay circuits still open. The «Relay for others» page shows «Right now» (rate and running transfers) and «Passed on in total» with the net earnings from `relay.income`. Test: `tests/test_relay_income_net.py` test 3.

**Where the earnings come from** (task 909d, owner 23.12.2026 12:18: «klar getrennt sichtbar, woher Verdienst kommt»):
`earn` in `/api/status` tells four sources apart, each `{total, today, week}` as digit strings in units (exact above
2^53): `relay` = the wage for passing on data in the mesh, `reward` = the round reward of the chip place (place lot,
rule receipts with the roles relay / route / start, `rounds.paid_periods`), `gateway` = the exit to the internet,
`stake` = the stakers' share (role confirm); `hosting` (own pages, sites, programs, search, live, shared files) is a
fifth value the app shows only while it is not 0; `total` = all five. How gateway and hosting are told apart from
relaying when every hop is billed the same way and the receipt carries no role (`relay:<round>:<hex>`): the node notes
in `Node._destination` how much of its receivable to a neighbour came from SERVING a request (`web`/`tcp` = gateway,
`page`/`site`/`search`/`app`/live/files = hosting; `mesh/earnings.py` `serve`), and when a receipt settles that
neighbour's invoice (`_payment_received`) it books the money gateway first, hosting next, the rest is relaying
(`settle`, the same order rule as `onward`/`forwarded` on the paying side); `relay` = `relay.income.net` minus the
gateway's and the host's totals. **Relaying today / this week** (task 4c8f, 23.12.2026): every `state()` notes where the
net counter `earned - forwarded` stands (`note_net`, per local day its start and last value in `earn_days.json`), so
today = what the counter grew by today minus today's gateway and hosting parts, whichever path the money took (a
receipt that settled an invoice, an update copy paid for; money paid on lowers it again). Until 0.106 only `settle()` and
`forwarded()` fed the bucket and the PC showed «Relay 8.91 kB today» under a hero of 24.16 MB. The app's hero (earned
today / 7 days / in total), the Home card and «Earned from» read `earn.total` and the rows of this block: one source.
Day buckets are local calendar days, kept 14 days (a node shows today / 7 days from the day it got this code on). The `earned` event carries `gateway` / `hosting`
(units) and says «for the internet exit» / «for pages»; the explorer row of such a receipt gets `source`. Honest
limits: income before this version is all `relay` (no split exists for it); a receipt that answers one invoice for
both relaying and the exit is split by the order rule, not by the bytes of each request; nothing changes in prices,
invoices or receipts (display only). Event texts (`invoice_out`, `paid`, `earned`) carry the amount in the byte form
(`units.fmt_amount`: «3.2 kB», task 4c8f), the `amount` field stays units. Test: `tests/test_earn_sources.py` (5: split
rule, days from the net counter and the file, rounds by day, real nodes U–R–G/D: G earns gateway only, D hosting only, R relaying only).

What a relay refuses (task 61b2, 17.12.2026): a promise or a price for the next hop below 0 (a negative `relay_price`
passed the price check with a promise of 0: free relaying and a negative debt to the next hop), and a `bytes` count below
the real size of the onion it got (outside the flat payment price, `bytes` is what every hop charges for; 10 announced
for 50 kB made a big onion cost like a tiny one). The reply of a circuit is capped at the largest reply the sender
promised (`node.reply_cap(max_reply)`: the plain limit, 16 bytes per part, 1 kB for a refusal): beyond it the relay
ends the circuit and tells the sender, and the sender stops reading, so nobody owes a next hop for bytes nobody promised.
The exit's own upstream follows the same promise since 0.130 (security audit 6373 E7, task 3812): a page request may
pull at most 8 × `max_reply` from the internet (floor 4 MB, ceiling 32 MB), since only the reply is paid; see
`docs/INTERFACE.md` «Internet exit».

## Route order

- **Cheapest** (default): lowest rate; at equal rate the route with separated sender/destination, then fewer hops
 (nearer), then the faster one. Every relay adds at least 1:1 unless it is free, so one cheap relay nearby beats a long
 chain, and a free relay beats any paid one.
- **Offline**: never over the internet (the checkbox is forced off), then separated, rate, hops, time.
- **Fast**: shortest time, then rate.
- Fairness (7 %) picks a less used relay only within 25 % of the best rate (`FAIR_PRICE_FACTOR`).

## Consequence

At 1:1 a relayed byte costs one BYTE: a 20 kB page through one relay costs about 20,000 BYTE. A sender without balance
can reach direct neighbours and free relays only. Test network 3 (14.12.2026) holds 10^25 BYTE = 10^27 units
(`mesh/testnet.py`, `mesh/units.py`; variant B of report 333a: enough for ten years of worldwide use).

## Payments: a small packet at a flat price (2026-12-12)

**Finding (task 0c2c, decision «also check the fee»).** A gift of 1000 BYTE cost 1302 BYTE over one relay and 3082
over two. That was no unit slip and no double count: every relay took exactly 1:1 for the onion (1181 B request + 121 B
reply = 1302 bytes, each of the two relays 1541). A payment onion is about 1 kB (receipt 414 B as JSON with hex keys and
signature, destination layer 835 B with reply key, sender id and proof, 48 B per sealed layer) and the rule «one BYTE per
relayed byte» made the packet dearer than the money in it. Besides, every onion announced 64 bytes more than it had
(`len(build(0)) + 64`), which every relay charged for.

**Rule since 12.12..** A payment counts as `pricing.PAY_UNITS` = 1 byte for every relay, the reply
included: the sender promises `rate x 1`, each relay keeps its own rate for one byte (1:1 = 1 BYTE, 1:1 + 1 % = 1.01, free =
0; an invoice waits below 1.00 BYTE, since 0.36 in units of 0.01), the route preview (`routes_for`, type `payment`) and the app's Send sheet
show the same number. Direct neighbours stay free; over the internet (at least 2 relays) a payment costs about 2 BYTE.

| Gift of 1000 BYTE, relays at 1:1 | before (0.12) | after |
|---|---|---|
| 0 relays (direct) | 0 | 0 |
| 1 relay | 1302 BYTE (1181 + 121 bytes) | 1 BYTE |
| 2 relays | 3082 BYTE (1541 per relay) | 2 BYTE (0.2 % of the amount) |

Measured 12.12. with four real nodes on 127.0.0.1, ledger balances after the invoices (assistant
`reports/byte-ueberweisung-relay/vorher.txt`, `nachher.txt`).

**How the relay protects itself.** The sender marks the frame `flat` and announces `bytes` = 1; a relay accepts that only
if the packet really is small: at most `PAY_MAX` = 4096 bytes and a reply of at most `PAY_REPLY_MAX` = 1024 bytes
(`pricing.flat_ok`, `node.pay_max`), otherwise «not a small packet». A TPM purse's history never goes in one big onion:
the payment goes without it first, and only when the recipient misses a part does the same receipt go again with the
history, split into flat-sized packets (one flat fee each, task 6246); a certificate that does not fit is left out and
spreads by gossip (task 1fe5). `request()` without `flat_only` still prices a too-big onion by size; `pay` never sends one.
Fair share per link still
counts the real bytes. Accepted trade-off: a changed sender could label a short chat as a payment and relay it for about
1 BYTE instead of about 1000; a relay cannot look inside the onion. The gain is tiny and fair share caps the volume.

**What else changed with it.** The announced onion size is its real size (two rounds settle the digits of `bytes`). Over
relays the destination layer of a payment carries no device id and no proof (`hide_sender`): the receipt names the paying
account anyway, the device stays behind the relays. The event text no longer says «sender anonymous» but what the device
saw: «direct from X (its address seen)» or «over relay X (sender device hidden)». The relay rate itself is still measured
with a chat message (`tests/test_relay_price.py`, `tests/test_hub.py`), a payment is a flat small packet.

## Host rate (2026-12-12)

A node that hosts sites takes its host rate for every byte it delivers from them (crawler, browser): cfg `host`
`{"markup": %, "free": bool}`, standard 1:1 + 0 %, announced in the offer as `host.rate` (same units as the relay rate).
The route to a site costs the relays' rates plus the host rate (`routes_for` type `site`). Open: the maintainer's rule of
11.12. «direct = free, only who carries foreign data is paid» against 12.12. «bytes come to those who relay and
those who host» (decision log W14): today the host is paid also by a direct neighbour.

## Credit policy, destination price, offer size (25.12.2026, task dc24)

Three audit findings in the relay path; none changes a money rule (wage = bytes x own percent, flat payment class,
random chip relays). They bound what a node gives away of its OWN resources.

**Unpaid invoices stop the relaying.** Invoices are post-paid. Until 0.116 a neighbour that never answered them was
relayed until `max_unpaid` (10^9 BYTE: about a gigabyte per neighbour and key at 1:1). Now the node notes per neighbour
when its debt was first invoiced (`unpaid_since`, `Node._send_invoice`); a receipt that brings the debt under one invoice
clears the note (`_settled_mark`). A neighbour whose note is older than `INVOICE_WAIT_S` (60 s; an honest payer answers
within seconds, a certificate takes about 4 s) gets «unpaid invoice» for every new onion (`_relay`) and request
(`_destination`) until it pays; while refusing, the invoice goes again every `REINVOICE_S` (5 s). After `UNPAID_FORGET_S`
(5 min) the unpaid rest is written off for this decision only (`debt_floor`): a debtor that restarted lost its own count
(`payable` is memory) and could never pay it, and must not be shut out for ever; the books keep the debt and
`max_unpaid` stays the hard bound. Its default is now 10^8 BYTE (config value, was 10^9): the promise covers the largest
allowed reply (a page of up to 8 MB times the rates of the whole chain), so 10^7 would refuse every page. Open invoices
are not counted: they overlap by design (each bills the whole debt). Honest limits: a neighbour that pays its invoices in
full but keeps requests flowing without pause can see one refusal after 60 s until its receipts catch up; a neighbour that
pays nothing gets about one minute of relaying per five, up to `max_unpaid` in total. Free relays (rate 0) invoice nothing
and refuse nothing. Test: `tests/test_audit_dc24_relay.py` `UnpaidInvoice` (three real nodes).

**Uncovered payments do not pay down (26.12.2026, task 604e).** A relaying receipt the ledger holds as an offline
payment answered the invoice whatever its state, so a payer on a forked view was relayed on credit for ever (22.12.: the
laptop held 50 receipts of phone «Phone A», about 154 MB, money no confirmer had ever seen; task 5874). Now a receipt
whose `Ledger.waiting_state` is «uncovered» (a checkpoint is held and the payer's base plus list do not cover it, the
same test as `pending_in` and `vote_for`) still answers the invoice (no double billing, task 4de8) but does not clear the
note: it is kept in `uncovered_in`, and `_unpaid` refuses that neighbour at once, without the 60 s and without the
5-minute write-off, while one such receipt waits; the node tells it once («Relaying for X stopped: its payments are not
covered in the network»). A receipt that becomes secure or covered pays down as usual and the neighbour is served again;
one the ledger drops (for instance below a new checkpoint's base) goes back into `receivable` and follows the ordinary
rule above. An ordinary offline payment (covered, certificate still missing, or a network without confirmers) pays down
as before, so offline use is not refused. Own credit policy of the relay, no money rule. Test:
`tests/test_relay_uncovered_604e.py` (5).

**Every destination checks the promise against its price.** Until 0.116 only the internet exit compared `promised` with
its price («Promise below my exit price»); a changed client promised 0 to a page, a site, a program, a search or a live
channel and got the content free (verified: a service at 100 served for 0). `Node._dest_want` computes what the honest
sender promises as `dest_price` (routes_for: exit price, service price, host rate for site / app / search, the channel
rate for a live pull; 0 for payments, messages, update pieces and shared files) and `_destination` refuses below it with
«Promise below my price» before anything is fetched or booked. Test: `DestinationPrice`.

**Offers have a size.** `offer_shape_ok` bounded only `links`; a 4 MB signed offer was stored and re-gossiped by every
node at every `seq`. Now an offer above `OFFER_MAX_BYTES` (64 kB canonical, about 590 links) is neither kept nor passed on
(`_take_offers`), and `services`, `popular`, `members`, `live`, `relay_kinds` hold at most `OFFER_LIST_MAX` (200) entries,
`way_prices` at most `OFFER_WAYS_MAX` (50). Also in this task: a `vote_ask` above 64 kB is answered but not forwarded, and
the address / name query dedupe makes room oldest-first instead of stopping every query after 2000 ids (`QUERY_SEEN_MAX`).
Tests: `OfferSize`, `Queries`.

**Invoice side.** The debtor pays only the creditor's own account (never the rule account) and only a relaying reference
(`relay:<round>:<nonce>`; a `note:` or `route:` text dictated by the creditor is refused, `_invoice`). A relay whose send to
the next hop fails undoes its booking and tells the sender («next hop not reachable») instead of leaving the debt and a
120-s wait. Tests: `InvoiceReference`, `RelaySendFails`.
