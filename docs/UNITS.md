# Units, decimals and the issuance

Two money rules of a network live in its genesis NAME (so in its network id, like `payout:whole`, `lot:place`, `seed:chip`,
`stake:live`): **the unit** and **the issuance**. A node reads both when it opens its ledger (`units.apply(genesis)`) and
re-derives every constant that follows from them; a network made before stays exactly as it was (its name has no tag), so
nodes of any version mint and count the same on one network, and no running network is ever changed under its users.

| Tag in the name | Rule | Since | Without the tag (generalprobe 7 and older) |
|---|---|---|---|
| `units:8` | **1 BYTE = 100,000,000 units**, eight decimals like satoshi and bitcoin (owner 25.12.2026 14:27 «Ok mach 8 stellen», task 44bc) | 0.122 (every block `fairnet.make` cuts) | 1 BYTE = 100 units, two decimals (14.12.2026, task 9914) |
| `supply:halving:32EB/20000/1YB/1EB/1000s` | rounds of **1000 s**, an **era of 2×10^7 s = 20,000 rounds** (231 days); a round pays **32 EB** (era 0), **16 EB** (era 1), **8 EB** (era 2, each the exact half of the one before) **until exactly 1 YB = 10^24 BYTE is minted** (after 45,000 rounds = 17.1 months; a round that would pass the line is cut to the rest), then **1 EB = 10^18 BYTE a round for ever** (31.5 ZB a year, about 3 % of 1 YB a year, falling slowly), never 0, **no upper bound** (`max_supply` is `null`, no total; owner 26.12.2026 20:11, tasks 2b49 + 8990, `docs/REWARD.md` §37) | 0.133 | the 2^80 rule below, or the older ones |
| `supply:2^80/2^16` | **2^80 units a round** (12.09 PB at eight decimals), **halved every 2^16 = 65,536 rounds** (455.1 days) by an integer shift, every halving exact, 81 eras down to one unit (main payout about 10 years: 40 % after one year, 89 % after four, 99.6 % after ten, then a very long tail of minimal remainders, last unit after about 101 years), **total 2^16 × (2^81 − 1) = 2^97 − 2^16 = 158,456,325,028,528,675,187,087,835,136 units ≈ 1.585 ZB** (owner 25.12.2026 23:29, task 0a10, `docs/REWARD.md` §29) | 0.125 | `supply:2^82/2^16` (blocks of 0.122–0.124, task 44bc, §26): the same rule with 2^82 units a round, 6.338 ZB; no tag: 50 EB a round, halved every 210,000 rounds, one unit a round after the halvings until exactly 21 YB (16.12.2026, task 85c1) |

The smallest receipt is **1.00 BYTE under both unit rules** (`units.MIN_RECEIPT`: dust guard, relay invoices wait below it). The
`supply:2^80/2^16` and `supply:2^82/2^16` rules count in units, so they need `units:8` (`fairnet.make` and `fairnet.check` refuse
the mix).

## Why eight decimals and this issuance (25.12.2026)

> The issuance below is the **2^82 rule of 0.122–0.124** (kept as a valid tag). Since 0.133 the default is the **fine halving with a tail** (eras of 2×10^7 s, a round pays 32 EB, 16 EB, 8 EB until exactly 1 YB is minted, then 1 EB for ever, no upper bound, tag `supply:halving:32EB/20000/1YB/1EB/1000s`, REWARD.md §37). 0.125–0.132 the default is **2^80 units a round**
> (owner 23:29), a quarter of every amount below: 12.09 PB a round, 1.74 EB a day, 635 EB in the first year, 81 eras, 1.585 ZB in
> all. The full table is in `docs/REWARD.md` §29.

The analysis of 25.12. (assistant `reports/byte-menge-rechnung-22fb.md`) found the homage schedule (21 YB, 50 EB a round) about
300 times the yearly traffic of the world (ITU 2026: about 9.2 ZB a year) with a relay price of one BYTE per byte. Eight
decimals make a smaller amount divisible enough for every price (a relay at 1:1 earns 10^8 units per byte, 1 % of 1:1 is
still 10^6 units); the power-of-two issuance halves without any remainder, and 2^82 units a round over 2^16 rounds an era
puts **2.54 ZB into the first year (about 28 % of the traffic of the world)**, 99.6 % of the total after ten years; the
last era (one unit a round) ends after 83 eras (about 103 years). Per person (8.2 billion): about 770 GB of BYTE.

| Power-of-two rule | Value |
|---|---|
| Round | 600 s (10 minutes, 144 a day, 52,560 a year; unchanged) |
| Era | 2^16 = 65,536 rounds = 455.1 days; era 1 begins 2.4.2028, era 2 1.7.2029, era 3 30.9.2030 |
| Era 0 reward | 2^82 units = 4,835,703,278,458,516,698,824,704 units ≈ 48.357 PB a round; 6.96 EB a day; 2.54 ZB in 365 days |
| Total | 2^16 × (2^83 − 1) units = 6,338,253,001,141,147,007,483.51537152 BYTE ≈ 6.338 ZB (99 bits; u128 and Python `int` fit, a JSON number does not) |
| Minted after 1 / 4 / 10 years | 40.1 % / 88.8 % / 99.6 % |
| Last minting round | 83 × 65,536 − 1 = 5,439,487 (about 103 years after round 0) |
| Exactness | each era's reward is a power of two, `sum(2^82 >> k) = 2^83 − 1` to the unit, no tail round needed (`reward.SCHEDULE_TOTAL == reward.TOTAL`) |

`python -m mesh.fairnet new "HEADLINE" --out FILE` cuts a block with `units:8 | supply:2^80/2^16` (and the four older tags);
`--supply 2^82` cuts the block of 0.122–0.124, `--units 2` and `--supply legacy` a lab block with the old rules.
`python tools/supply_check.py` prints the schedule of all three rules.

## Where the unit lives

| Rule | Where | Status |
|---|---|---|
| Every amount (ledger, receipt, API field, stored value) is a whole number of **units**; the unit is the network's: `units.UNITS_PER_BYTE`, `units.DECIMALS`, `units.MIN_RECEIPT` follow the genesis (`units.apply`, `units.decimals_of`); dependent constants re-derive through `units.on_change` (`reward.TOTAL`, `lottery.PLACE_LOT`, `notary.MIN_STAKE`, `pricing.RATE_BASE`, `shares.PRICE_STEPS`, `contacts.MB`, `livestream.INVOICE_MIN`, `apps.CEILING_UNITS`) | `mesh/units.py`, `balance.Ledger.__init__`, `node.Node.__init__` | ✅ `tests/test_units.py`, `tests/test_fairnet.py` |
| The apps read the unit from `GET /api/status` `unit` {`per_byte`, `decimals`, `min_receipt`, `rule`, `supply`} (`UNIT.apply` in `ui/unit.js`, called by `core.js` on every status; remembered in `localStorage`) and show amounts in byte units: B, kB … YB, at most two decimals from 1 kB on, every non-zero decimal below («0.00000001 B»); typed amounts become units (`toUnits`), a digit string above 2^53 (`int()` in the node reads both) | byte-app `ui/unit.js`, `ui/core.js`, `ui/sendbyte.js` | ✅ `tools/units_test.js` (123 checks, both rules) |
| **Smallest receipt 1.00 BYTE**: `Ledger.pay` refuses less, `_check_format` treats a smaller receipt as malformed (also from gossip), `Node.pay` says «The smallest amount is 1.00 BYTE»; relay invoices wait below it (`pricing.invoice_units`) | `balance.py`, `node.py` | ✅ `tests/test_units.py`, `tests/test_relay_price.py` |
| The relay rate is **units per relayed byte**: 1:1 = `pricing.RATE_BASE` = `UNITS_PER_BYTE`; a wage stays whole percent (`relay_rate(50)` = half of 1:1), route prices add up without rounding; under the legacy unit the rate is the percent itself | `pricing.py`, `route_selection.py` | ✅ `tests/test_relay_price.py` (`EightDecimals`, `Model`) |
| Prices in units: hosting steps Free / 1 / 5 / 10 BYTE, name fees in seconds of relay wage (10^5 / 10^6 / 10^7 by length) × the wage of a relay place (`mesh/nameprice.py`), friend-request fee default 10 MB = 10,000,000 BYTE, core-API ceiling 10^12 BYTE, welcome gift from the config in BYTE | `shares.py`, `names.py`, `contacts.py`, `apps.py`, `webgate.py` | ✅ |
| Text twins: a JSON number is exact in JavaScript only to 2^53 (about 90 MB of BYTE at eight decimals): `balance_text`, `total_supply_text`, `max_supply_text`, `amount_text`, `paid_by_role`, `locked_text`; the app counts in BigInt | `node.py` status, explorer, rounds | ✅ |
| Test network 3 (developer option): `BYTE-testnet-3 2026-12-14`, 10^25 BYTE = 10^27 units on the Genesis account, no tag: two decimals and the legacy issuance | `mesh/testnet.py` | ✅ `tests/test_units.py` `TestnetThree` |
| Rust core (`byte/src`): `Amount = u128`, `UNITS_PER_BYTE`/`MIN_RECEIPT` constants still say 100 | byte `src/balance.rs` | 🔧 constants only, not network-bound yet |

## History

- **14.12.2026 (task 9914, 0.36), decision 19:42 «Make enough, so that there will still be enough in ten years»:** 1 BYTE =
  100 units, smallest receipt 1.00 BYTE, test network 3 with 10^25 BYTE; W23 (hosting price in thousandths) fixed.
- **16.12.2026 (task 85c1, 0.67):** circulation from 0, minted by the round reward up to exactly 21 YB (50 EB a round, 210,000
  rounds, tail of one unit); **0.65 (task 27a7):** display in byte units B … YB.
- **14.12.2026 (task 5733) worldwide check** (`tools/supply_check.py`): 21 YB in units = 91 of 128 bits, demand scenarios of
  ten years 0.0004 % / 0.04 % / 32 % of 21 YB, rounding exact, JS needs text twins. **Variant «power of two» (task d79a)** was
  examined then (2^72 a round, 8-year halving) and not decided; the rule of 25.12.2026 is its descendant with yearly halving.
- **25.12.2026 (task 44bc, 0.122):** eight decimals and the power-of-two issuance as network rules (this page).
