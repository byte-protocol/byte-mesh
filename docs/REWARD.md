# Round reward: the fair distribution of the genesis (Bitcoin homage)

*Status levels as in the [README](../README.md#status-levels). decision of 14.12.2026 «Ich will Bitcoin. Fair.»,,, «3. Januar bleiben wir». Plan and open points: byte `docs/GENESIS-DISTRIBUTION.md`. Nothing here is
online, nothing is real money.*

| Piece | Level | Evidence |
|---|---|---|
| Schedule, a rule of the network (§26/§29): with «supply:2^80/2^16» in the genesis name (every block since 0.125, task 0a10) 2^80 units a round (12.09 PB at eight decimals), halved every 2^16 = 65,536 rounds (455 days) by an integer shift, 81 eras, total 2^16 × (2^81 − 1) = 2^97 − 2^16 units = 1.585 ZB, every halving exact; with «supply:2^82/2^16» (blocks of 0.122–0.124) 2^82 units a round, 6.338 ZB; without a tag 21 YB total, 50 EB per 10-minute round, halving every 210,000 rounds; 3.1.2027 18:15:05 UTC = round 0 | ✅ working | `tests/test_reward.py` `Schedule` (all three rules: sum of all eras exact to the unit, halving dates), `tests/test_supply_audit.py` |
| Rule account without a key holds the whole supply at genesis; rule receipts derived by every node, never gossiped, never faked, survive reload, no overdraft | ✅ working | `tests/test_reward.py` `FairLedger` (7 tests) |
| Fair genesis entry: date + headline hashed into the network id, nothing to anyone, command line, edited file fails | ✅ working | `tests/test_fairnet.py` (4 tests) |
| Verifiable draw: commit-reveal beacon with signatures, one ticket per payer and round, its lot drawn AFTER the round (`seed_{r+1}`) among the relays paid in the round, age rule, pumping gives nothing | ✅ working (unit level) | `tests/test_lottery.py` (18 tests incl. attack simulation) |
| Circular traffic, Sybil accounts, two friends gain nothing (task 9699, 0.42) | ✅ working (unit level) | `tests/test_reward_attacks.py` 7/7: same attacker against the old and the new rule (§6) |
| Sybil relay ids WITHOUT stake for relays: one attested line = one place, the lot of a paying line follows the places it paid (task d7ce) | ✅ working (unit level) | `tests/test_reward_places.py` 21/21, table §7 (11 ids on one line 52.9 % → 8.3 %; no customer + 2000 free keys 52.6 % → 0.2 %), independent attack review fixed (§7) |
| **Split 20:80**: 20 % of every round to the stakers by stake, 80 % to the relays by wage weight; staking and relaying with 0 allowed; while nobody has weight every taking part account gets the same; a side without weight mints nothing (§9) | ✅ working (unit level) | `tests/test_payout_split.py` (14 tests), choice by `tests/sim_payout_ratio.py` (table §9) |
| **Place lot (0.89/0.90, task a2db)**: every chip place of the closing list weighs `lottery.PLACE_LOT` (1 B) for free each round, wage tickets add on top; a device with 0 balance earns from its first round without paying, a quiet round with stake pays its relays, keys without a chip hold no lot, control-channel bytes never weigh; only in networks whose genesis name carries `lot:place` (default since 0.90) (§18) | ✅ working (unit level + lab path with certificate) | `tests/test_place_lot.py` (11 tests), `tests/test_reward_audit.py`, `tests/test_mainnet_start.py`, `tests/test_fairnet.py` |
| **Wage traffic with drawn relays**: wage ticket paid INTO the rule account, three relays of different places drawn by `seed_{r+1}` from all relays of the round, ticket paid out to them, relay weight = what they got; chosen relays get the fee only (§9) | ✅ working (unit level) | `tests/test_payout_split.py` `DrawnRelays`, `tests/test_reward.py` `test_settle_from_wage_tickets`, circle simulation `tests/sim_circle.py` (table §9) |
| **Pay by receipted traffic (0.132, task b4d1, owner 26.12.2026 17:56)**: in a network whose genesis name carries `pay:traffic` the relay pot of a round is split between the chip places by the money other places paid them in that round (receipted relaying payments, the body names the sums), no place lot; a round without traffic splits equally; built, tested; a default of `fairnet new` and applied in the rehearsal block `f8d4352d…` since 0.133, older networks keep the lot (§32) | ✅ applied in the rehearsal block `f8d4352d…` (0.133; older networks keep the lot) | `tests/test_pay_traffic.py` (13 tests), `mesh/lottery.py` `traffic_by_account`, `derive(pay_traffic=True)` |
| Node buys wage tickets and settles rounds (`mesh/rounds.py`, 0.64, task 06ed): one ticket per round (setting `wage_ticket`, since 0.89 default 0 = off, the owner may set ≥ 1.00 BYTE) in the second half of the round, settlement of round s in round s+2 | ✅ working (lab) | `tests/test_mainnet_start.py` (6 tests), lab rehearsal `tools/start_rehearsal.py` (§10) |
| Node routes its wage traffic over the drawn relays of its ticket | 💡 planned (the ticket pays them without the data ride today) | — |
| **One place per device**: place = checkable security chip (TPM-bound account with an enrolled AK: the PC's Intel PTT since 0.75, the Notebook's Nuvoton NTC since 0.129 via `tools/tpm_helper/enrol_ak.py`, `tests/test_tpm_aks.py`; or a phone's TEE key attestation with locked bootloader), all devices without one = ONE place, also when nobody has a chip; one account per place takes part in a round (`lottery.taking_part`); lines no longer limit (§11) | ✅ working (unit level + lab) | `tests/sim_sybil_devices.py` (table §11), `tests/test_mainnet_start.py` |
| Phones counted one by one (Android key attestation proves a key in a TEE, not which phone) | 💡 open (§11) | — |
| Cheap devices with a secure element (ATECC608B Trust&GO on a Raspberry Pi Zero 2 W) as chip places: record kind `se`, chip signs the account's challenge and every round's beacon, place = the chip's key (`docs/SE-PLACE.md`) | 🔧 prototype in branch se-platz-c5a4, not decided (task c5a4) | `tests/test_attest_se.py` 8/8 (synthetic chains, no chip on the desk) |
| Confirmers enroll TPM attestation keys themselves (credential activation over the link) instead of the bundled list `mesh/roots/tpm_aks.json` | 💡 planned (E2b) | — |
| Stake weights for relays (`weights` hook) | ✗ rejected (W25 = no); hook stays only for the old test | `test_stake_weights_make_splitting_useless` |
| Round in every relaying invoice reference (`relay:<round>:<nonce>`) | ✅ working | `tests/test_invoice_replay.py` unchanged green; `node._send_invoice` |
| Beacon transport (`beacon` messages: commitments and reveals signed with the account key, history to every new link, reveals that come before their commitment wait), relay list per round, node settles rounds | ✅ working (lab) | `tests/test_mainnet_start.py`, `tools/start_rehearsal.py` (agreement of all nodes checked twice per run) |
| Agreement on the lots of a round across nodes (gossip ledger without blocks) | ✅ since 0.74/da90: the round certificate of the chip places (§13, §19) fixes seed, closing list and tickets; nothing is minted from an own view; open rounds are lost past the next checkpoint (§22) | lab §10, real network GP5–GP7 (`docs/MAINNET.md`) |
| **Liveness of the certificate queue** (task 9c9d, 24.12.2026): the node works on the newest open rounds first, stuck rounds once per round, rounds a checkpoint covers leave the queue | ✅ working (unit level + the real network: rounds certify again after 17 hours standing still) | `tests/test_round_liveness.py` (8), §22 |
| **A place away never blocks the rounds** (task b235, 24.12.2026): three places with one away certify every round; two places with one away lose up to three rounds (the one in settlement and the two of the window) and go on alone (1 of 1); the node counts rounds without a certificate (`rounds.stuck`), says so once an hour past four, Home and Staking card show it | ✅ working (lab + the real network: the PC place stopped 12:26, the phone certified round 244 alone 13:07:58, the PC took it back) | `tests/test_place_outage.py` (4), §23 |
| Payer = line, not account (Sybil guard 12.12. applied to payers) | 💡 planned (E2, `payer_key` hook exists); since 0.42 no longer needed against the skip attack (§6) | — |
| Round close: tickets count only when known before `seed_{r+1}` | 🔧 `in_time` hook built and tested; round certificates exist since E3, but the node does not pass the hook to the draw yet (checked 2027-01-01: no caller of `in_time=`) | `test_in_time_hook_drops_late_tickets` |
| Rust core (`byte/src`) with the same constants and rule | 💡 planned | — |

## Fees flow back to the network

**In plain words:** when somebody buys or renews a name, nobody keeps the fee. It goes to `RULE_ACCOUNT`, an account
without a key, and the first round after the fee's certificate shares it out to everyone who works in that round. Whoever
buys something pays everybody else who runs BYTE.

![Fees flow back to the network](images/fees-flow-back.svg)

| Fee | Where it goes | Code |
|---|---|---|
| Name fee (claim or renewal of an own name) | back to the network: the first round that opens after the end of the epoch of its fee certificate; with `fees:work` (every block since 0.133, §36) apart from the issuance, 80 % to the relays by receipted work, 20 % to the stakers by stake (no work: all to the stakers; no stake: all to the relays; neither: equally to the chip places) | `names.FEE_TO`, `names.Names.pot_fees` / `pot_sources`, `reward.rule_receipts(work=…)`, `reward.fee_part` |
| Wage ticket (`route:<r>`, optional, off by default since 0.89) | paid into the rule account and out again to the three relays drawn for it (role `route`), not to everyone | `rounds.Rounds._buy_ticket`, `lottery.route_payouts` |
| Relay wage, gateway wage | straight to the relay / gateway (receipt `relay:<r>:<nonce>`) | `node._send_invoice` |
| Price of a contact request | straight to the person asked (no fee of the rule) | `contacts.py`, the friend request in `node.py` |
| Visitor price (live channel, site) | straight to the owner | `node.host_rate` |

Checked 1.1.2027 (task a9ed): the only payments into `RULE_ACCOUNT` in the code are the name fees (`node.py` claim, renew,
`namefee:`) and the wage tickets (`rounds.py`). The display: every round event carries `issuance`, `fees` and, since task a9ed,
`fee_from` = {`claims`, `renewals`, `names` (up to 5, largest first), `other` = what the certified pot holds beyond the fees this
node has seen} (`rounds.Rounds._fee_from`, `tests/test_fee_sources.py`); the Explorer passes it on, the app shows «Fee pot» and
«Where from» per round and *New BYTE* / *From network fees* per reward (byte-app `ui/feeshare.js`).

## 0. Since 0.67: minted from nothing; fees joined the next round's reward again since 0.71

> ** (task 0e32):** fees are NOT burned any more. A fee to the rule account (own name, change of name, network fees) is
> paid out again by the first round that opens after the epoch of its certificate (`names.pot_fees(r, start, round_s)`), on
> top of that round's reward, split like it: `reward.pots(r, fees)` = 20 % stakers by stake, 80 % relays with a verified chip
> by wage traffic; every relay/confirm/start receipt names the fees in its chip, `Ledger._rule_covers` allows a round
> reward + the named fees, the mint cap stays (1.585 ZB since 0.125, 21 YB in old networks; fees are redistribution). The friend-request fee goes to the receiver
>, it never touches the rule account. The 85c1 text below describes the burning that this replaces.

Nothing sits on the rule account at the genesis any more: the circulation starts at **0** and every BYTE is **minted**
by the round reward, out of nothing, by the same rule on every node. The schedule is the one below (50 EB per round,
halving every 210,000 rounds) with one addition: in units the halvings lose 25 units per round of the schedule
(5 × 10²¹ = 2²¹ × 5²², popcount 25), 5,250,000 units = 52,500 BYTE in all; so the reward **never falls below one unit**
until the sum is **exactly 21 YB** (`reward.LAST_ROUND` = 20,579,999, about 391 years after round 0), then 0.
`Ledger._rule_covers` refuses a mint beyond the reward of its round and any payout of the rule account beyond the cap (21 YB in this homage rule, 1.585 ZB since 0.125) +
what was paid into it, so the circulation never passes the cap. **Fees burn**: a fee paid to the rule account (name fee)
stays there and leaves the circulation; the round pays its fixed reward only (no `fees` in pots or chips any more). Why
burning and not «to the next round reward»: the reward then depends on the table alone, no node has to agree with the
others on the certified fees of the round before (that input could differ between nodes). Wage tickets are no fee: they
are paid out to their drawn relays (role `route`, passed on, nothing minted). The text below speaks of «the supply on
the rule account»: read «the reward the rule mints».

## 1. The rule in one paragraph

> **Since task fe48 the split and the relay weight follow §9:** 20 % stakers by
> stake, 80 % relays by WAGE TRAFFIC with drawn relays. The tickets-and-lots text below (§1-§7) describes the rule up to
> then; `lottery.lots` stays in the code for those attack tests, `lottery.settle` uses §9.

The whole supply, **21 YB = 21 × 10²⁴ BYTE** (the homage rule; **1.585 ZB** under the 2^80 rule of §29 that every block
since 0.125 carries, 6.338 ZB under the 2^82 rule of §26 of 0.122–0.124), sits at genesis on one account that nobody owns: `reward.RULE_ACCOUNT` is
the SHA-256 of a fixed text, no private key maps to it, so no receipt from it can ever be signed. Every **10-minute
round** the rule pays **50 EB** (era 0), **halved every 210,000 rounds** (about four years), until the reward is below
one unit; 2 × 50 EB × 210,000 = 21 YB (homage rule; §29: 2^80 units a round, halved every 2^16 rounds; §26: 2^82 units a round). The reward of a round is split by **lots**: every payer's first paid relaying
receipt of the round is one **ticket**; after the round, the **closing seed** `seed_{r+1}` draws for every ticket one
relay among the relays that were paid in that round by another owner, and that relay gets the lot, whoever the payer
paid (since 0.42, task 9699; up to 0.41 a lot was a receipt to the relay drawn with the seed known while paying). With
attested lines (task d7ce, §7) a line is one place: relay ids and accounts on one line share one slot and one ticket,
and the ticket of a paying line is drawn only among the places it really paid. The
share of a relay = its lots / all lots of the round. A round without lots mints nothing. The rule receipts are not
signed: every node **derives** them from its own ledger (`lottery.settle` → `Ledger.record_rule`), checks their
arithmetic (`reward.check_receipt`) and never takes them over from a neighbour (`Ledger.absorb_list` drops them).

## 2. Why the relay is drawn (Zufallsnachweis)

Task 41d0 (14.12.) showed: if the payer may choose the relay that earns the lot, a changed node pays its own relay with
its own money in a loop and collects almost the whole round. So:

1. **Seed per round, commit-reveal.** In round r−1 every relay publishes a commitment `H(network, r, nonce)` signed
 with its node key (`H(network, node, r, nonce)` in a `commit:node` network, §32: the account is bound in); in round
 r it reveals the nonce. `seed_r = H(seed_{r−1}, r, sorted nonces)`, `seed_0 = H(network)`.
 Nobody knows `seed_r` before the reveals. A relay that withholds its reveal removes only its own nonce (one bit of
 influence per withholder: the RANDAO limit, see §5).
2. **Ticket and draw (0.42).** The payer's first paid relaying receipt of round r (at least `MIN_LOT`, payer and relay
 of different owners) is its ticket. The lot of the ticket goes to `eligible_sorted[H(seed_{r+1}, P) mod n]`;
 eligible = on the closing list (revealed for r+1) and paid a ticket-sized receipt in round r by another owner.
 Deterministic; anyone with the same receipts and reveals gets the same answer. `seed_{r+1}` does not exist while
 the payer pays, so nobody can steer a ticket.
3. **No grinding.** One draw per payer and round (not per receipt), and a payer counts only `AGE_ROUNDS` = 144 rounds
 (one day) after its first relaying receipt: new keys are cheap, days are not.
4. **No pumping.** More receipts through the same relay add no lots (`tests/test_lottery.py`
 `test_pumping_gives_nothing`: 50× the receipts, same share).
5. **Skipping (closed in 0.42).** Up to 0.41 a payer saw its draw before paying and paid only when its own relay was
 drawn: with A free accounts and relay share x that gave `(x·T + x·A)/(T + x·A)`, 80 % for 1 relay of 11 and 2000
 accounts, at zero net cost (the fee went to the attacker himself). With tickets drawn by `seed_{r+1}` the attacker
 cannot know where a ticket lands; extra tickets land on all eligible relays alike (§6).

## 3. Pieces and where they live

| Piece | File | What |
|---|---|---|
| Schedule, rule account, rule receipts, check | `mesh/reward.py` | `reward(r)`, `emitted(r)`, `eras`, `rule_receipts(network, r, lots, seed)`, `check_receipt(q, network)` |
| Beacon, draw, lots, settlement | `mesh/lottery.py` | `Beacon` (commit/reveal/seed), `draw(seed, payer, relays, weights)`, `is_ticket(q, r, owner_key)`, `lots(receipts, r, seed_close, relays, first_seen, payer_key, owner_key, weights, in_time, place_of)`, `settle(ledger, r, seed_close, relays, …, place_of)` |
| Places = lines (task d7ce) | `mesh/places.py` | `seen_tag(secret, r, attachment)`, `attest(key, network, r, seen)`, `check(m, network)`, `place_map(attestations, network, r, weights)` → `{account: place}` |
| Genesis entry | `mesh/fairnet.py` | `make(headline, start)`, `check(g)`, CLI `python -m mesh.fairnet new "HEADLINE" --out FILE` / `check FILE` |
| Ledger | `mesh/balance.py` | `_check_format` branch for rule receipts, `record_rule(receipts)`, `absorb_list` drops rule receipts, `accept` refuses them |
| Node | `mesh/node.py` `_send_invoice` | invoice reference `relay:<round>:<nonce>`; round −1 before the start (test networks) |

Rule receipt: `{network, from: RULE_ACCOUNT, to: relay, amount = reward(r)·lots // total, counter = r·2³² + index,
reference: "reward:<r>", chip: {kind: "rule", round, lots, total, seed}, sig: proof hash}`. The `sig` slot carries a
128-hex digest, not a signature, so ids, fingerprints, list heads and digests work unchanged.

## 4. Numbers

| | |
|---|---|
| Round | 600 s (both rules) |
| Era 0 reward | homage rule: 50 EB = 5 × 10¹⁹ BYTE per round, 7.2 ZB per day, half the supply by round 210,000 (≈ 1.1.2031); 2^80 rule (§29, every block since 0.125): 12.09 PB per round, 1.74 EB per day, 635 EB in the first year, half the supply by round 65,536 (2.4.2028); 2^82 rule (§26, 0.122–0.124): 48.36 PB per round, 2.54 ZB in the first year |
| Halvings | homage rule: every 210,000 rounds; era 1 from 1.1.2031, era 2 from 29.12.2034, era 3 from 26.12.2038; power-of-two rule: every 65,536 rounds; era 1 from 2.4.2028, era 2 from 1.7.2029, era 3 from 30.9.2030 |
| One relay alone from round 0 | 100 % of every round until a second relay reveals; 0.24 % of the supply per week, 12.5 % per year (task 41d0) |
| Smallest lot | 1.00 BYTE paid (`lottery.MIN_LOT`) |
| Units | `reward.UNITS_PER_BYTE` = `units.UNITS_PER_BYTE`, the unit of the network: 10^8 with «units:8» in the genesis name (every block since 0.122), 100 before (`docs/UNITS.md`) |

## 5. Honest limits (for the audit, byte `docs/AUDIT-SCOPE.md`)

- **Agreement on the lots.** The ledger is a gossip list without blocks; two nodes with different lists derive different
 rule receipts for the same round. Stage E3: a round closes only when K witnesses (`mesh/witness.py`) agree on the
 digest of the round's relaying receipts, settlement waits D rounds; partitions settle late, never twice (same number
 = same receipt; a differing version would be a conflict like any other).
- **Beacon bias.** The last relays to reveal for r+1 can withhold (one bit each); a withholder leaves the closing list and
 loses its own lots of round r. With many relay ids an attacker has more bits (one per withheld reveal); places (§7) do not limit that yet, stake
 weights would have (rejected, W25 = no).
- **Sybil relay ids (task d7ce, §7).** Without `place_of` a place costs a reveal and one self-paid receipt, k ids = k
 shares. With attested lines k ids on one line are one place, and that place earns only what paying lines of OTHER
 places send it. Left: k rented lines are k places (linear, paid in the real world, never in BYTE), and an attacker
 line keeps its own vote if he has a second line (two friends 19.3 % for 2 lines against 2 × 8.1 % for two honest
 relay lines). Honest users behind one carrier-grade NAT address share one place. The observers are the confirmers;
 if more than 1/3 of their weight lies, lines can be split or merged. Review M1: a line whose relay ids stay
 unattested (they talk to less than 2/3 of the weight) can pay itself once per round (1 lot of T + 1, measured 1.96 %
 of 51). Review M2: when a dishonest observer holds weight f > 0 AND the attacker chooses which observers see which
 id, the honest overlap that must merge two ids is only guaranteed above 1/3 − f, so he can split a line; the cure is
 observers assigned by the beacon that probe every listed relay themselves (stage E2, with the transport).
 Payers without a line (Bluetooth only) together weigh one ticket per round.
- **Late tickets.** A receipt released after `seed_{r+1}` would let a payer keep only lucky tickets, and an attacker with
 k ids could choose which of them become eligible (review 15.12.: 30.4 % instead of 28.6 % for k = 4): tickets and
 eligibility count only for receipts known before the closing seed (`in_time` hook, applied before both; wired with the
 round close of E3).
- **Commit window.** A commitment for round r counts only while round r−1 runs, a reveal only during round r
 (`Beacon.take_commit/take_reveal(current=…)`): without the window a late committer could try nonces offline after
 the honest reveals and pick the seed (review 15.12.: 26.9 % instead of 9.1 % with 4096 tries). A seed read before a
 late reveal arrived is derived again (no frozen seed). Since task 96c3 the window holds for the history too: a
 commitment counts on a node only if it ARRIVED there while round r−1 ran (`Beacon.heard`), see §14.
- **Payer identity.** Today an account (`payer_key` hook); since 0.42 many accounts gain nothing (§6).
- **References are claims.** The round in `relay:<round>:<nonce>` is set by the creditor and signed by the payer; two
 colluding nodes can back-date (age rule) or mis-date a receipt. E3 ties the round to the witnessed close.
- **Legal and tax (Switzerland)** are not checked here (FINMA payment-token guidance, ESTV): open point in the plan.

## 6. Attacks on the lots (task 9699, 0.42)

The same attacker program against the rule up to 0.41 and the rule since 0.42 (`tests/test_reward_attacks.py`,
`python -X utf8 tests/test_reward_attacks.py --table`, 60 rounds each, 10 honest relays, 50 honest payers, 1.00 BYTE per
receipt). The attacker's fee goes to himself (net cost 0); he pays only when the draw he can compute lands at home.

| Attack | fair share | old rule (0.41) | new rule (0.42) |
|---|---|---|---|
| circle, 1 relay of 11, 0 accounts | 9.1 % | 9.2 % | 9.3 % |
| circle, 1 relay of 11, 200 accounts | 9.1 % | 32.7 % | 9.3 % |
| circle, 1 relay of 11, 2000 accounts | 9.1 % | 80.3 % | 9.0 % |
| two friends, 1 relay each, 1000 accounts each | 16.7 % | 89.2 % | 16.7 % |
| 11 relay ids of 21, 2000 accounts | 52.4 % | 97.8 % | 54.9 % |

**Why it holds (the calculation).** Let the eligible list have N places, the attacker k of them (uniform) or stake share
s (weights). Every ticket lands on a place drawn with `seed_{r+1}`, unknown while paying, so each ticket, honest or the
attacker's own, goes to the attacker with probability k/N (or s). With T honest and A own tickets his expected lots are
k/N · (T + A) of T + A: **share = k/N, independent of A** and of how much he sends in a circle. Profit of the circle =
(k/N − k/N) × reward = 0; its cost (bandwidth, time, staying online) is above zero, so it never pays off. Two friends
are one attacker with 2 places. Accounts are free and change nothing. What is left is the price of a place: k ids = k
shares (linear, the hashpower analogue; answered without stake in §7). With stake weights (rejected 15.12., W25 = no) a place would cost locked BYTE: to reach share s against honest
stake S_h he must lock s/(1−s) · S_h, and then earns exactly what an honest relay with that stake earns.

## 7. Sybil relays without stake: one line, one place (task d7ce)

decision of 15.12.2026: W25 «Platz in der Ziehung nach Pfand gewichten» = **no**. Opening a relay must be free and
without stake, everybody must be able to earn with it. The scarce thing is then what the Sybil guard of 12.12.
already names: «Selection and payment by real device/real line, never by wallet». A key is free, a line is not.

**The rule (`lottery.lots(place_of=…)`).**
1. *Place = line.* `places.place_map` turns the observers' attestations into `{account: place}`. Relay ids and payer
 accounts on one line are one place: one draw slot, one ticket. A line that pays a relay on the same line makes no
 ticket and no eligibility.
2. *The lot follows the customer.* The ticket of an attested paying line is drawn (`seed_{r+1}`) only among the places it
 paid in the round; paying more relays splits it, never adds (one lot per paying line). All payers without an
 attested line (free keys) together are ONE ticket per round, drawn among the attested places. Without any attested
 line at all: the 0.42 rule.
3. A relay without a line attestation (Bluetooth only) still earns: every attested customer it relays for sends it that
 customer's lot. A new honest relay earns in its first round, in proportion to its customers.

**Who attests (`mesh/places.py`).** The observers are the confirmers of the round (an online payment collects their
votes anyway, a relay announces itself to them). Each publishes once per round `{account: tag}`, tag =
`H(own secret of the round, attachment)` (attachment as `node._net_tag`): equal tags = same line for that observer, and
nobody can turn a tag back into an address. An account is attested when observers with more than 2/3 of the weight saw
it; two accounts are one place when observers with more than 1/3 of the weight gave them the same tag. A liar below
1/3 cannot merge honest relays, and with all observers seeing every relay he cannot split a line either (test
`test_lines_merge_and_split_honestly`, the liar holds 18 %). Merging checks neighbours in each observer's sorted group
of ATTESTED accounts: a line with 2000 keys merges like one with 2. An observer that signs two different attestations
in one round has no say (otherwise the order of arrival would decide).

**Review (15.12., independent attack run, scripts (internal test notes).** Found and fixed: (H1) filler
keys, each seen by one observer only, sat between the ids in the chain and split one line into 11 places (and 2000
accounts into 2000: 97.8 %) even with all observers honest; the chain now holds only attested accounts
(`test_filler_keys_cannot_split_a_line`). (H2) every free key without a line was its own ticket: a relay without a
single customer got 8.0 % from 2000 free keys; now they are one ticket (0.2 %, `test_a_flood_of_free_keys_is_one_ticket`,
`test_no_customers_no_lots`). (M3) two attestations of one observer made the result depend on the order of arrival;
(L1) malformed observers or weights crashed `place_map`. Also found a first version with a group cap of 256 that let
2000 keys split (98 %, own attack test). Open, see §5: M1, M2.

**Attacks** (`python -X utf8 tests/test_reward_places.py --table`, 40 rounds, 10 honest relay lines, 50 honest paying
lines; places taken from real attestations of five observers, the attacker's own observer with 18 % of the weight
gives each of his keys its own line; the attacker's fees go to himself, net cost 0):

| Attack | 0.42 (uniform over ids) | with places | one honest relay line |
|---|---|---|---|
| circle: 1 relay of 11, 2000 accounts on his line | 9.3 % | 8.0 % | 9.2 % |
| two friends: 1 line, 5 ids, 1000 accounts each | 50.4 % | 19.3 % | 8.1 % |
| 11 relay ids on 1 line, 2000 accounts | 52.9 % | 8.3 % | 9.2 % |
| 11 relay ids, 2000 accounts, none attested | 52.9 % | 8.3 % | 9.2 % |
| 40 relay ids on 4 rented lines, 2000 accounts | 80.5 % | 34.6 % | 6.5 % |
| 11 relay ids on 1 line, 3 relays per payer | 52.5 % | 8.6 % | 9.1 % |
| 11 relay ids, no honest customer, 2000 free keys | 52.6 % | 0.2 % | 10.0 % |

New small honest relay that starts today with one customer: 2.0 % in round 1 and over 40 rounds (its customer share
1/51 = 2.0 %).

**The calculation.** Let T be the attested paying lines of the round. Every paying line sends exactly one lot to the
places it paid. An attacker with L lines gets the lots of the honest lines he really relays for (his customer share,
like any relay) plus at most L lots of his own lines (one per line: a line cannot pay itself when both sides are
attested; with relay ids that stay unattested one line can, review M1, so count L ≥ 1) plus his part of the one ticket
of all unattested payers (at most L/P of 1 lot, P = attested places). Accounts and ids add nothing: accounts on his
lines are his lines' one ticket, free keys are one ticket for the whole network, ids on one line are one slot. Share
≤ customer share + (L + 1)/(T + L + 1). With T = all active paying lines (every user pays relays) the own-vote part
shrinks as the network grows; buying it costs real lines, not BYTE.

## 8. Name fees go into the pot (task 8723)

Decision: the fee for a BYTE name goes to **nobody** — not to the maintainer, not to the Team account — but to `RULE_ACCOUNT`, the
account without a key from which the round reward pays the relays. Every wallet gets one random name for free
(`names.free_names`, «@moss946894»); only choosing an own name costs the fee (protection against grabbing names by script).

- Payee: `names.FEE_TO = reward.RULE_ACCOUNT`. Confirmers vote for a new fee only when it goes there (`fee_vote_ok`); fees
 certified to the Team account before 15.12. stay valid (`FEE_PAYEES`), so names bought before keep working.
- Anybody can pay *to* the rule account (an ordinary signed receipt, taken over by gossip); nobody can pay *from* it:
 there is no key, and a receipt «from» it is accepted only as the node's own derivation of the rule (`record_rule`).
- **From 0.67 to 0.70 (task 85c1) the fees burned; since 0.71 (task 0e32) they join the first round after the epoch of
 their certificate again** (§0, `Names.pot_fees(r)`). Up to 0.65:
- Into the round: `Names.pot_fees(r)` sums the certified fees to `FEE_TO` whose fee certificate falls in round r-1;
 `rule_receipts(..., fees=)` / `lottery.settle(fees=)` add them to the relay pot of round r (whole, the confirmers keep
 their 1 % of the reward only), and every relay receipt names the amount in its chip (`fees`), so `check_receipt` checks
 `amount = (reward + fees) * lots // total`. A round without lots leaves them on the account, like the reward itself.
- Honest limits: two nodes that hold different fee certificates would derive different pots; since da90 the round body
 names the fees (`fees`, compared at the prevote), so a certified round carries one pot. (Up to 0.73 the settlement was
 not wired into the running node; the sentence «fees only collect on the rule account» is history.)

Tests: `tests/test_names_free.py` (free name, look-alikes, payee, legacy Team fee, pot arithmetic, node claims its free name).

## 9. Simple payout: 20 % stakers, 80 % relays by drawn wage traffic (task fe48)

**Decisions.** decision of 15.12.2026: one simple model instead of the «work slip» (draft cb7c, rejected): every round
the reward is split, one part to the stakers by the size of their stake, one part to the relays by proven relayed
traffic. Staking and relaying with 0 is allowed; while everybody has 0 (the start) every taking part account gets the
same; afterwards an account with 0 practically falls out. The compounding (early ones earn more, later ones buy in) is
accepted, like Bitcoin. No caps, no phases, no special accounts. 20:08: wage traffic must not let the sender choose the
relays; they are drawn by verifiable randomness from all relays, so the money of circle traffic lands with strangers.

**The rule (`reward.rule_receipts`, `lottery.settle`).**

| | |
|---|---|
| Split | `reward.STAKE_PERMILLE` = 200: staker pot = 20 % of the round reward, relay pot = 80 % (`reward.pots(r, fees)`: since 0.71 of reward + fees, the stake part floored, the remainder of the split to the relays; name fees joined the relay pot alone up to 0.65, burned 0.67-0.70) |
| Stakers | `notary.stake_weights` / `Ledger.reward_stakes`: every account whose stake statement (amount 0 or ≥ 1 BYTE) is locked since an earlier epoch, not slashed. Stake 0 = taking part without vote weight (the committee keeps only ≥ 1 BYTE) |
| Relays | the closing list of the round (revealed for r+1), weight = `lottery.PLACE_LOT` (1 B, free, every chip place; since 0.89, §18) + units got from wage tickets (`lottery.wage_weights`) |
| Everybody 0 | only without the chip rule (lab) or on networks before 0.89: no stake and no wage weight anywhere: every taking part account gets `reward // n`, role `start`. With the chip rule a place always weighs its place lot, so this branch is never reached while one chip place is on the list |
| One side 0 | its pot is not minted (like «a round without lots mints nothing» before); in a `payout:whole` network the other side takes it (§17). Since 0.89 the relay side is never 0 while a chip place takes part |
| Wage ticket | receipt TO `RULE_ACCOUNT`, reference `route:<r>`, ≥ 1.00 BYTE, known before `seed_{r+1}` (`in_time`) |
| Draw | `lottery.route(seed_{r+1}, "payer:counter", closing list)`: 3 places without repeat (privacy default), uniform; ids on one attested line = one place, all unattested relays one place once lines exist |
| Payout | `amount // 3` to every drawn relay (role `route`), remainder stays on the rule account |
| Free traffic | receipts to relays the sender chose (`relay:<r>:<nonce>`): the fee as before, no weight, no part of the round reward |

**Why 20:80 (`python tests/sim_payout_ratio.py`).** An attacker opens 1000 empty accounts in round 0 (stakers and
relays), stakes everything he gets and fakes relay places; while he holds more than 1/3 of the stake he blocks or forges
line attestations, so every Sybil account is a relay place, below 1/3 only his k rented lines (k = 1, 4, 16). Honest
users: 10 or 100 at round 0, doubling weekly towards 100,000; they keep 20 % or 50 % liquid and stake the rest the more,
the bigger the staker part is (`s = (1 - l) · σ / (σ + h)`, h = 0.05 / 0.15 / 0.3). Score = the attacker's worst-case
share of the STAKE (confirmer power, the part the staker pot preserves for ever) averaged over 1 week, 30 days, 1 year:

| stakers:relays | attacker stake 1 w / 30 d / 1 y (worst case) | attacker money 1 y | honest relay share 30 d | score |
|---|---|---|---|---|
| 0:100 | 100 / 100 / 100 % (nobody honest stakes) | 13.6 % | 5.1 % | 100.0 |
| 10:90 | 99.8 / 99.4 / 67.3 % | 20.5 % | 4.6 % | 88.9 |
| **20:80** | **99.8 / 99.1 / 64.7 %** | **26.8 %** | **4.1 %** | **87.9** |
| 30:70 | 99.8 / 99.0 / 66.9 % | 33.6 % | 3.6 % | 88.6 |
| 50:50 | 99.8 / 99.1 / 75.6 % | 49.2 % | 2.6 % | 91.5 |
| 100:0 | 100 / 100 / 100 % | 100 % | 0 % | 100.0 |

Over the single scenarios (36 plus 3 with 1000 honest users at the start) 20:80 is the best in 26 of 39 and at most
1.7 points behind the best in the others; against 50:50 it takes the attacker 4 to 18 points of stake share
away. Below 20 % too few honest users stake (the attacker's full stake weighs more), above it the staker pot preserves
the round-0 Sybil share (with σ above the honest stake fraction s a full staker even grows towards `(σ - s)/(1 - s)`).
**10-second rounds change nothing measurable** (64.7 % → 64.6 % after a year): what keeps the Sybil share is the stake
pot and the attestation block, not the length of round 0. Likewise «empty pot to the other side» or «equal per relay
account» move the numbers by at most 0.3 points; the rule keeps the simplest (stays unminted). Honest worst case: with
10 honest users at the start, 1000 empty accounts keep the majority of the stake for weeks — the price of «everybody 0 =
the same per account», which the decision accepts; it shrinks the more people take part in round 0.

**Circle traffic (`python tests/sim_circle.py`, real `route_payouts`, 200 places, 200 rounds, relay pot 1000 × the
honest tickets).** Gain of circle traffic T per round against no circle traffic, mean ± 2 standard errors:

| attacker places x | T = 1 × honest | T = 10 × honest | expected −(1−x)·T | old rule d7ce (lot follows the customer) |
|---|---|---|---|---|
| 1 % | −104.8 ± 55.6 BYTE | −1008.8 ± 83.0 | −99 / −990 | +1941 BYTE (+1.9 % of the pot) |
| 10 % | −275.4 ± 159.7 | −1028.4 ± 207.0 | −90 / −900 | +15000 (+15 %) |
| 30 % | −135.5 ± 244.9 | −639.4 ± 357.3 | −70 / −700 | +26250 (+26 %) |
| 50 % | −216.5 ± 273.1 | −621.3 ± 364.8 | −50 / −500 | +25000 (+25 %) |

Every mean is negative and within 3 standard errors of the expected loss −(1−x)·T: the drawn relays give the attacker
his share x of every ticket and of the weight whoever pays, so the reward part does not grow and the strangers' share of
his own money is gone. An owner of many real relays gets x — the fair share. Why no foresight: the relays of a ticket are
drawn with `seed_{r+1}`, which does not exist when the ticket is paid. The variant «route from the round seed + hash of
the sending» lets a sender see the relays before paying and stop when the next ones are strangers: up to +6 points of
share in a quick test (optimal stopping), so it was not taken.

**Honest limits.** The node does not route its traffic over the drawn relays yet (wage tickets are off by default since
0.89, the place lot §18 replaced them); the rounds ARE settled in the running node since 0.64 (§10). A drawn relay is paid whether
the sender's data then flows or not (the payment is the proof; data that does not flow is the sender's loss). Data can
use the drawn relays only after `seed_{r+1}` is known (the round after). Agreement on the tickets of a round across
nodes is the open point of §5 (E3). Tests: `tests/test_payout_split.py`, `tests/test_reward.py`, `tests/test_notary.py`,
`tests/test_names_free.py`.


## 10. The round reward in the running node (task 06ed, 0.64)

decision of 15.12.2026: «Simulieren wir jetzt einen Neustart des Netzwerks, wie ein echter Start.» Since 0.64 the node
runs the rule itself (`mesh/rounds.py`):

- **Beacon.** A relaying node (Relay switch on) publishes during round r its commitment for r+1 and the reveal for r,
 signed with its account key; messages travel as `{"type": "beacon", "list": [...]}`, a new link gets the history of
 the last 288 rounds, a reveal that arrives before its commitment waits for it; a commitment moves the seed only on a
 node that got it in time (§14). The seed of the settlement is
 `H(seed_0, r, reveals of r)` per round, NOT chained: in the lab one reveal that missed one node split that node off for
 every later round; the bias stays one bit per withheld reveal.
- **Wage ticket.** Once per round, in its second half, a node with `wage_ticket` (units, since 0.89 default 0 = off; the
 owner may set ≥ 1.00 BYTE) and enough secure balance pays one ticket into the rule account (`route:<r>`). Nobody needs a
 ticket to earn: taking part in the control channel is the lot (§18). Wage tickets from gossip that cannot be
 covered yet (the money came by a receipt that has not arrived) are parked and offered again before the round is
 settled. Friend-request fees are spread like every payment since 0.64 (the lab found a ticket paid from a fee that
 only the recipient knew: two nodes settled different rounds).
- **Settlement.** Round s is settled `min(30 s, round/4)` into round s+2 (main network: 30 s into the round after next);
 every node derives the same rule receipts from the same beacon and tickets. Status: `/api/status` `rounds`
 (round, next round in, settled, closing list, paid to me), app History rows «Relay reward» (80 %) and «Staking reward» (20 %, since 0.127 no row is called «Round reward»). `paid_to_me` and
 `paid_by_role` count SINCE ROUND 0 (task 909d): the totals live in `rounds.json` (`paid_roles`, `paid_total`) and grow
 with every minted round; a checkpoint deletes the receipts themselves, so counting the list showed one round after
 every checkpoint (the PC on 23.12.2026: «relay 20 EB, confirm 6.8 EB» after 93 rounds). A `rounds.json` of 0.104 or
 older rebuilds the totals once from the certificate archive (`Rounds.rebuild_paid`, the derivation is deterministic).
 `last_paid` stays the last ten rounds. Test: `tests/test_late_stranger.py` «totals since round 0». `paid_periods`
 (task 909d, same day) splits them for the app's «Earned from»: `reward` = the place lot (roles relay, route, start),
 `stake` = the stakers' share (role confirm), each `{total, today, week}` as digit strings; the day of a rule receipt is
 the local day of its round's start (`paid_days` in rounds.json, 14 days, rebuilt from the archive with the totals; a
 rounds.json of 0.105 with totals but without days is rebuilt once too). Test: `tests/test_earn_sources.py` «rounds paid periods».
- **Genesis moment.** The main block carries its start (`start`); before it there are no rounds. The devices should be
 up and linked before the start (the lab starts its block 12 s after the nodes): a node that links after its
 neighbours revealed gets the history, but a round settled before that stays as it was settled.

Lab rehearsal (`tools/start_rehearsal.py`, five fresh nodes PC/phone A/phone B/phone E/phone D on 127.0.0.1, developer block
with the main rules and 20-s rounds): start at 0, first reward, agreement, friend request with fee, chat, payment (phone B
over the phone A relay), relay earned, wage tickets paid out, stake and confirmers from the next 10-min epoch, certified
online payment, chosen name with the fee to the relay pot, agreement at the end. Reports: (internal test notes).

## 11. One place per device: the security chip

decision «How is it ensured that a device counts only once?», «Couldn't I simply generate several
VPNs/IP addresses and have thousands of places on one device?», DECISION: one place per device over the
hardware security chip; the line rule (§7) does not limit any more (several real devices at one home connection count
one by one); devices without a checkable chip are, together, ONE place; no stake, no entry fee, no cap for relays.

- `places.device_place_of(network)`: an account bound to an enrolled TPM in this network (`tpmchip.load_bindings`, AK in
 `tpmproof.trusted_aks`) is the place `T:<AK name>`; every other account is the one shared place.
- `lottery.settle(..., place_of, shared=True)`: the draw of the wage tickets goes over places, and ONE account per place
 takes part in the round (`lottery.taking_part`, drawn inside the place by the closing seed). Without this, k keys on
 one device took k equal start shares.
- IPv6: the line tag of a public IPv6 address is its /48 (`node._net_tag`), private ones their /64; lines are only a
 help for privacy chains now.

Attack (`tests/sim_sybil_devices.py`, one device with 1000 VPN identities, 60 rounds, share of the round reward):

| network | moment | 0.63 (every key a place) | lines (d7ce) | device rule (0.64), attacker without chip | with TPM |
|---|---|---|---|---|---|
| own devices: 1 PC with TPM, 3 phones | start | 99.6 % | 99.6 % | 48.3 % | 33.3 % |
| 20 PCs with TPM, 60 phones | start / steady | 92.6 % / 93.2 % | same | 4.4 % / 4.4 % | 4.5 % / 4.4 % |
| 200 PCs with TPM, 600 phones | start / steady | 55.6 % / 54.9 % | same | 0.3 % / 0.3 % | 0.5 % / 0.5 % |

Second attack (`tests/sim_sybil_lines.py`, task bf64, 40 rounds through the real `lottery.settle`): 1000 sham accounts
on ONE line plus 4 rented lines (servers, no checkable chip); «with TPM» = the attacker binds one key to his own enrolled
TPM and keeps the other 1003 keys unbound. The 0.64 node wires only the device rule (`mesh/rounds.py`:
`places.device_place_of`, `settle(..., shared=True)`); `places.place_map` (line rule) is called nowhere in the node.

| network | moment | 0.63 | lines (d7ce) | device rule (0.64), attacker without chip | with TPM |
|---|---|---|---|---|---|
| start network: PC (TPM) + phone A + phone B at home, 2 phone D on mobile | start / steady | 99.5 % / 99.6 % | 99.5 % / 61.8 % | 50.0 % / 49.7 % | 65.8 % / 66.5 % |
| 20 homes (1 PC with TPM + 3 phones on one line) | start / steady | 92.6 % / 92.7 % | 92.6 % / 20.7 % | 4.5 % / 4.6 % | 8.6 % / 8.6 % |
| 200 homes | start / steady | 55.7 % / 55.6 % | 55.7 % / 2.4 % | 0.3 % / 0.2 % | 0.8 % / 0.9 % |

The line rule does nothing at the start, even with staked observers: without weight `settle` gives every account of the
closing list an equal start share and only the wage tickets follow places. Later it gives the attacker his 5 lines
(linear). The «with TPM» column corrects the table above (33.3 %): an attacker's unbound keys still sit in the shared
place, so one TPM gives him his own place AND the shared one.

What stays open, honestly: (1) PHONES: Android key attestation proves that a key lives in a TEE/StrongBox, not which
phone it is: an ordinary app can make any number of attested keys, and the device-unique ID attestation needs a
privileged permission. So all phones are, today, the shared place together with every key without a chip; in the table
600 phones share 0.5 % with the attacker's 1000 keys. (2) The TPM enrollment list is bundled (`mesh/roots/tpm_aks.json`,
credential activation done once on the PC); the confirmers enrolling AKs themselves is the decentral form (E2b). (3) A
main network without any enrolled chip pays every round to one drawn account of the shared place. (4) An attacker
with k real TPM devices gets k places, like k real devices.

### 11a. Android key attestation built (16.12.2026, task b17c, 0.68)

decision of 16.12.: build Android key attestation so that every phone gets its own place. Built in `mesh/attest.py`:
- The app makes ONE key in the phone's keystore (StrongBox when there is one, else TEE; `PlaceKey.java`) with the
 attestation challenge `sha256("BYTE-place" | network | account)` and hands the certificate chain to its node
 (`POST /api/place {chain}`). The node signs a record with the account key and spreads it (`attest` messages, with the
 stake statements at every link start, `data/attest.json`).
- Every node checks a record by itself: account signature, each certificate signed by the next, the last one by one of
 the six Google attestation roots copied from developer.android.com on 16.12.2026 (`mesh/roots/android_attestation_roots.pem`),
 the challenge in the key's certificate = this account's challenge, then reads the attestation extension (security level,
 root of trust, the app that made the key). Place = `A:<sha256 of the key>`.
- RULE: own place only with a chip key (TEE/StrongBox) **and** a locked boot loader with verified boot. With an unlocked
 boot loader (the phone A with Magisk: `device_locked` false, state «unverified»/«unlocked») the operating system is not
 the maker's, so the keystore's word about which app made the key cannot be trusted and one chip could hand out any
 number of «official app» keys: that phone stays in the shared place, and the Relay page says why. Software-only keys
 and phones without attestation: shared place too. `tests/test_attest.py` (synthetic chains).
- Honest limits: no online revocation check (BYTE asks no service); one real phone with a locked boot loader = one place
 (a Sybil attacker needs real phones, like real TPMs); Android multi-user profiles can install the app twice on one
 phone; the app signing digest is recorded and shown, not enforced (the release key is not fixed yet).
- NOT a route filter: the places count only in the round reward. decision of 16.12.: «Place logic only for
 reward distribution, never for reachability/path choice» (`mesh/privacy.py`, docs/PRIVACY.md).

### 11b. No chip, no relay reward

decision 13:52: «Relay reward ONLY for devices with a verified hardware chip (TPM / Android Key Attestation with manufacturer chain).
ALL devices may relay, but devices without a verified chip no longer get a relay round reward; the shared
collection place is dropped entirely. Staking stays unchanged.»

- `lottery._slots(..., shared=True)` (what the node wires): an account whose `place_of` is None has NO slot. It is not
 drawn for wage tickets, it does not take part in the start shares (`lottery.taking_part`), it gets no «relay» and no
 «start» receipt. It still relays and earns its relay fees like everybody (the relay book, not the rule). A wage ticket
 that finds no attested relay stays in the rule account and leaves the circulation (it is no fee, so it does not join a
 later round either; open, see «Audit 4de8» below).
- Places today: `T:<AK name>` for an account bound to an enrolled TPM (`places.device_place_of`), `A:<key hash>` for a
 phone with an accepted key attestation AND a locked boot loader (`attest.Book.place_of`). Rooted phones with an unlocked
 boot loader (the phone A), Linux phones without a keystore (the phone B), PCs without TPM binding: no place, said so in
 the app («Relay earnings need a verified device chip») and in `/api/place` (`reward: false`, `why`).
- Stakers unchanged: the 20 % staker pot follows the stake, chip or not (`reward.rule_receipts`, notaries).
- Lab: nodes may name places in the config (`lab_places`, only with `lab_loopback`) so the dress rehearsal
 (`tools/start_rehearsal.py`) exercises the payout; there the phone B is the device without a chip and must never be paid.

Attack again (`tests/sim_sybil_lines.py`, 40 rounds, real `lottery.settle`, column «device» now = chip rule):

| network | moment | 0.63 | lines (d7ce) | chip rule, attacker without chip | with one TPM |
|---|---|---|---|---|---|
| start network: PC (TPM) + phone A + phone B at home, 2 phone D on mobile | start / steady | 99.5 % / 99.6 % | 99.5 % / 61.8 % | **0.0 % / 0.0 %** | 50.0 % / 50.0 % (1 of 2 chips) |
| 20 homes (1 PC with TPM + 3 phones on one line) | start / steady | 92.6 % / 92.7 % | 92.6 % / 20.7 % | **0.0 % / 0.0 %** | 4.8 % / 4.8 % (1 of 21) |
| 200 homes | start / steady | 55.7 % / 55.6 % | 55.7 % / 2.4 % | **0.0 % / 0.0 %** | 0.5 % / 0.6 % (1 of 201) |

Honest consequence: in a start network where only the PC has a verified chip, the PC alone earns the relay pot (80 %)
until the phones have accepted attestations; phones that cannot be attested (unlocked boot loader, Linux) never earn
relay rewards, only relay fees and the staker pot.

## 11a. Only the leaf carries an attestation (task 61b2, 17.12.2026)

A key the chip attested for an app may itself sign certificates (purpose SIGN). Signed by such a key, a made-up «leaf»
carried any attestation it liked: boot loader locked, verified boot, the app name `org.bytenet.app`, the challenge of any
account. The chain still ended at Google's root (made-up leaf -> the app's real attested key -> the chip's attestation
key -> root), and the place was read from `certs[1]`, i.e. from the app's key: one phone, even one with an unlocked boot
loader, made a new relay-reward place for every key it generated. `attest.verify_chain` now refuses a chain in which any
certificate but the leaf carries the attestation extension (the check Google's own samples make); real chains carry it
only in the leaf. Test `tests/test_net_security.py` ForgedLeaf (red on 7a8a9f1: three forged leaves, three places; green
after: refused, no place).

## 12. The four critical gaps of the internal audit, closed (0.74)

An internal audit of this rule on 16.12.2026 found four critical gaps. Each is closed with a test that was red before
and is green after (`tests/test_audit_gaps.py`, 11 tests) and an attack simulation against the old and the new code
(`tests/sim_audit_gaps.py`; run it with `BYTE_CODE_ROOT=<old checkout>` for the before numbers):

| | Gap | Before (0.73) | After (0.74) | Where |
|---|---|---|---|---|
| K1 | **Wage tickets counted without a time check.** seed_{r+1} is public during round r+1, a ticket for round r counted until the settlement in round r+2: an owner of three chip places ground a fresh account whose draw hit only his places and paid a ticket of any size afterwards | 3 of 10 places: **100 %** of the relay pot, the 1-TB ticket came back in full | a ticket counts only if THIS node held it in its list **during round r** (`Rounds.heard`, saved in rounds.json; `in_time`): **28.6 %** (fair 30 %), nothing back. A late ticket is a valid payment into the rule account and joins a later round like a fee | `mesh/rounds.py` note_heard, in_time |
| K2 | **Start share for 0-stake statements.** While nobody had weight, every account with a 0-stake statement took a start share | 999 free keys vs 1 chip device: **99.9 %** to the keys | the start share goes to the **chip places of the closing list only**; stakers with 0 take part in nothing; no chip place = nothing minted (decision of 16.12.2026) | `reward.rule_receipts` |
| K3 | **An Android place was a key, not a phone.** Any app on a locked phone made any number of attested keys (one place each), and a key attested once worked from anywhere for ever; the device identifier in the certificate is empty for an ordinary app (checked on the real phones) | one phone, 50 keys: **50 places** | **place = the chip's attestation certificate** (the one that signed the app's key, like the TPM's AK on a PC): 50 keys = **1 place**; and the chip key must **sign the commitment and the reveal of every round** (`chip` field of the beacon messages, `attest.verify_chip`, the app's `PlaceSigner`): a harvested key without the chip takes no part (**0 of 50**). Google's revocation list is bundled as a snapshot (`mesh/roots/android_attestation_status.json`): a leaked key box gives no place. No app signing key decides which app counts (decisions of 16.12.2026); phones with **remote key provisioning** (Android 13 and newer) give every app its own attestation key, so there only a key the chip made for the app named `org.bytenet.app` holds the place (the chip writes the package name into the certificate; a name is no key, every fork keeps it, nobody holds it): 50 renamed apps on one locked phone = **0 places** (before: 50), one install per user profile remains | `mesh/attest.py` read_leaf, check_record, `mesh/rounds.py` closing, chip_texts, chip_signed, `/api/place/sign` |
| K4 | **Mint without agreement.** Every node derived a round from its own reveals and tickets; a missed reveal (the Linux phone on 16.12., round 1) forked the money supply for ever | two confirmers, one missed a reveal: **different receipts**, permanent | with confirmers the confirmers of the round's epoch vote on the digest of the round BODY (seed, closing list, places, tickets, stakes, fees; slot `rc:<round>`); a **round certificate** (> 2/3 of the stake) fixes the inputs and every node mints exactly that body, also a node whose view differed; no certificate = nothing minted anywhere (the round stays open, a late certificate still mints it); a confirmer votes once per round, also across restarts; the vote request carries the asker's reveals and tickets so a confirmer that missed a message can catch up before it votes. Only while nobody has staked (the bootstrap) does a node mint from its own view by timing; the confirmers of the epoch are drawn into an order per round (hash of network, epoch, round, account), the **proposer** of the current slot (half a round) asks for votes on its body, the others verify that body (commitments and reveals carried, tickets a subset of what they know, seed recomputed, places, stakes and fees as known) and vote for it: lab run 3 of 16.12. had six confirmers in three views of one round, none above 2/3, the round stayed open for ever; with the proposer every verifiable view certifies | `mesh/rounds.py` body, vote, vote_for, proposers, incompatible, take_round_cert, `node._round_round`, message `round`, `notary.round_rid` |

Also closed: **W2** (checkpoints forgot the rule receipts after round 0 because their counters are `round << 32 | index`):
the checkpoint takes rule receipts by round (every round settled before the epoch begins), and a round inside the
adopted checkpoint can never be minted again (`Ledger.rule_round_bound`, `rule_pruned_round`).

Honest limits that remain (no polishing): a leaked, not yet revoked key box is one extra place per key box (the
snapshot is as fresh as the build; every release copies the list again). Older phones (Android 11 and below, factory
batch keys; the two Android-10 phones of the start network carry batch certificates of 2018, two different ones) share
one attestation key per batch of at least 10,000 devices: one place for the whole batch (one of them is drawn per
round). Phones with remote key provisioning (Android 13 and newer) get a different attestation key per app and user
profile, rotated about every two months: the app-name rule leaves one place per user profile of a locked phone (a
handful), not one per phone; nothing in a chip's certificate names the phone itself (by Google's design, for privacy).
So the rest attack on the relay pot is: one locked, unrooted modern phone per handful of places, or one leaked key box
per place until Google revokes it; the gain is the fair share of those places (K1), never the whole pot. Confirmers:
a proposer presents its own view and may leave out reveals it holds (one bit of seed bias per left-out reveal, the
bias a withheld reveal always had); a confirmer that voted for a proposer whose body fell short of 2/3 keeps its vote,
so a round can still stay open when the first proposer's body verifies for some but not for more than 2/3 of the
stake (consistency before liveness); the bootstrap timing rule is gone since §13; the data of a wage ticket do not ride
over the drawn relays yet (§9).

Lab (`tools/start_rehearsal.py`, 20-s rounds): the in-time rule needs the tickets at every node within their round, so a
ticket that waited for its money (parked) goes on to the neighbours the moment it is taken, and the parked tickets are
offered to the ledger every tick; rounds.json is written under the lock (two writers gave a Windows sharing violation
that cut a ledger message off). The name step scales the wage behind the name price (a day's wage is not earned in ten
lab minutes); the node refuses a reservation the wallet cannot pay («Not enough BYTE …»).

## 13. Chip places certify every round, from round 0 (task da90, after generalprobe 4)

**What went wrong.** Generalprobe 4 (16.12.2026, 0.74, network 772c7f5a…) split the ledger for good: after round 4
the PC held 190 EB in circulation, the Phone B 200 EB, the Laptop 60 EB, the Phone C 0. Three causes, all in the code:
(1) without any stake the round was minted from every node's OWN view (timing rule): a missed reveal or a stake that
had not arrived = another mint; (2) rule receipts never travel (`balance.absorb_list`), so a different mint stays
different for ever; (3) the stake committee followed the mints (stake counts only with covered money): a node of
another view could not check the certificate and did not pass it on, so every node behind it never got it.

**The rule now (one rule from round 0, nobody special, no phase).** The voters of round s are its **chip places**,
one chip = one vote (`rounds.PlaceCommittee`): the places of the body's closing list and of every account this node
saw revealing in rounds s-1, s and s+1. At least two thirds of them (since task gp7, §19; «more than 2/3» before) sign the digest of the round body (slot `rc:<s>`, the
drawn proposer per slot as in §12), and every node mints exactly the certified body. **Nothing is minted from an own
view any more**, with or without stake. A round without any chip place (no relay can be paid) is certified by the
stakers of its epoch (their 20 %); a round with neither mints nothing (one History line per run of such rounds,
«Rounds a-b (n): … nothing to mint», not one per round: a node coming back settles up to 288 of them, and one event
each pushed every other event out of the last 200; task 6246). The places are the devices that do the work and
take the 80 %; a device without a chip has no vote, as it has no place (owner 16.12.2026 13:52).

**Proposer times.** With places the committee a node sees differs between views (a missed reveal = one place less),
so the proposer order of §12, computed over each node's own committee, gave two nodes the first slot and both voted for
their own body (the deadlock of lab run 3, seen in the tests of this change). Now every voter has a proposer time
drawn from its account alone (`Rounds.proposer_at`: hash of network, epoch, round, account, spread over one round after
the round is due); a voter asks for votes when its time has come, the others vote for the first verifiable body.
Since task 4de8 (§16, G3) the hash takes the voter's PLACE instead of its account (an account without a place: its
own id): all accounts of one chip share one proposer time, so 200 accounts on one chip no longer propose first in
nearly every round.

**Certificates travel and carry their proof.** A certificate carries the commitments and reveals of rounds s-1 to s+1
and the attestation records of its phone places (`Rounds.seal`), so a node that saw nothing of the round (it linked
late) checks it alone. Every node passes every well-formed certificate on once, also one it cannot check yet
(`first_sight`); such a certificate waits (`pending`) and is tried again every quarter round. Certificates are kept
until a checkpoint covers their round (archive `rounds_certs.jsonl`, appended, the only copy on disk since 0.155;
`rounds.json` carries a certificate only while its archive write failed, and the last two days are read back from the
archive at start) and go to every new link, each peer gets each certificate once (a flapping link gets only the new ones), so a
late node mints the whole history from them.
Stake statements that arrive before the round that paid their money wait (`Ledger.stake_wait`, `retry_stakes`)
instead of being dropped for good, and a vote request carries the stake statements of the body's stakers. Since task
3812 (security audit 6373, C5/C6) a statement is covered by CERTIFIED money only (the base, round rewards the node
derived itself, certified receipts; never a receipt heard by gossip), and when the waiting room is full a parked
statement of a key that holds nothing here makes room first (`docs/NOTARY.md`, «Security audit 6373, the owner's
decisions on the ledger»).

| Generalprobe 4 situation | Before (0.74) | After (da90) |
|---|---|---|
| six nodes, four different views of one round, no stake | each mints its own view: 190/200/60/0 EB | nothing minted until three of three chips sign; then the same receipts and the same circulation on all six, also on the node that saw no beacon at all |
| a node without a chip (Laptop) | stake committee of one: certified its own round | no vote, no certificate of its own |
| a node that cannot check a certificate | dropped it, did not pass it on | passes it on once, keeps it, mints it once the place is known |
| a stake statement before its money | dropped for good, committees differ | waits and is taken when the money arrives |
| a body that leaves the other places out, signed by its proposer alone | (timing rule: minted by its proposer) | 1 of 4 places at every node that saw the others: refused; the other three certify |
| a late node without a view gets that forgery first | (no certificates in the bootstrap) | takes it, then the real certificate replaces it (fork choice), same receipts as everybody |

Tests `tests/test_round_places.py` (13 tests; the 8 first ones red on main 7a8a9f1, the fork choice and input checks
came from the review), `tests/test_audit_gaps.py` K4 rewritten for
places (14 tests); lab `tools/start_rehearsal.py` green.

**Honest limits.** A round needs at least two thirds of its chip places online and agreeing (since task gp7, §19: two of
three; before, «more than 2/3» meant every one of three, and generalprobe 6 stood still on that), a round that stays
open is minted later when they are back (consistency before liveness). A node cut off from everybody
for longer than the window of three rounds sees only itself and may certify its own rounds alone, and a node that
links late with no view of a round may take a one-chip forgery that reaches it first; both HEAL by the fork choice of
a round (`Rounds._replace`): a certificate replaces the one held when it reaches the threshold over the places of both
bodies and the held one does not, the rule receipts of the weaker one are taken back. Honest nodes never replace a certificate
an honest majority signed. Until the real certificate arrives such a node shows the wrong round (and whatever it
accepted on top of it stays recorded after the heal). A place an honest node does not know yet (its
attestation record has not arrived) counts neither as voter nor in the total there (the certificate carries the
records, so this lasts only until the certificate arrives). An old phone batch that shares one place may sign two
digests through two of its phones (the place counts for both). The evidence of a certificate is taken before the
certificate is checked, so a withheld reveal can be published late that way (the one bit of seed bias a withheld
reveal always had; a body that is open here already does not change). `pending` keeps 256 rounds and drops the oldest
first: junk certificates can push a real one out, which then comes again when the node asks for the round. TPM bindings of PCs still reach other nodes only in
the build (`mesh/roots/tpm_purses.json`), not by gossip (area of the chip security, open).

**A crash that takes the ledger's tail (task 6246, generalprobe 5).** The PC (the only chip place) lost power on
17.12.2026 at 14:58. Its `rounds.json` and its archive `rounds_certs.jsonl` held the certificates of rounds 0-13, its
ledger only the rule receipts of rounds 0-7 (the snapshot of 14:05; the journal lines after it never reached the
disk, `node.log` shows NUL bytes in the same place). A held certificate counted as minted: the settlement skipped
the round, the same certificate from a neighbour was "held already", and rule receipts never travel, so the PC (and
its second node) stayed at 8 rule receipts, everybody else at 18, for good. Now `Rounds.heal_minted` runs at the first
tick after a start: for every held certificate it derives the certified body again (deterministic, the same for
everybody) and mints the receipts missing in the ledger; a round whose ledger holds rule receipts of ANOTHER body is
left to the fork choice (never the money of two bodies). The archive is read last line wins, so after a restart the
stronger certificate the fork choice appended counts, not the weaker one before it. On copies of the real data both PC
nodes go from 10 to 20 receipts and the same circulation as the laptop (66 000 000 000 000 000 000 200 units); the
laptop's copy heals nothing. Nothing in the rule changed: the same certified bodies are minted, only again where a
crash lost them. Tests `tests/test_round_heal.py` (5, all red on 0.77). Limit: a crash that also takes the archive
line heals only when a neighbour hands the certificate again (every new link gets them); the node's own payments
written after the last durable journal line are lost the same way (no fsync, task ada7) and come back only from
neighbours that hold them.

## 14. The beacon in time: no commitment after the reveals (task 96c3)

Finding of tasks 61b2 and 7bad (17.12.2026): the beacon history (`{"type": "beacon", "hist": true}`, sent to every new
link and passed on; since 0.141 once per peer, a returning link gets the rounds since the last hand-over, `Rounds.sent_hist`) was taken without any time check (`Beacon.take_commit(m, None)`). An attacker who saw the honest
reveals of round r+1 could try nonces offline until `seed_{r+1}` suited him (his relays drawn for the wage tickets of
round r), feed the matching commitment as history and reveal it in its round: every node took it and moved the seed.
The same hole sat in the vote request: a proposer could carry a commitment a confirmer never saw in time, the confirmer
took it in the catch-up and voted (the «honest limit» named in `mesh/rounds.py` until 0.76).

**The rule** (one rule for everybody from round 0 on, no limit, no special phase; the same as the wage tickets of
audit K1): a commitment for round r moves the seed on a node only if it ARRIVED there while round r−1 ran. Every node
notes the round of arrival (`lottery.Beacon.heard`; live messages: the round they came in, history, evidence and vote
requests: the round now; saved in `rounds.json` `cheard`, so a restart keeps what was in time; a file of 0.76 or older
has no `cheard` and its commitments stay in time as they were taken). `Beacon.timely(r)` = the reveals of round r
whose commitment was in time = the inputs of `seed_r`, the closing list and the round body. A late commitment stays a
valid message: its reveal is kept and travels on, and its chip place counts for the committee of the round
(`Rounds.seen`), so a late node still knows every place and a forgery with few chips does not reach 2/3 there. A
confirmer verifies a proposer's body only over revealers whose commitment it heard in time (`incompatible`: «a
commitment not heard in time here»); a missed REVEAL it still catches up from the vote request.

**A node that comes late** derives nothing from its own view anyway (§13): it mints the certified bodies, which carry
the seed and the closing list, so the history stays the same everywhere. Its own body of a round it missed lists no
late commitments; it cannot vote for the others' body of that round and mints the certificate.

| Situation | Before (0.76) | After (96c3) |
|---|---|---|
| commitment for r+1 fed as history after the honest reveals of r+1 (nonce tried offline) | seed_{r+1} = the attacker's choice on every node | the seed of the honest commitments; the late reveal is kept but moves nothing |
| proposer carries a commitment the confirmer did not hear in time | confirmer takes it in the catch-up and votes | no vote («a commitment not heard in time here») |
| node restarts in the middle of a round | (no time rule) | in-time commitments stay in time (`cheard`) |
| node links two rounds late, gets everything as history | derived the seed from the history | its own view lists nothing late; it mints the certificate, same receipts as the places that certified |

Tests `tests/test_beacon_time.py` (5 tests, the four node tests red on main dae58e2, the Beacon test errors there:
`take_commit` has no `heard`). `tests/test_audit_gaps.py` K4: the views of the three-views and certificate tests now
miss REVEALS (as the Phone B did on 16.12.), not commitments: a confirmer that missed a commitment no longer votes, by
design. A chip-signed own commitment counts as heard in the round it was made for; the node drops one the chip did not
sign before its round began.

**Honest limits.** A confirmer that was away (or cut off) while the commitments of round s+1 went out cannot verify the
bodies of round s; in a network of three chips all three must vote, so such a round stays open unless the away place
proposes first (its own body leaves the commitments it missed out and still verifies at the others; consistency before
liveness, §13). The
withholding bias is unchanged: whoever committed in time may still decide after seeing the others whether to reveal,
one bit per withheld reveal, and accounts without a chip place move the seed too (§5 «Beacon bias»).

**The clock of a device (task 909d, start check finding N7).** Commits, reveals and the proposer slots go by the device's
own clock; a device whose clock is far off commits for the wrong round and misses its reveals (the 150 s resend heals a
few minutes, not an hour). Since task 909d the node measures it without any rule: every heartbeat ping carries the
sender's time, the receiver keeps `link.clock_off` = neighbour's time − own time, and `/api/status` `clock` is the median
over the open links (`drift_s`, positive = this clock runs behind; `n`; `warn` past `CLOCK_DRIFT_WARN_S` = 60 s). One
event line «Check this device's clock: it is about 4320 s behind 3 neighbours; rounds and reveals go by the clock» when
the warning begins, one «Clock agrees … again» when it ends (`Node.clock_check`, never one per heartbeat). The app shows
the card «Check this device's clock» (byte-app `connection.js`). Nothing about the money changes: a device with a wrong
clock is treated exactly as before. Test: `tests/test_link_robust.py` `Clock`.

## 15. Economy audit 4de8 (20.12.2026): the real ledger of generalprobe 5 recomputed

Recomputed from copies of the PC and Laptop ledgers (rounds 0-421; script and raw data outside the repository, assistant
`state/tmp/4de8/tok/`), pinned in `tests/test_reward_audit.py`:

- No round over its reward + fees, no receipt number twice, every certified round minted, circulation = what the rule
  paid out − what was paid into it (PC 370,999,999,999,999,999,997,300 units = 371 × 10²¹ − 2700; Laptop one round
  further, 374,999,999,999,999,999,997,500). Both ledgers agree round by round.
- «4,000,000,000,000,000,000,200 units per round» = the whole relay pot (80 %, 40 EB: the PC is the only chip place,
  so it has all the wage weight) + two wage tickets of 1.00 BYTE (one place: each ticket drawn whole to it). The staker
  pot (20 %, 10 EB) is not minted because nobody staked. Rounds 0-9 (no ticket yet) paid the whole 50 EB as «start».
- What leaves the circulation for good today (named, not changed here, decisions open for the maintainer):
  - the reward of rounds without a chip place (331 of 422 rounds, 14-344: no chip place on their closing list after the power cut of 17.12.), the staker pot while nobody stakes
    (80 rounds × 10 EB), division remainders: the schedule then never reaches 21 YB (minted 375 × 10²¹ of 2,110 × 10²¹
    due by round 421);
  - the 20 % staker part of FEES while nobody stakes, and fee remainders: the fee is burned after all;
  - wage tickets that are paid but not in the certified body (not in time): 23-24 tickets of one payer (679a…), the
    payer's BYTE stay on the rule account; a ticket of 100 over three places pays 33 each, 1 unit stays;
  - name fees paid while no stake committee exists (the older record form with `name:`/`renew:` fees, `node.names_claim`
    without `_names_chained`): they have no fee certificate, `Names.pot_fees` never counts them, so they burn
    (closed for «payout:whole» networks in 0.82, §17).
- The other way (into the circulation without a ticket): rounds 12 and 13 paid a wage ticket of 100 out (role route)
  whose ticket receipt no ledger holds (the PC's own receipts 780-784 lost at the power cut of 17.12.). A route receipt
  is bound only by the global cap (`_rule_covers`), not by the tickets of its round in the ledger; letting tickets travel
  with the round certificate (`Rounds.seal`) would make every node hold them.

## 16. Anti-fraud audit of the relay and round reward (task 4de8, 20.12.2026)

Seven attack families tried as unit tests (`tests/test_attack_4de8.py`, 26 tests): a node without a chip, forged
attestations, one chip under many identities, copied chains and re-used chip signatures, Sybil keys, forged or repeated
receipts and tickets, relaying to oneself. Closed before and shown green: an emulator or software key, a node without a
TPM binding, 1000 keys without a chip get no place, no participation, no route, no start share and no vote; a self-signed
chain, a foreign root, a broken signature, a revoked serial, another app's key, an unlocked or unverified boot, an
attestation above the leaf, a chain replayed for another account or network, a software «TPM» nobody enrolled and a TPM
stamp copied onto another binding all give no place; 20 accounts on one chip or two accounts on one TPM are one place,
one participant, one vote; a chip signature of another round or network, a copied chain without the chip key: no place
in the round; a forged, changed, repeated or moved ticket and a ticket heard late in the own settlement do not count;
paying the own relay directly brings only the fee, circle wage tickets bring back the fair share of the places held.

Four gaps found and closed (each test RED on main 6bf47d0 = 0.78):

| Gap | Before | After |
|---|---|---|
| G1 the proposer leaves the honest places out of its body (it «missed» their reveals) | every honest place verified it (its revealers were known, the seed matched) and signed: 4 of 4 votes, one chip as first proposer took the whole round | a place refuses a body that leaves out its OWN chip-signed, timely reveal (`incompatible`: «my own reveal is left out»); a proposer that honestly missed one reveal still certifies with the others (3 of 4) |
| G2 a ticket heard late, carried by the proposer (K1 bypass) | the confirmer checked only «known here» and absorbed the ticket from the ask: 6 of 6 votes for a ticket ground onto three own places after the seed | a body ticket must be in time HERE as well (`incompatible`: «a ticket not heard in time here»), the K1 rule for every body |
| G3 proposer time per account | one chip with 200 accounts proposed first in 38 of 40 rounds (fair: 4) | drawn per place (`Rounds._draw`), the 200 accounts share one time |
| G4 root of trust only in the software-enforced list | a chain whose «locked, verified boot» was written by the OS (not the chip) held a place | only the chip's own hardware-enforced root of trust counts (`attest.check_record`) |

**Open, concept question (expectedFailure `test_proposer_may_not_leave_out_tickets_heard_in_time`).** A proposer may
still leave out wage tickets, also selectively after the seed (pay many small tickets in time, keep only those drawn onto
its own places, leave out the honest ones). A fix needs a rule on which tickets a body must hold. **Honest limits after
4de8:** a proposer may still leave out the reveals of fewer than 1/3 of the places (they refuse, the rest certifies);
attestation dates are not judged (documented in `mesh/attest.verify_chain`); a TPM place needs no per-round chip
signature (the enrolled AK is the device).

## 17. The whole round paid out: «payout:whole» (task 4de8, 20.12.2026; the rule is in every 0.81 build, no built network uses it yet)

The economy audit (§15) found that the rule of §9 lets BYTE fall short of 21 YB: a side without weight mints nothing
(no stake yet: 20 % of every round), and every division remainder stays unminted (a wage ticket of 100 over three relays
pays 33 + 33 + 33). A network whose genesis name ends in `| payout:whole` (`fairnet.make(..., payout="whole")`,
`python -m mesh.fairnet new "<headline>" --payout whole --out ...`) pays out the WHOLE reward + fees of every round that
has anyone to pay:

- a side without weight gives its pot to the other side (nobody staked: the relays take 100 %; no wage weight: the
  stakers take 100 %); with weight on both sides the split stays 20:80;
- the remainder of every pot goes one unit each to the largest remainders (then by account), the remainder of a wage
  ticket to its first drawn relays (`chip.extra` = 1, `chip.whole` = true; `reward.check_receipt` allows the whole pot
  and the extra unit only with the tag);
- every minting round then mints exactly `reward(r) + fees` (`tests/test_payout_whole.py`: 300 random rounds, the real
  case of the dress rehearsal 5: 50 EB instead of 40 EB per round; lab rehearsal `tools/start_rehearsal.py --payout whole`
  checks it on every node).

Why a tag in the NAME: the network id hashes the name (`balance.check_genesis`), so nobody can add or drop the rule for
an existing network, and a node without it (0.80 and older) refuses such a block instead of minting differently. Every
network made before (the dress rehearsal 5 of today) keeps §9 bit for bit.

Still not paid out with the tag (open decision of the maintainer): a round without any chip place on its closing list
and without a staker (nobody to pay: 332 of the first 421 rounds of the dress rehearsal 5, after the power cut of 17.12.).
Carrying such rounds forward would pay their reward to whoever comes first after the gap.

**Name fees paid while no stake committee exists** (the older record form: the record carries its receipt to the rule
account, no fee certificate) join the reward too since 0.82 (task 6042, 21.12.2026), in networks with the tag only:
`Names.pot_fees(..., older=True)` counts them for the first round that opens at or after the end of the epoch AFTER
the record's signed time `t` (the same boundary rule as for fee certificates, so a record has at least the rest of its
epoch plus two rounds to reach every node). `tests/test_names_fee_older.py`. The dress rehearsal 5 and every older
network keep burning them (bit for bit), because a node that heard such a record late would disagree on that round.

### Re-count of 20.12.2026 (task 9b08, `tests/test_supply_audit.py`)

An independent count against the code: the 73 eras plus the tail sum to exactly 21 YB (21 × 10²⁴ BYTE = TOTAL, to the
unit; last minting round 20,579,999, about 391 years); random rounds (20,000 in the one-off count, 3,000 in the test; all edge rounds, 0 to
40 relays, 0 to 17 stakers, fees up to 10²² units) never mint more than reward + fees under either rule, and under
«payout:whole» mint exactly reward + fees whenever a chip place or a staker with weight exists. Two consequences to know:
- A round with no chip place and no staker mints nothing under either rule, so 21 YB is the CAP, reached only if every
  round has someone to pay (the schedule is exact, the ledger can only be below it).
- With the tag, a round without wage traffic goes to the stakers by stake alone (they need no chip place, the pot is
  paid by stake, not by place); a round without any stake goes to the relays (chip places) alone.

## 18. Place lot: taking part in the control channel is the lot (0.89/0.90, task a2db, owner 21.12.2026 22:41)

**Decision (21.12.2026 22:41).** the owner's objection of 20:03: the app showed «Wage tickets · 1 B a round into the relay
pot», which read as «relaying costs 1 B a round», and a device that starts with 0 (the circulation starts at 0, §0) can
pay nothing. HARD condition (21:57): **a device with 0 balance must earn from its first round without paying anything.**
Decision: variant A of `docs/PLACE-LOT.md`: every checked chip place of the closing list holds **one free minimum lot**
per round; real, paid, forwarded traffic counts on top; the node's automatic ticket is off; the History card «Wage
tickets» disappears. Control-channel bytes do NOT count per byte (chatter is free to make: in one hour the PC heard
117 MB of beacon traffic and relayed 3,931 bytes, task 8675). Sybil: one place per chip, a key without a chip = 0 places.

**The rule (`lottery.derive`, `lottery.PLACE_LOT`).**

| | |
|---|---|
| Lot | every account that `lottery.taking_part` names (one per chip place of the closing list: commit + reveal in time, chip-signed, Relay switch on) starts the round with weight `PLACE_LOT` = `MIN_LOT` = 1 BYTE = 100 units = the weight of ONE relayed byte at the standard wage |
| On top | `lottery.wage_weights` of the drawn wage tickets, as before (§9): weight = units the place got from tickets |
| Role | `relay` for everybody; the `start` branch of `reward.rule_receipts` (equal shares while nobody has weight) is reached only without the chip rule (lab path `shared=False`) and on networks minted before 0.89 |
| Ticket | setting `wage_ticket` default 0 (off); set ≥ 1 BYTE it works as before (`tests/test_mainnet_start.py` switches it on) |
| Proof | the certified round body (seed, closing list, places, tickets, stakes, fees; §13): no new message, no new receipt type, no byte count of the control channel among the inputs |
| New network | a rule of the money never changes under a running network (15.12.2026 18:23): the lot holds only in a network whose genesis name carries the tag **`lot:place`** (`fairnet.place_lot`, like `payout:whole` §17; the default of every block made since 0.90, `python -m mesh.fairnet new … [--lot none]` for the old form). Generalprobe 6 (no tag) keeps the start-share rule, so nodes of every version mint the same receipts there; the place lot starts with the next network (reset only with the maintainer's yes) |

**Why a weight of 1 B and not an equal pot (variant B).** The traffic weight is DRAWN (the payer never picks the relay,
§9), so in expectation every place gets 1/N of every ticket's weight anyway; the size of the free lot only decides quiet
rounds and the spread. With real wage traffic (a 1-MB page = 10^8 units) the traffic decides, so a device that carries
data earns more than one that only stays online, and «80 % by proven relayed traffic» (15.12.2026 19:47) stays. Variant B
(equal relay pot per place, tickets without weight) would have made the issuance a dividend for being online.

**What changes in numbers (`tests/test_place_lot.py`, run on the real functions, four chip places A–D, round 5, 50 EB).**

| Round | before 0.89 | 0.89 |
|---|---|---|
| no ticket, no stake | A–D 12.5 EB each (role start) | A–D 12.5 EB each (role relay, lots 100 of 400) |
| **no ticket, A stakes (a quiet round, `payout:whole`)** | **A takes all 50 EB; B, C, D nothing** | A 10 EB (confirm); A–D 10 EB each (relay, 40 EB) |
| no ticket, A stakes, network without `payout:whole` | A 10 EB; 40 EB unminted | A 10 EB; A–D 10 EB each |
| one 1-B ticket of a stranger | drawn three 33/33/33, the fourth nothing | lots 133/133/133/100: the fourth earns 20 % |
| one 1-MB ticket of a stranger | drawn three everything | drawn three ~10^7 each, the fourth 100: traffic decides, the fourth still earns |
| 1000 keys without a chip + 1 chip | the chip everything | the chip everything |
| 5 accounts on one chip + 1 other chip | two equal shares | two equal shares |
| three places with 0 balance, round certified by them (lab, non-whole) | 1/3 of 50 EB each (start) | 1/3 of 40 EB each (relay), nothing paid, no «wage_ticket» event |

**Fit with the decisions.** 20:80 (15.12. 19:47) unchanged; «80 % by proven relayed traffic» kept as soon as traffic
exists; no caps, no phases, no special accounts (15.12. 17:15): `MIN_LOT` is an existing floor, the same rule from round 0;
relays free, no stake, no entry (W25): nothing to pay to take part; relay reward only with a checked chip (16.12. 13:52)
and one place per chip (15.12. 23:39): the lot hangs on `taking_part`, so k keys on one chip are one lot and keys without
a chip are none; anonymity: no new message.

**Honest limits.** Being present with a checked chip earns every round, also without ever carrying data: accepted on
purpose (owner 21.12.2026). A chip farm (one cheap attested phone = one place) earns per place while traffic is small
and by traffic later; the incentive is the same as the start share had (`tests/sim_sybil_devices.py`: 10 cheap chip
phones among 100 take 9.0 % before and after, task 8675). A proposer may still leave out the reveals of fewer than 1/3
of the places (§16): since 0.89 that costs the left-out places one round's lot each. A place that withholds its reveal
loses its lot for that round, which makes biasing the seed (§14) cost something for the first time.

## 19. Two steps to the round certificate, at least two thirds of the places (task gp7, after generalprobe 6)

**What went wrong (21./22.12.2026, 0.99, network 73403ab1).** The PC stood at round 152 with 134 rounds «open» (11,
13, 17, 20-151). Its log, every quarter round for a day: «Round 11: no certificate yet, 1 of 2 places on my inputs
(2 proposer(s) so far)»: the PC and the Phone F phone were the only two places of round 11 (the Phone A phone was
away), their views of the round differed (one of them heard a commitment or a ticket a moment late), each had voted
for its OWN body as the proposer of its slot, and a voter never signed a second digest for a round (§12). Two votes for
two bodies, each with 1 of 2, for ever. From round 23: «Round 23: the proposer's inputs do not verify here (a ticket
unknown here), no vote»: the Phone A phone had spent a day alone behind CGNAT, derived its rounds alone (1 of 1 in its
view), staked the money it minted («Stake set: 1999… BYTE locked in 9 lots») and paid wage tickets from it; linked
again, it proposed bodies with those tickets and that stake, which no other node could verify, and refused the other
two places' bodies in turn (its own timely reveal was left out of them, or their stakes were not its stakes). Three of
three places were needed («more than 2/3» of three = 3): every round from 23 on stayed open, although the PC and the
Phone F phone agreed on all of them.

**Two steps (Tendermint's rule, `mesh/rounds.py` «TWO STEPS»).** A binding vote is given only when it is KNOWN that
enough places can verify the body, so nobody is ever stuck on a body nobody else accepts:

1. The proposer (its place's drawn time in the current LAP: a new lap every round after the round is due, `Rounds.lap`,
   `slot_key` = «lap.draw») asks for PREVOTES on its body (`vote_ask` with `rc`, `body`, `slot`, `pv` = its own prevote,
   `reveals`, `tickets`, `stakes`): a signed «I can verify this body in this slot» (`rp:<round>/<slot>`), not binding
   (`Rounds.prevote_for`).
2. With prevotes of at least two thirds of the places (a POLKA, `Rounds.polka`) it asks again, polka attached
   (`polka`, `pv` = its own binding vote, `Rounds.commit`), and every place that verifies the body gives its binding VOTE
   for this slot (`rc:<round>/<slot>`, `Rounds.vote_for`); the certificate holds the votes of one slot (`slot` in the
   certificate; `notary.round_rid` takes the slot).

A place that has voted is LOCKED on that body: in later slots it prevotes only that body, unless the proposer shows
a polka for another body from a slot at or after the lock (`unlock` in the ask; then the lock moves); it never acts in
a slot lower than the last one it prevoted or voted in (slots are ordered by lap, then draw). A proposer that is locked
proposes the body of its lock with the polka it locked on. State per round in `rounds.json` («votes»: cur, pre, vote,
lock); a vote of 0.99 or older is dropped at the first start with the release after 0.99 (its one-step certificates still count, an ask of
that form gets no answer any more).

*Safety.* A certified body has binding votes of at least two thirds of the places in one slot; with fewer than a third
faulty, more than half of the honest places are locked on it. A polka for another body in a later slot needs two
thirds of the places to prevote it; the honest locked ones prevote only their body (they would need a polka for the
other body first, and we look at the FIRST such polka), so at most a third of the honest plus the faulty ones prevote
it: fewer than two thirds. No polka, no unlock, no second certificate. Two certificates in ONE slot would need places
that signed two digests in that slot: more than a third of them.

*Liveness.* A proposer whose body nobody else can verify (the Phone A's tickets, the one with the late ticket of round
11) gets no polka and binds nobody, itself included; the next proposer's body (the same lap: the places take their
turns by draw; the next lap otherwise) gets the prevotes of everybody who can verify it. What still leaves a round open:
views that are PAIRWISE incompatible (every proposer's body holds something another place heard late), until a body
everybody can verify is proposed.

**Slots that are really there (0.101, task 1999, generalprobe 7).** With 0.100 the one chip place of the new network
certified round 1 in 2.5 min and never rounds 0, 2 and 3. Two causes, both in the slots: (1) the draw was the same in
every lap, so the place drawn LAST (round 0: 1.00 of the lap) had a slot of 0 s in lap 0, in lap 1, for ever (round 2:
0.88, a 74-s slot); (2) the node asked for votes only every quarter round, so any slot shorter than 150 s was mostly
missed. Now every lap after the first draws anew (`_draw(s, account, lap)`, «|lap n» in the hash; lap 0 draws as before,
so every certificate of 0.100, all of lap 0, verifies unchanged), the draw spreads over the first three quarters of the
lap so every slot lasts at least a quarter round (`SLOT_MIN`), and the node looks at every tick whether its slot has
begun (`Rounds.my_slot`, `Node._round_round`) and asks at once; the quarter-round rhythm remains for the rest (repeat
asks, certificates from the neighbours). Nothing in the money rules changed.

**At least two thirds (`PlaceCommittee.threshold` = ceil(2n/3)).** 1 of 1, 2 of 2, **2 of 3**, 3 of 4, 4 of 5, 4 of 6,
5 of 7. Before: floor(2n/3)+1 («more than 2/3»): 3 of 3, 5 of 6. Both tolerate fewer than a third faulty places: two
sets of ceil(2n/3) places share at least n/3 places, at least one of them honest, and an honest place never signs two
digests in one slot. They differ only when n is a multiple of three, where «more than» demanded every place in a network
of three: one phone away or of another view blocked every round. The stake committee of payments keeps «more than 2/3
of the stake» (owner 14.12.2026 21:21, `notary.Committee`); the places' rule is a consensus mechanic, not a money rule
(20:80, 21 YB, the place lot are untouched). The proposer waits a moment longer for the remaining votes once two thirds
are in (`node.ROUND_GRACE_S`): a place that saw a reveal the proposer missed counts one place more and needs one vote
more than the proposer's own threshold.

**The island.** With 2 of 3 the majority's certificate reaches the threshold in the island's view too (it counts itself,
the committee is three): a round the island certified alone is REPLACED (`_replace`: 2 of 3 against 1 of 3, its rule
receipts taken back, the money it minted alone is gone, a stake from that money is uncovered), a round it voted nothing
on is minted from the certificate. One rule for everybody, no deadline, no special case: an island of one against two
loses, an island of two against one wins, and in a network of two places two islands of one are symmetric (nothing
decides between them; honest limit).

| Generalprobe 6 situation | 0.99 | after task gp7 |
|---|---|---|
| two places, each voted first for its own body (round 11) | 1 of 2 each, open for a day | no binding vote without a polka: the first proposer binds nobody, the second body (verifiable by both) certifies |
| three places, one of another view for good (the Phone A, rounds 23-151) | 3 of 3 needed: open | 2 of 3 certify, the third mints the certified body |
| the island's own rounds (1 of 1 alone) | its certificate stays beside the majority's (2 of 3 was below «more than 2/3») | the majority's replaces it, the money minted alone is taken back |
| the island voted nothing, the majority's 2 of 3 arrives | waits in `pending` for ever | minted |

Tests `tests/test_round_island.py` (11: threshold table, round 11 with two places, three places with one of another
view, the island that comes back with money and stake, the lock rule incl. restart), `tests/test_audit_gaps.py` K4 and
`tests/test_round_places.py` rewritten for the two steps; every test of the island file red on 0.99 where it touches the
old behaviour.
## 20. Secure element place (prototype, task c5a4, 22.12.2026; plan yes, no purchase: owner 24.12.2026, task 5194)

A Microchip ATECC608B-TNGTLS carries a factory certificate chain to «Crypto Authentication Root CA 002» and a P-256 key that never leaves the chip; `mesh/attest_se.py` makes it a place `S:<sha256 of the chip key>` when the chip signs this account's challenge, and `mesh/rounds.py` takes the chip's signature on every round's commit and reveal through the unchanged `attest.verify_chip`. The host is a Raspberry Pi Zero 2 W with the unchanged Python node; an ESP32 alone cannot carry a node. Honest limit: the chip proves itself, not the host; a place then costs a chip (≈ 2 USD) plus a host instead of a phone. Everything, including the fleet hardening and the bundled payout, in `docs/SE-PLACE.md`.

## 21. Seed from chip places only: «seed:chip» (task 5194, owner 24.12.2026 «Ja»)

**Rest of §14.** After the beacon window (§14) one bias was left and named: whoever registers many accounts WITHOUT a
chip reveals for all of them and then chooses which reveals to withhold, one bit of influence on seed_{r+1} per account,
free of charge. The chip places could not be multiplied that way (one chip = one place, §13), free keys could.

**The rule.** In a network whose genesis name carries the tag `seed:chip` (`fairnet.SEED`, `fairnet.seed_chip`, the
default of every block made since 0.108, `python -m mesh.fairnet new … --seed all` makes one without it), seed_r is
derived only from the timely reveals of accounts that hold a verified chip place (`Rounds.seed_inputs`: `place_of`
truthy AND the chip's signature on commit and reveal where one is due, `_placed`). Every other account may still commit
and reveal (the messages travel, nothing is refused), but its nonce moves nothing: one chip = at most one bit. The
closing list of such a network is the same set (`Rounds.closing`): no chip place, no seat; and a proposer's body that
names a revealer without a place is refused by every voter («a revealer without a chip place», `incompatible`). The
proposer's `revealers` are exactly the seed inputs of its view, as before.

**What does not change.** Money rules (20:80, 21 YB, place lot, whole payout), the two steps of §19, the beacon window
of §14. A network without the tag (generalprobe 7, network a007144e, and every older one) derives its seeds as before:
the tag sits in the name, so it is part of the network id (§17), and a node of 0.107 refuses a `seed:chip` block by its
name check instead of splitting. Lab networks of the tests are made with `seed=None` unless they test this rule.

Tests `tests/test_seed_chip.py` (the free key's reveal is in the seed of a plain network and not in the seed of a
`seed:chip` network; the closing list follows; a body naming the free key is refused; the tag is in the name and id).

## 22. Newest open round first; dead rounds leave the queue (task 9c9d, 24.12.2026)

**Found.** the owner, 24.12.2026 10:58, on the Phone A phone's Wallet: «I don't think staking works.» The numbers of the
card were right (1.28 ZB locked = 1.15 ZB active, 85 % of all stakes, + 133 EB unlocking; 223.92 EB earned), what did
not happen was any round reward since 23.12. 17:30. The PC at round 234: settled 232, certified up to 126, 106 rounds
open; its log every quarter round «Round 129: no certificate yet, 1 of 2 places can verify my inputs (lap 97, 2
proposer(s) so far)»; the phone's log «Round 130: the proposer's inputs do not verify here (a commitment not heard in
time here), no prevote» and, for 194 laps, «Round 38: no certificate yet, 1 of 3 places» for rounds 37-40 its own
checkpoints had covered since the day before. The internet links of the PC flapped between 17:24 and 17:35 (checkpoint
adopted from the phone at 17:31:40): the PC's bodies of rounds 129 and 130 carry a revealer whose commitment the phone
heard late, the phone's bodies would leave the PC out («my own reveal is left out», §16 G1). Two places, both must
sign (ceil(2n/3) = 2): those four rounds cannot be certified by anybody, which the rule accepts (§13: no certificate =
nothing minted, no fork). What the rule did not accept was what followed.

**Two faults.** (1) `Node._round_round` worked on `sorted(open)[:4]`, the four OLDEST open rounds, and on nothing
else while they stayed open: rounds 131-232, on which both places agreed, were never proposed; the whole network
minted nothing (relay part and stake part) for 17 hours. (2) The phone's rounds 37-40 lay below `rule_pruned_round`
(a checkpoint covers them, `take_round_cert` refuses every certificate for them) and still sat in `open`: the phone
proposed them for ever and, by fault 1, nothing else, so its own view of 127-130 was never put to the PC either.

**Fix** (`mesh/rounds.py`). `to_ask`: the open rounds the node works on now, NEWEST FIRST, at most `ASK_MAX` (4)
per tick; a round is due when my proposer slot of the current lap has begun and I did not ask in it yet, else when a
quarter round passed since the last ask; a round open for `STUCK_LAPS` (6) laps or more is asked once per round
(bounded cost of a round that stays open for ever). `drop_dead` (every tick): open rounds at or below the pruned
round, or older than `KEEP_ROUNDS` (their beacon messages are gone, no body can be derived or checked), leave `open`
with one History line «Rounds 37-40 (4): never certified, nothing minted; a checkpoint covers it now». `settle`
never opens a round a checkpoint covers. **What «covered» means here:** the rule account's counter is `round << 32 |
index`, and the checkpoint base carries its NEXT counter (`rule_pruned_round` = that round − 1): once a newer round is
minted and a checkpoint carries it, no older round can be minted anywhere any more (`record_rule` refuses a mint at or
below that round, the counter would go backwards). So «a late certificate still mints the round» (§13) holds only
until the next checkpoint with a newer round; after it the round's reward is never created (like a block nobody
found, the supply stays lower). On 24.12.2026 11:17 the PC minted round 233 four seconds after the fix and every node
dropped 127-232 (106 rounds, 5.3 ZB never minted) with the checkpoint of epoch 2996846. Tests `tests/test_round_liveness.py` (8): order and
bound, quarter-round rhythm, stuck rounds once per round, my slot acts at once and once per slot, dead rounds dropped
(checkpoint, messages gone), reload, settle.

**Still open by design.** The four rounds 127-130 of this network stay uncertified: with two chip places there is no
majority to break a tie; a third place (the Notebook, the Phone F phone) makes 2 of 3 enough (§19). The app says
«no round paid for N h» on the Staking card while the places certify no round (0.109).

## §23 A place goes away: what the network loses and what it never loses (0.110, task b235)

owner 24.12.2026 12:15: «Rounds should not get stuck.» Measured on the lab places (`tests/test_place_outage.py`):

- **Three places, one away:** every round certifies. Inside the window of three rounds after the absent place's last
  reveal its place still counts (PLACE_WINDOW), but 2 of 3 is enough (§19); after the window the two left are 2 of 2.
  The place that comes back takes the certificates (it voted for nothing) and mints the same bodies. Nothing stays open.
- **Two places, one away:** the two rounds whose window still holds the absent place need 2 of 2 and stay open; from the
  third round on the place left certifies alone (1 of 1). The absent place takes those certificates when it is back.
  The two open rounds never block a newer round (`to_ask` newest first, §22) and leave the queue once a checkpoint
  covers them (`drop_dead`): their reward is never minted (the rule counter floor, §22). So a network of two places loses
  at most three rounds of reward per outage (the round in settlement when the place vanishes, if its vote is still
  missing, and the two rounds of the window), never its liveness. A tie of two places on one round (each misses a commitment
  the other heard in time) costs that round the same way.
- **What the node says:** `Rounds.stuck` = rounds since the newest certificate held here while rounds are open (status
  `rounds.stuck`, `stuck_warn` = 4, `last_certified`). Past four rounds the node writes one History line an hour, «No round
  certified for N h (N rounds): the chip places are away or disagree; no relay or stake reward is paid until they certify
  again», and «Rounds certify again» when it is over (`warn_stuck`). The app shows the same number on Home (card «Relay for
  others», third row in the warn colour) and on the Staking card. The stall of 23./24.12. (106 rounds, 17 hours) was seen
  by nobody until the owner asked; now every device says it within 50 minutes.
- **Real network 24.12.2026 (a007144e, two chip places PC-TPM and phone C):** the PC's app and node were stopped on purpose
  at 12:26:49 (round 242 running, 240 settled). Phone, VPS node and the laptop: round 241 «no certificate yet, 1 of 2 places
  can verify my inputs» from 12:34, dead at 12:41:46 («a checkpoint covers it now»), 242 dead 12:51:42, 243 dead 13:01:42
  (closing list 4 without the PC); **round 244 settled (certified) at 13:07:58 by the phone alone**, 50 EB paid by the rule,
  48.66 EB to the phone. The PC came back at 13:10 with 0.110 and took the certificate (its log). Three rounds of reward
  lost, no round blocked, no hour of standstill. The floor that kills an open round is the first checkpoint after its
  settlement (`Ledger.rule_round_bound`: the last round settled before the epoch begins), about ten minutes.
- **Honest limit, unchanged:** two places cut off from each other for longer than the window each certify alone, and
  nothing decides between two islands of one (§19); the stake checkpoint of the larger staker still unifies the ledger.
  A third place ends that: the majority of two replaces the island of one (`_replace`, `tests/test_round_island.py`).


## §24 Release check of 24.12.2026 (task 803e, 0.111): what the consensus still lacks, in plain words

Read-only review of 0.110 before 3 January (four reviewers over consensus, money core, genesis procedure, chips, wallet,
privacy, network reach, battery, licences; report in the maintainer's notes). Nothing of the money core was wrong: 21 YB
exact, every money rule bound to a genesis tag, double spends proven, places only with a chip. Open, by weight:

1. **Stale stake has no liveness rule.** `notary.Committee` weighs every stake statement whose `until` is None; a staker
   that is gone (lost phone, dead disk) keeps its weight for ever, nobody can unbond for it. On 24.12. the everyday phone
   held 86.8 % of the stake (`/api/status` `stake.committee.largest_share`): without it no payment, name or checkpoint can
   be certified, and the PC alone (13.2 %) cannot either. Rule proposal (new network only, a name tag): a stake that cast no
   vote for N epochs leaves the committee weight until its next vote. Until then: at least four stakers of similar size so
   that one lost device keeps the rest above two thirds.
2. **Three places, one faulty: two valid certificates.** With n = 3 the threshold is 2; a proposer can send body X to A
   and body Y to B and collect {M,A} and {M,B}. `_replace` keeps whichever came first (both reach the threshold), a
   place without stake is never slashed. Fix: count a double signature of a place in one slot as equivocation also
   without stake (drop the place from `PlaceCommittee` for a while, gossip the proof) and choose deterministically between
   two full certificates (more distinct places, then the smaller digest).
3. **Island rollback leaves the spent money.** `_replace` unrecords the island's mint (`led._unrecord`) but not the
   payments made from it: the payee keeps the money, the payer's cover goes negative until the next checkpoint.
4. **A commitment missed in round r-1 is late for ever.** `lottery` drops a live commitment for r that arrives in r;
   `_resend` only repeats c for r+1; the place that missed one frame is «not heard in time» and the proposer may not leave
   it out → with two places a stalemate, with three a round of two. Cause of the 23./24.12. standstill. Fix: accept
   commitments arriving in the first seconds of r as heard in r-1, publish reveals a little later.
5. **Checkpoint floor.** A round not certified within ~6 min of its due time (next epoch + 90 s grace) is lost for good
   (§22). By design, documented; with two or three places every hiccup costs rounds. More places is the remedy.
6. **Certificate size** grows with the places (evidence ×3 rounds, attestations up to 512 × 2–4 kB) against the frame cap
   of 4 MB; fine for tens of places, to be paged before hundreds.

None of these needs a new block before 3 January except the liveness rule (1), which is the owner's call; 2–4 are fixes of
one to two days each and keep the network id.

## §25 A stake counts only while it is alive: «stake:live» (0.112, task 4616, owner 24.12.2026 21:51 «Ja»)

Closes item 1 of §24 for every network made from now on. In a network whose genesis name carries the tag `stake:live`
(`fairnet.LIVE`, `fairnet.stake_live`; the default of `fairnet.make` and of `python -m mesh.fairnet new` since 0.112,
`--stake forever` cuts a lab block with the old rule) a stake statement weighs in epoch e only while it is fresh:
`e - epoch_of(t) <= notary.LIVE_EPOCHS` (36 epochs = 6 h). Committee weight (`notary.build_committee`) and the 20 %
staker share of every round (`notary.stake_weights`, §9) follow the same test, so a staker that is gone neither blocks
certificates nor earns. The holder renews its statement by itself every `notary.RENEW_EPOCHS` (12 epochs = 2 h): the same
lots signed again with a newer `t` (`Ledger.renew_stake`, node tick), an ordinary statement for every other node. The money
rules are untouched: nothing is minted or burnt by the rule, locked money stays locked, unbonding and slashing are as in
`docs/NOTARY.md`. A network without the tag (generalprobe 7 and every older block) weighs every statement for ever; the tag
is part of the network id, so no node can add or drop it, and a 0.111 node refuses a `stake:live` block by its name check
(§17, §18, §21). Details and the choice of 36/12 in `docs/NOTARY.md` «A stake must stay alive»; tests
`tests/test_stake_live.py`.

## §26 Eight decimals and the power-of-two issuance: «units:8» and «supply:2^82/2^16» (0.122, task 44bc, owner 25.12.2026)

> **Superseded as the default on 25.12.2026 23:29 by §29** (`supply:2^80/2^16`, task 0a10, 0.125: the same rule with 2^80 units a
> round, a quarter of the amounts below). The unit rule `units:8` of this section stays the default; the tag `supply:2^82/2^16`
> stays valid for a block that carries it (none of the real networks does).

**Decision.** 14:27 «Ok mach 8 stellen»: 1 BYTE = 100,000,000 units like Bitcoin (analysis of the day, assistant
`reports/byte-menge-rechnung-22fb.md`: the homage schedule mints about 300 times the yearly traffic of the world). 14:49–14:51:
halving about yearly instead of every four years, start reward and halving interval as **powers of two in ledger units** so every
halving is exact; the total is free («It does not have to be close to 21»), a sensible size against the traffic of the world.

**Rule.** Two tags in the genesis name (`fairnet.name_for`, both the default of `fairnet.make` and `python -m mesh.fairnet new`):

| Tag | Meaning | Without it |
|---|---|---|
| `units:8` | 1 BYTE = 10^8 units, eight decimals; smallest receipt still 1.00 BYTE | 1 BYTE = 100 units (every network before 0.122) |
| `supply:2^82/2^16` | 2^82 units a round (48.357 PB), halved every 2^16 = 65,536 rounds (455.1 days), 83 eras down to one unit, total 2^16 × (2^83 − 1) = 633,825,300,114,114,700,748,351,537,152 units ≈ 6.338 ZB; no tail round: `sum(2^82 >> k) = 2^83 − 1` exactly | 50 EB a round, 210,000 rounds, one unit a round after the halvings until exactly 21 YB |

A node applies the rules of its block when it opens the ledger (`units.apply`): `reward.TOTAL`, `ROUND_REWARD`,
`HALVING_ROUNDS`, `ERAS`, `LAST_ROUND`, `lottery.PLACE_LOT`, `notary.MIN_STAKE`, `pricing.RATE_BASE` (1:1 = one BYTE per relayed
byte = 10^8 units), `shares.PRICE_STEPS`, `contacts.MB` follow (`units.on_change`). `fairnet.check` compares a block's
`units_per_byte`, `round_reward`, `halving_rounds` and `max_supply` against the schedule of ITS tags (`reward.schedule`) and
refuses `supply:2^82/2^16` without `units:8`. Everything else of the reward (20:80, place lot, whole payout, seed from chip
places, live stakes, two steps to the certificate) is untouched; the 20 % stake pot is `floor(0.2 × reward)`, the relays take
the rest (2^82 is not divisible by 5, so the relay pot is one unit above 80 % — the tests use `reward.pots`).

**Numbers.** First year 2.54 ZB (40.1 % of the total; about 28 % of the 9.2 ZB the world moves a year), four years 88.8 %,
ten years 99.6 %; last minting round 5,439,487 (about 103 years). Era 1 begins 2.4.2028. Per person of 8.2 billion about
770 GB of BYTE. Width 99 bits: `u128` and Python `int` fit; the app counts in BigInt and the node sends text twins.

**Why 2^82 and 2^16.** 2^16 rounds of 600 s are the power of two nearest a year (455 days; 2^15 = 228 days). 2^82 units puts the
first year at the size the analysis recommended (option B: about a quarter of the traffic of the world); 2^83 would double it
(12.7 ZB total), 2^81 halve it (3.2 ZB). An 8-minute round would make 2^16 rounds 364 days, but the round length is tied to
the epochs of the stake committee and to every device test: it stays at 10 minutes.

**Tests.** `tests/test_reward.py` `Schedule` (both rules, every halving exact, closed formula = sum), `tests/test_supply_audit.py`,
`tests/test_fairnet.py` (tags, mixes refused, ledgers follow their block), `tests/test_units.py` (constants under both rules,
node status of a legacy network and of a units:8 network), `tests/test_relay_price.py` `EightDecimals`; lab rehearsal
`tools/start_rehearsal.py` on a block with both tags.

## §27 Audit dc24 of names, name price and the attestation book (25.12.2026)

Eight findings of the internal audit, closed in `mesh/names.py`, `mesh/nameprice.py`'s basis (`Ledger.rule_day`,
`Node._relay_wage`) and `mesh/attest.py`; the price rule of §8 and byte `docs/NAMES.md` §14 is untouched. Tests:
`tests/test_audit_dc24_names.py`.

- **A chained record pays only with its certificate.** A claim or renewal of the confirmed form (`prev` present) that
  carried a self-signed `fee` receipt was certified without commit and without money: `needs_fee` saw the receipt and
  said «paid», and nothing ever checked that receipt against a ledger (a confirmer who saw a reveal could take the name
  that way). Now `check` refuses a chained record with an embedded fee («fee»), `needs_fee` ignores the embedded fee on
  chained records, and `needs_commit` follows. The older, unchained form (fee inside the record, before the first stake)
  folds as before. A chained record with an embedded fee that some store certified before this version no longer counts
  as paid there; it never put anything into the pot.
- **Records from the future are refused by the confirmers too.** `vote_for` and `add_bundle` apply the `WINDOW` test
  `add` always had; a slot can no longer be locked by a claim dated years ahead, and `_fold` counts a certified record
  from the end of its certificate's epoch at the latest (`min(t, (epoch + 1) · EPOCH_S)`), so one fee buys one year from
  the certificate, never «t + 1 year».
- **The relay wage survives checkpoints.** `Node._relay_wage` read the day's relay/start receipts from the ledger's
  list; `adopt_checkpoint` prunes every rule receipt of a settled round, so after the first checkpoint of a day the
  price on that node fell back to «unknown = the whole pot of a day for one place» (0 places, `known` False) while a
  node without checkpoints computed the real wage: the confirmers disagreed on `fee_due`. Verified with a real
  `Ledger` (144 rounds, two places: the price doubled after the checkpoint). Now `Ledger._record` notes every
  relay/start receipt in `Ledger.rule_day` (round → {account: units}; one such receipt per account and round, so a
  rebuilt list changes nothing), saved with the ledger state, pruned beyond three days, and `_relay_wage` reads only
  that table. The price is the same before and after a checkpoint and after a save/load.
- **The attestation book is bounded.** One chip with ever new accounts filled `attest.json` (rewritten per record) and
  the `attest` gossip without end. `attest.Book` keeps at most `PLACE_MAX` (8) records per place, the newest by `t`
  (a phone has a handful of user profiles); records without a place (unlocked boot loader, software key, revoked) stay
  in memory only, `NOPLACE_MAX` (64) of them, never saved or gossiped: the app sends its chain again when the node has
  no record (`need_chain`). `Book.take` checks the types of `t` and `account` before it compares them (a string `t` for
  a known account raised and dropped the whole gossip batch). Every certificate above the leaf of a chain must be a CA
  (`BasicConstraints`), as `attest_se` already demanded.
- **set and transfer need an owner.** `names.add` kept, saved and gossiped `set`/`transfer` records of any key on any
  unclaimed name (60 per name, names unlimited). Now a provisional `set`/`transfer` is kept only when the name has a
  current period and the signer is its owner by this node's state («invalid:owner» otherwise); certified bundles skip
  the test (their confirmers checked the owner, and a bundle may reach a cache before the claim it follows). A
  stranger's set that arrives before the claim it belongs to is refused and comes back with the next `names_query`.
- **Skeleton order.** `_SKELETON` ran the digraph rules (`rn`→`m`, `vv`→`w`, `cl`→`d`) before the single characters
  (`1`→`l`, `0`→`o`), so «c1oud» and «cloud» were different words. Single characters first now: `same_word("cloud",
  "c1oud")` and `same_word("vvorld", "w0rld")` hold.

## §28 Audit dc24 (25.12.2026): the round consensus made live and deterministic where it was not, no rule touched

Found by reproduction in the code of 0.116 (tests `tests/test_audit_dc24_rounds.py`, 15 tests, red before where they
touch the old behaviour). Nothing of the money rules changed (who is minted what, the lots, 21 YB, 20:80, the chip
places, the closing-list rule, the thresholds of §19); the network id stays.

| | Before | Now |
|---|---|---|
| **A. Votes of the threshold, no certificate** (HIGH, liveness). Only the proposer assembled a certificate. With three places a proposer that showed body X to A and body Y to B in one slot collected {M, A} and {M, B}, kept both, and the round stood still for good: A and B were locked (1 of 3 each in their own hands) and could neither certify nor ask again. | open for ever | **Whoever holds binding votes of the threshold holds the certificate** (`Rounds._certify_now`): a place whose own vote completes the threshold with the proposer's vote (`pv`, two of three) takes the certificate at once and the node spreads it to every link (`new_certs`, `drain_certs`, `Node._vote_ask`). The lock keeps `pv`; a locked place without a certificate asks again IN ITS LOCK SLOT with the proposer's vote and polka (`Node._round_round`), the other locked places return their stored votes (`vote_for`: «have» of the same digest), a place that never saw step 2 votes now, and the asker assembles the certificate (four places: three votes). |
| A second, DIFFERENT commitment of one account for one round | silently ignored | kept as evidence (`lottery.Beacon.double_commits`, `Rounds.equivocations()`, `/api/status` `rounds.equivocations` / `equivocation_list`). Which commitment counts is unchanged (the first heard); what follows from the evidence is the owner's rule question (§24 item 2). |
| **B. Two FULL certificates of one round** (§24 item 2) | whichever arrived first stayed: the round's money split across honest nodes for good | every node ranks them alike (`Rounds._rank`): **more distinct places, then the smaller digest of the round body**; the weaker one is unrecorded and the stronger minted (`_unmint`) wherever it ranks lower, so two nodes that got them in opposite order end with the same certificate and the same rule receipts. The same body with another set of votes is no choice (same money, the held one stays). A place whose votes sit in both certificates of one slot is evidence (`double_votes`, in `equivocations()`), visible and not punished. |
| **C. A record only the proposer holds** | a place that lacked an attestation record, a TPM binding or a fee bundle by gossip refused the body for good («places», «fees») | the vote request carries them (`Rounds.ask_records`: the attestation records of relays and revealers as `seal` puts into a certificate, the TPM purse bindings of those accounts from `node.tpm_book`, the certified name-fee bundles `names.pot_fees` counts for the round), the place takes them through its own books before it judges (`catch_up` → `_take_records`: `take_attest`, `tpmchip.Book.take`, `names.add_bundle`). Forwarded asks keep them (`attest`, `tpm`, `fees`). Not carried: name fees of the OLDER record form (`pot_fees(older=True)`, networks with `payout:whole`): they travel as records, not bundles. |
| **D. rounds.json missing, corrupt or of another network** | `_load` returned before `_load_certs`: the archive was ignored, `heal_minted` healed nothing, the settlement opened certified rounds again | the archive is loaded in every case (`_load` → `finally: _load_certs()`). |
| **E. A certificate over a ledger holding another body's receipts without any certificate** | `record_rule` skipped the ids it held: the node reported body B while keeping body A's money | the certificate is the only proof there is: the other body's receipts are taken back and the certified body minted whole (`_holds_other_body`, `_unmint`, History «replaced»). A ledger holding part of the SAME body only gets the rest (as before). A round with a held certificate AND another body in the ledger stays with the fork choice (`heal_minted`); its guard compares the receipts' content now too, not the ids alone, which two bodies share. |
| **F. The resend of the reveals of r−1** | sent as live messages, which `Beacon.take_reveal` refuses outside their round: dead code | sent as history (`_resend`, `{"hist": true}`): they are the closing list of round r−2, settled 30 s into round r, so a leaf that missed one still gets it in time. |
| **G. Chip-signature cache after a new attestation record** | `chip_ok[(round, account)]` answered for the old leaf key until a new beacon message arrived | `Rounds.forget_chip(accounts)` on every record taken (`Node._attest_msg`, `_take_records`). |
| **H. A commitment delayed across the round boundary** (§24 item 4) | late for ever: the place «not heard in time here», with two places the round lost | a LIVE commitment for round r that arrives in the first `COMMIT_GRACE_S` = 5 s of round r (capped at a twentieth of the round) counts as heard in r−1 **on this node** (`Rounds.in_grace`, `_take`). Local tolerance only: `heard` was always each node's own judgment of arrival (§14), what the places agree on stays the certified body, and history, evidence and vote requests take nothing in time (unchanged). So that the window opens no hole of §14, the node publishes its own reveal for r only `REVEAL_DELAY_S` = 2 × the grace into the round (`_publish`). Honest limit: nodes of 0.116 and older publish their reveal at the first tick, so during a mixed-version period a commitment made within those 5 s after such a reveal is in time at the new nodes; and a commitment delayed by more than the grace (a link flapping for minutes, as on 23./24.12.) is late as before. |

Tests of the older behaviour adjusted where it legitimately changed: a place whose vote reaches the threshold holds the
certificate before the proposer hands it over, so `take_round_cert` of the proposer's copy answers «held already» there
(helper `holds` in `tests/test_round_places.py`; used in `test_round_island.py` (four tests), `test_round_places.py`
(one), `test_round_heal.py` (the fixture), `test_place_lot.py` (two)); the lock test of `test_round_island.py` switches
the self-certification off to look at the lock alone.

## §29 2^80 units a round: «supply:2^80/2^16» (0.125, task 0a10, owner 25.12.2026 23:11–23:29)

**Decision.** 23:11: the reward of a round should be a round number (50 PB), 23:18 1 PB, 23:21 2^47 BYTE; **final word 23:29:
exactly 2^80 smallest units a round** (about 12.09 PB at eight decimals), the round stays 10 minutes, the halving every 2^16 =
65,536 rounds (455 days) by an integer shift, so **80 halvings down to one unit, then nothing**: the main payout takes about 10 years (40 % of the total after one year, 89 % after four, 99.6 % after ten), then a very long tail of minimal remainders down to the last unit after about 101 years,
**total 2^16 × (2^81 − 1) = 2^97 − 2^16 units ≈ 1.585 ZB**. The same family as §26 (2^82), a quarter of its amounts.

**Rule.** The tag `supply:2^80/2^16` in the genesis name (`fairnet.name_for`; the default of `fairnet.make` and of
`python -m mesh.fairnet new` since 0.125; `--supply 2^82` (or `pow2`) and `--supply legacy` cut the older rules). The reward
counts in units, so the tag needs `units:8` like `supply:2^82/2^16` (`fairnet.make` and `fairnet.check` refuse the mix).
`units.supply_of` reads the tag, `reward.schedule(per_byte, units.SUPPLY_2_80)` derives the constants
(`reward.POW2_EXPONENT`), `fairnet.check` compares a block against the schedule of ITS tags.

| | `supply:2^80/2^16` (0.125) | `supply:2^82/2^16` (0.122–0.124) | no tag (before 0.122) |
|---|---|---|---|
| Era 0 reward | 2^80 = 1,208,925,819,614,629,174,706,176 units = 12,089,258,196,146,291.74706176 BYTE ≈ 12.09 PB | 2^82 units ≈ 48.357 PB | 50 EB |
| A day (144 rounds) | 144 × 2^80 = 174,085,318,024,506,601,157,689,344 units ≈ 1.741 EB | 6.96 EB | 7.2 ZB |
| A year (52,560 rounds) | ≈ 635.4 EB (40.1 % of the total) | 2.54 ZB | 2.63 YB |
| Era | 2^16 = 65,536 rounds = 455.1 days (era 1 begins 2.4.2028) | the same | 210,000 rounds = 1458.3 days |
| Halvings | 80, every one exact (integer shift of a power of two); era 80 (from round 5,242,880, 10.9.2126) pays one unit a round, era 81 nothing | 82 | 72 at two decimals, then the tail of one unit a round makes the sum exactly 21 YB |
| Eras down to one unit | 81; last minting round 5,308,415 (9.12.2127, 100.9 years after round 0; 99.7 years until the one-unit era) | 83; 5,439,487 | 73 (two decimals); 20,579,999 with the tail |
| Total | 2^16 × (2^81 − 1) = 2^97 − 2^16 = **158,456,325,028,528,675,187,087,835,136 units = 1,584,563,250,285,286,751,870.87835136 BYTE ≈ 1.585 ZB** (97 bits) | 2^16 × (2^83 − 1) units ≈ 6.338 ZB | 21 YB |
| Era 0 mints | exactly 2^96 units ≈ 792.3 EB = half of the total plus the 2^16 units of all later eras together | 2^98 units | half |
| Minted after 1 / 4 / 10 years | 40.1 % / 88.8 % / 99.6 % | the same | 24.9 % / 50 % / 75 % |
| Per person (8.2 billion) | about 193 GB of BYTE | 770 GB | 2.56 PB |

**What does not change.** 20:80 (the 20 % stake pot is `floor(0.2 × reward)`; 2^80 is not divisible by 5, so the relay pot is one
unit above 80 % — the tests use `reward.pots`), the place lot, whole payout, seed from chip places, live stakes, the two steps to
the certificate, the unit rule `units:8`, the smallest receipt of 1.00 BYTE, the round length of 600 s. A network without the tag
keeps its rule for ever (generalprobe 7 keeps 50 EB / 210,000 / 21 YB); no real network was ever cut with `supply:2^82/2^16`, the
tag stays valid for a lab block. Scale against the world: 635 EB in the first year is about 7 % of the 9.2 ZB the world moves a
year (§26 put 28 % there); at a relay price of 1:1 (a network before 0.197; under «price:fee» a relay's fee is 1 % of the bytes by default, PRICING.md) the network pays for about 1.7 PB of relayed traffic a day in era 0.

**Tests.** `tests/test_reward.py` `Schedule` (all three rules: constants, every halving exact, closed formula = sum, era 0 = 2^96
units, 40.1 / 88.8 / 99.6 %), `tests/test_supply_audit.py`, `tests/test_fairnet.py` (default tag, the 2^82 tag on request in both
spellings, mixes and wrong constants refused), `tests/test_units.py` (status of a node on a new block: `max_supply_text`
«1584563250285286751870.87835136»), `tests/test_names_price.py` (the biggest possible daily wage behind the name price is 80 % of 2^80 units × 144 =
1.39 EB; since 1.1.2027 a name costs 100,000 s of it and on day 0 the pot is shared among the verified places, task b07f); `python tools/supply_check.py` prints all three schedules (RESULT OK).

## §30 One device never fixes a state: the checkpoint needs the remembered chip places (0.128, task fed9, 26.12.2026)

**What happened (25.12.2026, network a007144e).** Phone A lost its tunnel at 16:04 and ran alone for a few hours with its
app in the background (no chip signature, so not even its own place on its closing lists: «0 relay(s) on the closing
list»). After three rounds its place committee was empty and every round fell to the stakers' committee (§13, audit
K4), in which phone A held **96 % in its own view** (the PC's new stake statement of 22:31 was covered only by rewards
phone A had not seen). It minted 48 EB a round to itself and at 17:39 certified a **checkpoint alone** («certified by
1 confirmers») with that money inside. Back in the network (22:58) its island round certificates were replaced by the
fork choice (§19), the checkpoint was not (a checkpoint has no fork choice: it is final by design), and it kept doing
so (epoch 2997066 at 00:01). On the PC phone A weighed 42 %, so no checkpoint of phone A ever passed there, and the
PC's stake of 7236 EB was uncovered in phone A's base. Two ledgers for good: every round body since 449 was refused
as «stakes» on both sides («the proposer's inputs do not verify here (stakes)»), nobody was paid, and phone A's lone
checkpoints covered the open rounds («never certified, nothing minted; a checkpoint covers it now»).

**Root cause.** The stake is a weight, not a quorum of devices: a single device that is the majority of the stake in
its own view is allowed to make the state final while every other device is merely away. The round consensus already
has a quorum of devices (the chip places, §13); the checkpoint had none.

**The rule (mesh/notary.CheckpointCommittee, Ledger.cp_committee, Rounds.remembered_places, PLACE_MEMORY = 144).**
1. A chip place seen revealing with its chip in the last 144 rounds (one day) is **remembered**.
2. A checkpoint certificate needs **more than 2/3 of the stake (as before) AND at least two thirds of the remembered
   places** (ceil(2n/3) distinct places among the voters: 2 of 2, 2 of 3, 3 of 4). A remembered place without stake is
   a confirmer of the checkpoint too (weight 0 in the stake part). `check_cert`/`make_cert` are unchanged: the
   committee's `weight()` is 0 when the places are short, whatever the stake says.
3. A round without any chip place on its list falls to the stakers **only when no chip place was seen in the last
   day**; with remembered places it waits for a body that carries a place (the PC's, when it is back) or stays open.
   Nothing is minted from an island. (Until 0.178. Since 0.179 the stakers never certify a round, and a node that knows
   fewer than two places certifies nothing at all: §39.)
4. A node that remembers no place (brand-new, before the first reveal of a network) checks the stake alone, as before
   (weak subjectivity, docs/NOTARY.md: the first checkpoint is taken on trust from an own device or a contact anyway).

**Honest limits.** A place that leaves for good blocks every checkpoint for one day (the memory window), then it is
forgotten and the rest continue; the rounds stay as in §23. A node that was away itself remembers the places it saw
before it left, so it never checkpoints alone either. Two islands of one device each in a network of two places are
symmetric: neither fixes anything until they meet again (that is the point). The checkpoint still has no fork choice;
with islands unable to checkpoint there is nothing left to choose between.

**Tests.** `tests/test_island_checkpoint_fed9.py` (7): the phone alone with 96 % makes a certificate with the stake-only
committee of 0.126 (the proof of what went wrong) and none with the checkpoint committee; the PC refuses the lone
certificate, both places make it, a place without stake votes, a node without memory decides by stake alone, a round
without places waits while places are remembered and falls to the stakers only without any; the committee arithmetic
(two accounts of one chip = one place). The real network was reset to a new block (Vor-Start-Netz 8, 206b901a) after
the owner's word of 25.12.2026 23:59 («Chain kannst du auf null setzen»): the split state of a007144e is archived under
`networks/` on every device, nothing deleted.

## §31 Security audit of 26.12.2026 (task 6373): the beacon copy fixed, the round body's ticket check decided in §33

[`docs/SECURITY-AUDIT-6373.md`](SECURITY-AUDIT-6373.md) has every finding. Two touch this file:

- **Fixed (D1).** The chip signature of a beacon message is the loose field «chip» (the account key signs commit and
  reveal without it, §13) and `Rounds._take` kept the FIRST copy per round, account and kind for good. A neighbour that
  stripped or spoiled «chip» and forwarded fast took a phone's place in every node its copy reached first: that node saw
  the phone «not chip-signed», another closing list, another seed, no certificate with two places. Now a copy with the same
  account signature whose chip signature verifies replaces a held copy whose does not (never the other way), the same
  message again is dropped before any signature check, and a message for a round more than `FUTURE_ROUNDS` (2) ahead is
  dropped. The money rules are untouched. `tests/test_security_6373.py` BeaconChipCopy.
- **Ledger decisions built (task 3812).** C1/C8 (certificates from the network count for two hours, a certified slot is
  never re-certified), C4 (the 21 unbonding days run from each node's first sight of the unlock), C5 (stakes covered by
  certified money only), C6 (free keys cannot evict waiting stake statements) and A3 (the checkpoint body is never cut;
  too big for one frame = not built) are in `mesh/balance.py` / `mesh/notary.py`, described in
  [`NOTARY.md`](NOTARY.md) «Security audit 6373, the owner's decisions on the ledger». The staker share of the round
  reward (§9) and every money rule are untouched.
- **Decided (B1, task 3812, §33).** `Rounds.incompatible` checked the proposer's body ONE way: every ticket in the body
  must be known and timely here; a ticket heard in time here that the body leaves out was not missed. That was deliberate
  since gp7 (§19: a body without a ticket a place heard late must still certify, or two places stand still for a day), but
  it let a proposer that knows `seed_{s+1}` leave out the wage tickets drawn onto other places and keep those that fall on
  its own (the left-out tickets' money stays on the rule account; the same for up to a third of the revealers). Since
  0.132 the check is symmetric in the first lap after the round is due and one-way from the next lap on (§33).

## §32 Two islands end on one certificate (0.131, task 4ce2, 26.12.2026)

**What happened.** The network of 17:00 (block `2ab016bf`, three chip places) started with phone A cut off (its WireGuard
tunnel was down from 16:11, the node tried `10.20.0.1:8481` alone) and the Notebook silent (its relay switch was off, so it
sent no beacon, see NETWORK.md §6). The PC and phone A each saw only themselves on the closing list of round 0, each
certified its own body alone (committee of one) and paid itself `12089258196146291.74706176 BYTE`; the VPS, the laptop, phone B
and the Notebook took the PC's certificate. When phone A came back at 17:43 the two certificates met: the committee over both
bodies has two places, the threshold is 2 of 2, neither certificate has it, and `_replace` refused the new one on every node:
two ledgers for good, as in generalprobe 4.

**The rule.** `Rounds._replace`: when NEITHER certificate reaches the threshold of the committee over both bodies, the two
are ranked like two full certificates (§24 item 2, `_rank`: more distinct places that signed, then the smaller digest of the
round body) and every node keeps the winner; the loser's rule receipts leave the ledger (`_unmint`). A certificate that does
reach the threshold is never replaced by one that does not. A certificate signed by nobody of the committee changes nothing.
`tests/test_islands_4ce2.py` 3/3: two islands end the same (exactly one gives up), a full certificate stays and heals the
island, a stranger's signature is nothing.

**What stays open.** Two places whose commitments reached each other late disagree on a round body and, with 2 of 2 needed,
never certify it (round 2 of 26.12. 17:45, «the proposer's inputs do not verify here»); that round stays open, pays nobody,
and blocks nothing (§22). With three places the two that agree certify. The island money phone A spent while cut off
(invoices paid to the dial-in point) becomes uncovered when its reward leaves the ledger; the receivers' rule for uncovered
payers applies (task 604e).

## §33 The two decided points of the security audit (task 3812, 26.12.2026): first lap symmetric, «commit:node»

The owner took the reviewer's recommendations for B1 and B5 of [`docs/SECURITY-AUDIT-6373.md`](SECURITY-AUDIT-6373.md).
No cap, no limit, no special account: one rule for everybody, honest behaviour unchanged.

**B1: the body check is symmetric in the first lap.** `Rounds.incompatible(s, body, slot)` takes the proposer's slot
(every ask names it since gp7, §19). In the first `rounds.SYMMETRIC_LAPS` = 3 (task 93e2; 1 before) laps after the round is due (lap 0 of the
slot: the round after `due_at`) a body must ALSO carry every wage ticket heard in time here («a ticket heard in time
here is left out») and every reveal heard in time here («a reveal heard in time here is left out»; in a `seed:chip`
network: every timely reveal of a chip place, `seed_inputs`). From lap 1 on the one-way check of gp7 holds as before
(§19: a body without a message one place heard late must still certify), and an ask without a slot (the 0.99 form) is
checked one-way as before (it gets no vote anyway).

Why one lap: every place has exactly one slot per lap, so in lap 0 every honest place proposes its full view once. Where
the honest places agree, the full body certifies in lap 0 and a proposer that dropped a ticket or a reveal got no
prevote before it (tests: 3 of 3 refuse the dropped body, the next slot certifies the full one). Where honest views
really differ (gp7: one place heard a ticket or a commitment late), nobody certifies in lap 0 and the round waits ONE
lap (one round, 10 minutes), not a day: in lap 1 the body without the late message certifies as before. A second
symmetric lap would double that wait for little: the dropper's own slot of lap 1 comes anyway. Honest limit: a
proposer whose dropped body found no place in lap 0 may propose it again in lap 1, where the one-way rule takes it if
its slot comes before an honest full body's; that needs honest views that disagree in lap 0 AND a draw in its favour,
and it still costs the dropper the lap-0 chance of every honest place.

| Situation | 421acc8 (one-way always) | 0.132 (task 3812) |
|---|---|---|
| proposer drops a ticket (or a reveal) everybody heard in time, lap 0 | every place prevotes and votes, the body without the ticket certifies, the ticket's money stays on the rule account | no prevote («… heard in time here is left out»), the next slot's full body certifies with every place |
| two places, one heard the ticket late (gp7), lap 0 | the body without the ticket certifies in lap 0 | refused in lap 0 by the place that holds the ticket in time; certified in lap 1 (one round later) |
| three places, one heard a commitment late (`tests/test_round_island.py`) | the body of the two certifies, the third mints it | unchanged (its view misses nothing the body leaves out) |

**B5: the commitment binds the account: `commit:node`.** The beacon commitment was `c = H(network, r, nonce)`
(`lottery.commitment`): it bound the network and the round, not the account, so anyone could copy another account's
commitment, sign the copy with his own key and, after the other's reveal, reveal the same nonce as his own: a seat on
the closing list and a (duplicate) nonce in the seed without ever having chosen one. In a network whose genesis name
carries the tag **`commit:node`** (`fairnet.COMMIT`, `fairnet.commit_node`; the default of `fairnet.make` and of
`python -m mesh.fairnet new` since 0.132, `--commit net` makes a block without it) the commitment is
`c = H(network, node, r, nonce)` with its own domain string (`lottery.commitment(…, node)`, `lottery.commit(…, bind=True)`,
`lottery.Beacon(network, bind=True)`; `Rounds.__init__` and `Rounds._publish` read the tag): a copied c is not the
copier's c for that nonce, its reveal verifies nowhere (`check_reveal`). Every node must compute the same c, so this is a
rule of the network: the tag sits in the name and in the network id (§17), a node of 0.130 refuses such a block by its
name check instead of splitting, and the running network 2ab016bf (no tag) and every older one keep the plain form for
ever. The message form (`network, node, round, c, sig`, the chip signature over the same text) is unchanged. The RANDAO
limit (one bit per withheld reveal, §5) is unchanged.

Tests `tests/test_security_3812_rounds.py` (8 tests, red on 421acc8 where they touch the old behaviour): the dropped
ticket and the dropped reveal get no polka in lap 0 and the full body certifies; two places of really different views
certify in lap 1; the bound form differs per account and from the plain one; the copy under another signature reveals
nothing in a bound beacon and still does in a plain one; the two forms never mix; the tag is in the name and id, the
command line's default, cannot be bolted on; a node of a `commit:node` network publishes bound commitments, one of a plain
network plain ones, and a copy of a bound commitment reveals nothing at the neighbour. `tests/test_round_island.py` and
the other round tests stay green (their clocks stand in a late lap, one-way). The lab blocks of `tests/test_audit_gaps.py`,
`tests/test_seed_chip.py` and `tests/sim_audit_gaps.py` are made with `commit=None` (their beacons are built raw, in the
plain form).
## §33b Issuance and fees apart (task e5bb, owner 26.12.2026 17:50, display only, no consensus change)

A round pays out ONE pot: `reward(r)` (new BYTE, the issuance of the network rule `supply:...`) plus `fees` (what name
fees and network fees paid into the rule account in the epoch before, §«FEES JOIN THE NEXT ROUND'S REWARD»). The pot is
split 20:80 and by lots / stake, so every rule receipt is the SAME share of both parts. The node derives the split from the
chip alone: `reward.fee_part(q) = amount * fees // (reward(round) + fees)` (chip «fees» exists since 0.71; a receipt
without it is all issuance, a «route» receipt is a passed-on wage ticket and neither). Nothing is added to the
receipts, the ids, the proofs or the rule, so every old and every new node derives the same figures.

What the node shows (all as digit strings, units):
- `rounds.paid_fees_by_role`: the fee part of `paid_by_role`, since round 0 (issuance = `paid_by_role` minus this).
- `rounds.last_paid[].fee_roles`: the fee part of a round per role (of `roles`).
- `earn.reward.fees` / `earn.stake.fees` = `{total, today, week}`: the fee part of the two round-reward sources
  (issuance = source minus fees). `rounds.json` keeps `paid_fee_roles`, `paid_fee_days`, `paid_out_fee`; a file without
  them is rebuilt once from the certificate archive (`rebuild_paid`).
- The node's «round» event carries `roles`, `fee_roles`, `issuance` (the schedule's reward of the round) and `fees` (the
  fees the whole round paid out again); the Explorer's events list passes `issuance` and `fees`, its «reward» rows `fee_part`.

The fee part is rounded down per receipt, so the sum of the parts can be a few units below `fees`; the remainder counts as
issuance. Tests: `tests/test_fee_split.py`, `tests/test_earn_sources.py`.


## §32b The relay pot follows the receipted traffic: «pay:traffic» (0.132, task b4d1, owner 26.12.2026 17:56) — built, applied in the rehearsal blocks since 0.133 (the block 09261068… of 0.134 carries it)

**Decision (26.12.2026 17:56).** The round reward goes no longer to a chip place by lot: every round it is split between ALL
taking-part relays in proportion to what they forwarded for others in that round and had receipted. the owner's reason against
self-shifting: data counts only when it ran over relays and is receipted; whoever shifts data to and fro without relays uses
no relay, so no relay takes part and none is paid. Seen on 26.12. after the network restart of 17:21: only the PC (and once
the Phone A phone) took 12.08 PB a round, the Laptop, Phone C, Notebook and the VPS nothing, although they forwarded about as much
(the place lot of §18 weighs every chip place the same, whoever forwards; with two chip places in the network the rest has
no place at all, §11).

### Did the rule exist before? (git log of byte-mesh, checked 26.12.2026)

Yes, three times in three forms, and each time it was replaced for one reason: **the payer chose the relay, so money going in a
circle bought a share of the pot at no cost.**

| Commit | Date | Rule | Why it went |
|---|---|---|---|
| `22b15b0` (task 8181, 0.37) | 14.12. | the reward of a round by LOTS: every payer's first paid relaying receipt of the round is a ticket, the lot goes to a relay drawn from the relays paid in the round | task 41d0 (14.12.): a node that pays its own relay with its own money in a loop collects almost the whole round |
| `cbe3a70` (task 9699, 0.42) | 15.12. | tickets drawn AFTER the round by `seed_{r+1}`; circular traffic, Sybil accounts and two friends gain nothing | still one lot per payer and round (a receipt = a ticket), but the relay that gets it is drawn after the round, never chosen by the payer |
| `458d38d` (task fe48, 0.62) | 15.12. 19:47 | split 20:80, relays by **wage traffic**: a wage ticket paid INTO the rule account, three relays of different places DRAWN by `seed_{r+1}`, weight = what they got; «80 % by proven relayed traffic» | no data ride yet: the ticket was a stand-in (`wage_ticket`), «relaying costs 1 B a round» (owner 21.12. 20:03) |
| `3daa985` / `20e9c05` (task a2db, 0.89/0.90) | 21.12. 22:41 | variant A: every chip place a free place lot (§18), wage tickets on top, ticket off | a device with 0 balance must earn from its first round; but the lot weighs chip places, not data |

Receipts as the weight (what is built here, but by the SUM of the money, not one lot per payer) never existed: up to 0.41 a receipt
was a lot that went to the relay the payer chose or was drawn at the time (§1, §2). The new rule is the receipt weight WITHOUT the payer's freedom to choose: that is what the owner's addition of 17:56 asks
for (see «Next step: the route draw» below), and it is not built yet.

### The rule as built (`lottery.traffic_by_account`, `lottery.traffic_weights`, `lottery.derive(..., pay_traffic=True)`)

| | |
|---|---|
| What counts as traffic | a signed relaying receipt of the round (`relay:<r>:<nonce>`, at least `MIN_LOT`), payer and relay different accounts, its money in the ledger. A wage ticket, a rule receipt, a receipt of another round, a payment note: no. Only real receipts of OTHER accounts: the relay confirmed the money, the payer signed it |
| Weight of a place | the sum of the units its accounts received in the round from payers that are NOT on the same chip place. One chip = one place, so a place weighs what others paid ALL its accounts together, booked on the one account `taking_part` names |
| Pay | relay pot (80 %, or the whole pot of a network with `payout:whole` that has no staker) by weight; stakers 20 % by stake as before (§9); remainders by largest remainder (`payout:whole`), else unminted, as before |
| Chip duty | stays (owner 16.12.2026 13:52, §11): only a checked chip place takes part, a key without a chip weighs 0 whatever it received (it still earns its fees as every relay). Traffic to such a key is named in the body and weighs nothing |
| Place lot, wage-ticket weight | gone in a network with the tag. A wage ticket (setting `wage_ticket`, default off) still pays its three drawn relays the ticket money (role `route`), but gives no weight |
| No cap, no special account | none: the only input is the money others paid, the same formula for everyone |
| **Round without traffic** (decision, my recommendation) | the relay pot is split EQUALLY between the chip places that took part (weight 1 each, role `relay`). Why: without it a quiet round would mint nothing for the relays, a new device with 0 balance and no customer earns nothing and the `payout:whole` rule would give the 80 % to the stakers alone; an equal share per chip is the start rule that has been in the network since 0.64 (one place per chip, §11) and cannot be multiplied without buying chips. Alternatives: carry the pot over to the next round (needs state that every node must agree on, a special account in all but name: not chosen), or pay it to the stakers (the `payout:whole` default of §17: relays earn only with traffic) |
| Rule tag | `pay:traffic` in the genesis name (`fairnet.TRAFFIC`, `fairnet.pay_traffic`, `fairnet.make(pay="traffic")`, `python -m mesh.fairnet new … --pay traffic`). It changes the network id, so a node without the rule refuses the block; every older network, also the bundled main network, derives bit for bit as before (`tests/test_pay_traffic.py` `test_old_networks_derive_as_before`, `test_the_bundled_main_network_does_not_carry_it`). **Not yet a default** of `fairnet.make`: it becomes one with the network reset only the owner decides |

**Round body.** Only in a network with the tag the body of a round (§13) carries one more input, `traffic = {relay account: units}`
(the sums above, computed by the proposer from its ledger). A voter signs it only when no named sum is larger than what its
own ledger holds of signed receipts of that round for that account (`Rounds.incompatible`, «traffic not known here»); the
digest and every node's `derive` then follow the certified body. The check is one-way like the one for tickets (§31): a
proposer may name LESS than there was, never more. Without the tag the body has no `traffic` key and the digest is the old one.

**Symmetric in the first lap (task 93e2, 27.12.2026).** The one-way check left the traffic open in EVERY lap: a proposer could name
only its own place's traffic (or none) and take the relay pot of the round (a single place was enough, not a third). Now, like
the tickets and reveals of §31, a voter refuses in laps 0 to `SYMMETRIC_LAPS` - 1 (= 3 since task 93e2) a body that leaves out a relaying receipt it
heard in time («a relaying receipt heard in time here is left out»); relaying receipts get a `heard` note like wage tickets
(`rounds.is_relay_receipt`, silently, no event). From lap 3 on the one-way check holds again (gp7, liveness). Remaining, honest
limit: a proposer that wins the first slot of lap 3 or later (laps 0-2 all failed) can still leave traffic out; see
docs/SECURITY-AUDIT-93E2.md, point Z1.

### How price, own prices and the round share fit together (plain)

1. **Everybody sets their own price** (free market, in the code since 0.76, `mesh/pricing.py`, task 7bad; since 0.197 under «price:fee» the
   price of a relay is its FEE, 0-100 % of the bytes it carries, 1 % by default, and the receiver gets 100 %, task 0d96, PRICING.md «The price rule»;
   before: `wage` 0-200 % of 1:1) per relay, «Free» = 0, per way an own wage (`relay_way_wage`: Bluetooth 0, hotspot 105, ...), announced in the offer (`price`,
   `way_prices`); the sender pays every relay the NEXT hop's price plus its own wage, the cheapest route wins (route choice).
   Nothing of this changes.
2. **The relay earns its price** from the sender: that is the receipt, paid hop by hop (the money a relay passes on is
   counted separately as `forwarded`, task e4bf).
3. **On top, the round share:** the 80 % relay pot of the round is split by the money each relay was paid (gross) in that round.
   Doubling the traffic doubles the share; forwarding nothing earns nothing.
4. **Consequences of weighing money, not bytes:** a relay that raises its own price gets more weight per byte, but customers
   choose cheaper routes, so it forwards less; a free (0 %) middle relay still weighs the money it passes on, a free LAST hop
   (0 %, nothing to pass on) writes no receipt and weighs 0. Weighing the receipted BYTES instead (a byte count in the receipt or
   an acknowledgement signed by the payer) removes both; that is part of the next step.

### Self-traffic: the risk and the cures (assessed, nothing invented beyond what is built)

| Attack | Built | Effect |
|---|---|---|
| a device pays an account on its OWN chip place | yes: not counted (payer and relay on one place) | no gain |
| one owner with two chips (A, B) lets A and B pay each other with the same money | **no** | A and B weigh whatever they pay each other; the money goes in a circle and costs the receipts only: `tests/test_pay_traffic.py` `KnownLimit` shows ≥ 99 % of the pot for 10^6 × the honest traffic. Linear in chips bought, but unlimited in volume. **This is the weak point of the rule and the reason for the recommendation below** |
| a key without a chip receives traffic | weighs 0 (chip duty) | no gain |
| the proposer leaves others' traffic out | one-way check, as the tickets (§31) | up to a third of the places can lower others' shares; documented B1 of the audit |
| a late receipt (after the round) | named by the proposer if it holds it, a voter signs only what it holds | no grinding: the weight does not depend on `seed_{r+1}` |

**Cures, in the order of my recommendation.** (1) **The route draw** (owner 26.12.2026 17:56): the lot does not decide who gets
the money, it decides WHO MAY FORWARD for a path. The sender cannot pick his relays, so a circle between two own chips closes
only with the probability of drawing them, and a payer that wants to move money in a circle pays `(1 − x)` of it to others (the
measure of `tests/sim_circle.py`, §9). Payment stays by receipted data. (2) Net the flow between two places inside the round
(count only `in − out` of a pair): cheap, but it costs honest two-way traffic half its weight; not built. (3) The age rule of §2
for payers (a payer counts after 144 rounds): slows a fresh farm, costs honest new users a day; not built. None of them is
needed to understand the rule, none is built, none is a ban: The owner decides.

### The route draw with a speed class (core BUILT in `route_selection.draw_route`, not wired into the node; rest proposal)

**Built (task b4d1, `tests/test_route_draw.py` 5/5):** `route_selection.draw_route(candidates, seed, key, min_class)` and `choose(..., lot=(seed, key, min_class))`. The lot, not the sender's ranking, picks the route among the candidate routes of the price window (within `FAIR_PRICE_FACTOR` of the cheapest of the class, so every relay's own price still decides who is in the draw). Classes `text` / `browse` (256 kbit/s) / `video` (2000 kbit/s) from the slowest leg; the wish is never a rule: with no route of that class the draw falls back to ALL routes (village with Bluetooth/ESP32 only, tested). The key is the id of the first receipt of the path, so every try costs a signed payment. **Wired, OFF by default:** `node` route choice uses the lot when the settings `route_lot` is true (and `route_class` = text/browse/video) in a network with rounds; seed = the round seed, key = a random part (the receipt id is not known while planning). **Not built:** the check by relays that they were drawn (the onion hides the path; options: the sender signs the key in the first layer and each relay recomputes its place from the public topology, disagreement between topology views is the open problem), and the class measured from receipted throughput instead of the links' own report.

### Next step: the rest (proposal, not built)

owner 26.12.2026 17:56-17:59: the lot picks who may forward for a path; the network measures the speed itself; the village with
only slow relays (Bluetooth, ESP32) must work like a slow telephone call at its price; no surcharge for a fast class, every
relay sets its own price.

- **Sender:** names a MINIMUM speed class for the path (by use: text, browse, video) — a wish, never a rule of the network.
- **Draw:** `lottery.route`-like, by `seed_{r+1}`, among the relays whose MEASURED class is at least the wish; if there are too few
  (or none), the draw falls back to ALL available relays, slow ones included; a slow relay is never excluded from the network,
  it just is not drawn for a path that asks for more than it measured.
- **Measuring** by the network, not self-declared: class from the acknowledgements the payers sign (bytes, time of the reply)
  over the last rounds, the median per relay and way; nothing a relay says about itself counts. The ack costs one signature per
  path and fixes the byte count that §32 weighs only by money today.
- **Price:** the relays drawn are paid the price they set themselves (as in point 1), plus the round share by receipted data;
  fast relays earn more because they carry more data, slow ones earn small traffic.
- **Effort:** route draw with fallback ≈ 3-4 days (route choice in `node._relay`/`route_selection.py`, tests); measured classes
  ≈ 3 days (signed acknowledgement, median, ageing); app wish (a use → class) ≈ 1 day. **Recommendation:** build the route draw
  first and the traffic weight second only with it (it is the cure of the weak point above); speed classes as the next
  layer, because without receipted bytes they have nothing honest to measure.

**Open for the maintainer (nothing is applied):** the tag exists, the rule is tested, no network carries it. A lab network
(generalprobe 8) with `pay:traffic` and the real devices must run first (`tools/start_rehearsal.py`), because a body that names
traffic is certified by the places and a voter that has not heard a receipt yet refuses it for that slot (a round can wait one
slot, like a late ticket today).

## §36 Fees by work, apart from the issuance: «fees:work» (0.132, task e5bb, owner 26.12.2026 18:23, variant A) — built, applied in the rehearsal blocks since 0.133 (the block 09261068… of 0.134 carries it)

**Decision.** owner 26.12.2026 18:23: «Ja zu Variante A»: the fees are split 80 % to the relays and 20 % to the stakers; among
the relays only by the **work** they really did and the network receipted (no free place lot for fees); a round without any work
gives the relay fees to the stakers. Worked out on the branch `gebuehren-a-e5bb` (merged with `anteil-lohn-b4d1`, §32, and
the display `split-e5bb`, §33), so that issuance and fees follow one logic. Nothing is in any network; a network with the rule
needs a NEW genesis block (new network id, a reset: the owner's separate yes).

**The rule (tag `fees:work` in the genesis name, needs `payout:whole`).** In a round the issuance `reward(r)` is paid exactly as
before (`lot:place` or `pay:traffic`, 20:80). The fees `F` of the round (`names.pot_fees`) are paid in receipts of their own
(chip `work: true`, `part: "fees"`), never mixed into the issuance pots:

| case in the round | stakers by stake | relays by work weight |
|---|---|---|
| stake and work | `F * 200 / 1000` | `F - that` |
| stake, **no work** | all `F` | 0 |
| no stake, work | 0 | all `F` |
| neither | `F` equally to the chip places of the closing list | |

*Work weight* = the units a relay got from the wage tickets drawn to it (`lottery.wage_weights`); with `pay:traffic` the receipted
traffic of the round (`lottery.traffic_weights`, the same number that weighs the issuance of §32). **No place lot** is in it: a
chip place that only sits on the closing list earns issuance (its way in with 0 balance), but no fees. Nothing is stranded,
nothing burned; the remainder of every pot goes by largest remainder (`payout:whole`). No cap, no special account, the same
rule for everybody.

**Alignment with the neighbours.**
- `pay:traffic` (§32): the issuance pot is split by traffic, and when there is none equally between the places («a quiet network
  still pays whoever takes part»). The fees have no such fallback: no work, the relay part goes to the stakers. The tags are
  independent and combine (`fees:work` + `pay:traffic`: both by the same traffic number from the round body).
- Issuance rules without a tail (task 2b49; the final rule of §37 has none: its 1 EB a round never stops): after the last minting round `reward(r) = 0`; the issuance receipts
  vanish and the fee receipts are all that is paid, by the same rule, so the income of relays after the issuance is exactly the
  work-weighted fees. The code takes `reward.reward(r)` and `reward.round_s` of the rule; it names no number of its own.
- The display of §33 (Issuance / Fees) stays: `reward.fee_part` reads the chip `part` and gives the exact amount of a fee receipt
  (not the pot share estimate of the one-pot form).

**Checks.** `reward.check_receipt`: `part` only with `work` and `payout:whole`; the pot of a fee receipt is one of the stakers' share,
the relays' share or the whole `F` (one side holds both); an issuance receipt of a `work` round has the pot of `pots(r, 0)`.
Both kinds carry the round's `fees` (the receipt's claim, bounded by what was paid into the rule account), so the mint bound of
`balance._rule_covers` (`reward + fees`) accepts them in either order (`tests/test_fees_work.py`, ledger test, both orders).

**Code.** `reward.fee_pots`, `rule_receipts(work=…)`, `lottery.derive(fees_work=…)`, `fairnet.FEES_WORK`/`fees_work`/`make(fees="work")`/
`--fees work`, `rounds.Rounds._fees_work`. Tests: `tests/test_fees_work.py` (11).

**Not done, on purpose.** Not a default of any block, no network carries the tag, no reset. A lab network with real devices
(generalprobe 8) must run it before the main network takes it.

## §37 The fine halving to 1 YB, then 1 EB for ever: «supply:halving:32EB/20000/1YB/1EB/1000s» (0.133, tasks 2b49 + 8990, owner 26.12.2026 20:11) — built, applied in the rehearsal blocks since 0.133 (the block 09261068… of 0.134 carries it)

**Decision.** In one evening the owner chose a flat rule (18:12), a straight line (18:51), a 1-2-5 rule (19:05), a digit staircase (19:22 / 19:45) and a halving with a 100 PB tail (19:55 / 20:01); the
last one, **20:11, stands**. None of the earlier ones was ever built into a network. Rounds last **1000 s** (before: 600 s); an **era is 2 × 10^7 s = 20,000 rounds** (231 days).

![The final issuance rule](issuance-halving-rule.png)

| phase | rounds | a round pays | minted |
|---|---|---|---|
| 1 · era 0 | 0 – 19,999 | **32 EB** | 0.64 YB |
| 1 · era 1 | 20,000 – 39,999 | **16 EB** | 0.32 YB, 0.96 YB in all |
| 1 · era 2 | 40,000 – 44,999 | **8 EB** | 0.04 YB, **exactly 1 YB = 10^24 BYTE** after 45,000 rounds (17.1 months) |
| 2 · tail | 45,000 – for ever | **1 EB = 10^18 BYTE** | +31.5 ZB a year, never 0, **no upper bound** |

Phase 1 runs **only until the total minted is exactly 1 YB**: the halving of era 3 (4 EB), 4 (2 EB) … never happens. A round that would pass the line is **cut to the rest** (`reward.stairs`
computes the capped round in general: `cap_round`, `cap_reward`); with these constants the line falls on a round boundary (5,000 rounds of 8 EB = 0.04 YB), so nothing is cut and the
reward of every round is a whole number of units (32 EB = 2^5 × 10^18 BYTE, every halving is a shift by one bit). The tail is a constant: 1 EB a round for ever.

**Pace** (years of 365 days): 6 months 0.50 YB · 1 year 0.82 · 17.1 months 1.00 · 2 years 1.02 · 5 years 1.11 · 10 years 1.27 · 20 years 1.59 · 30 years 1.90 YB. The circulation grows by 31.5 ZB a
year for good: 3.1 % in year 2, 2.8 % in year 5, 2.5 % in year 10, 2.0 % in year 20, 1.7 % in year 30 (the share falls slowly, never to 0). It is meant: the growth of the network and its devices needs
new BYTE for ever; the circulation has no upper bound.

**Code.** Tag `supply:halving:32EB/20000/1YB/1EB/1000s` (`units.SUPPLY_HALVING`, the default of every block made since 0.133, needs `units:8`); `reward.schedule` returns `total: None`, `last_round: None`, `schedule_end` 45,000,
`schedule_total` 1 YB, `tail_reward`, `cap_round`, `cap_reward`; `reward.reward(r)`, `reward.emitted(r)` (closed formula: the eras, then `1 YB + (r − 45,000) × 1 EB`), `reward.eras()` (three rows
and one for the tail, `minted_by_end: null`), `reward.pots` (80 / 20 exact), `reward.round_s_of` (the round length belongs to the rule), `reward.DAY_ROUNDS` (86 instead of 144). The block names
`round_s` 1000, `round_reward` 32 EB in units, `halving_rounds` 20,000, `tail_reward` 1 EB in units and **`max_supply: null`** (checked by `fairnet.check`). **No cap in the ledger:** `reward.TOTAL` and
`Ledger.max_supply()` are `None` for this rule; the rule account is still bounded: every mint fits inside the reward of its round (as before) and the rule account never paid out more than
`reward.cap_at(round)` = what the schedule has minted by the end of the highest round the ledger holds a mint of (or the receipt's round, whichever is later; `Ledger._rule_covers`, `top_minted_round`). Up to 0.182 the bound was the receipt's own round, so a certificate that arrived after later rounds were minted was refused on every running node while a node replaying the certificates in order minted it (round 4 of dress rehearsal 10, 1.1.2027 00:27; `tests/test_late_cert_cap.py`). The Explorer shows no «Max supply» (`max_supply: null`). The old tags
(«supply:2^80/2^16», «supply:2^82/2^16», legacy, and the 0.133 drafts never cut) behave as before, the process follows the network it serves (`units.apply`). It combines with the tags
`pay:traffic` (§32) and `fees:work` (§36): `tests/test_halving_8990.py` cuts a block with all three.

**Tests.** `tests/test_halving_8990.py` (17): constants, the sequence 32/16/8/1 EB, exactly 1 YB at round 45,000 and the line met on a round boundary, a line that does NOT fall on a round
boundary (other first reward: the capped round pays the rest, the sum is exactly 1 YB), the constant tail to round 10^12 and past 2^53, the closed formula against the running sum for every round,
the pace table, 80 / 20 in whole units, the block with its tag, forged blocks refused, the ledger without a cap, combination with `pay:traffic` / `fees:work`; `tools/supply_check.py` (RESULT OK).
Nothing was started or reset: a network with this rule needs a new genesis block, i.e. a reset of all devices, and the owner's separate yes.


## §38 Audit bb05 (28.12.2026): who pays the relay reward, wash traffic, and the TPM enrollment

Asked by owner 28.12.2026 18:39: relay fees and the «Relay reward» must come only from the sender, never from newly minted BYTE;
can self-traffic win; can a virtual TPM get a place. Findings, with the real formulas (`tests/test_ek_wash_bb05.py`):

**1. Who pays what.** Sender-paid and passed on, nothing minted: the relaying receipt (`relay:<r>:<nonce>`, hop by hop), the wage ticket
(`route:<r>`, paid into the rule account and out to three drawn relays, role `route`), name and network fees (paid into the rule
account, out again by `fees:work`, §36). **Minted:** the whole «Relay reward» (80 % of `reward(r)`, role `relay`, §32/§37) and the
«Staking reward» (20 %): `reward.reward(r)` is new BYTE (32 EB a round in era 0). The relay only has a part in it by what others paid it
(`pay:traffic`, §32), so the answer to «only from the sender» is NO for the relay reward: the sender's money decides the share, the
reward itself is emission. The bundled block (`mainnet_genesis.json`, rehearsal 9) carries `pay:traffic`, `fees:work`, `payout:whole`, `lot:place`.

**2. Wash traffic wins.** Per round the weight of a chip place is the sum of what OTHER places paid it (`lottery.traffic_by_account`;
payer and relay on one chip place do not count). A payer without a chip has no place, so its payment counts in full. With
honest traffic 3 x 10 B and the real `lottery.derive` (round 7, reward 3.2 x 10^19 BYTE = 32 EB):
| Case | Share of the relay pot |
|---|---|
| two chips A, B of one owner, 1000 B A→B and 1000 B B→A | 98.5 % of 32 EB |
| ONE chip A + one chipless own account X, 1000 B X→A and 1000 B A→X | 97.1 % of 32 EB (X weighs 0, A weighs 1000 B) |
| the same with 30 B | 50 % |
The money returns to its owner, the cost is 0 (a receipt each). New against §32: one chip is enough (the table of «Self-traffic» listed
two chips). Cure inside the rule needs a cost for the circle (the route draw of §32, wired off), not netting: money can be moved
in alternating rounds. Cures by decision (new tag + reset): see the report of task bb05.
Without `pay:traffic` (`lot:place` only) every chip place weighs the same lot and traffic weighs 0 (`WashTraffic.test_without_pay_traffic…`).

**3. TPM places.** A TPM place needs its AK in `mesh/roots/tpm_aks.json` (`tpmproof.trusted_aks`, 2 entries: the PC's Intel PTT and the
Notebook's Nuvoton), maintained by hand with `tools/tpm_helper/enrol_ak.py` (credential activation against the EK, refuses an EK without
a bundled maker root: `tpm_ek_roots.pem` holds Intel and Nuvoton only). The chain check (`tpmchip.check_ak`) runs only on a gossiped binding
that carries an `ak` record; the enrollment is the list. A virtual or software TPM has no EK certificate of a bundled root and cannot be
enrolled by `enrol_ak.py`, so today it gets no place, but only because nobody adds it. New: `places._one_per_ek` makes two list entries
with the same EK one place (smallest AK name), so a second AK of one chip cannot be a second place; the bundled list names every place as before.

## §39 Fewer than two devices known: nothing is final (0.179, task 0242, owner 31.12.2026 19:59 «Ja»)

**What happened (31.12.2026, network 09261068, task ae51).** A phone that had never linked to any other device of the
network (no neighbour on its ways, no entry point) was updated and restarted at 18:31 with rounds 297-365 open. It
remembered no chip place, not even its own (the beacon of a restarted node starts empty), so `round_committee` found
no place for any of those rounds and fell to the stakers of its epoch (§13, audit K4): the stakers of ITS list, which
was itself alone. From 18:32 it certified every open round «by the stakers» with itself as the only relay (32 EB a
round to itself, digests unlike the network's), and at 18:41, now remembering exactly one place (its own reveals), it
certified a checkpoint «by 1 confirmers»: with one remembered place the quorum of §30 is ceil(2·1/3) = 1 of 1. Its
state is final for it; back in the network it can only resync or reset.

**Root cause.** §30 made the remembered places the quorum of devices, but a quorum of ONE device is no quorum: both
the round committee (`PlaceCommittee`, 1 of 1) and the checkpoint committee (1 of 1) let a single device fix a state as
soon as it remembered only itself, and a node that remembered nobody at all still had the stakers' fallback of its own
list. «One device never fixes a state» held for two or more remembered devices only.

**The rule (`notary.MIN_PLACES` = 2; `rounds.PlaceCommittee.lone`, `Rounds.round_committee`, `Rounds.lone`;
`notary.CheckpointCommittee.lone`, `Ledger.cp_committee`, `Ledger.vote_checkpoint`, `Ledger.lone_places`,
`Node._checkpoint_round`).**
1. A node that knows **fewer than two distinct attested chip places** for a round (the places of the body's closing
   list and every place remembered from the last day, §30, each with chip-signed reveals of its own) has a **lone**
   round committee: its threshold is two places, which the node can never reach alone. The round waits open («only 1
   chip place known here, fewer than 2: nothing is certified alone, waiting for a link to the network»); with no place
   at all the round is settled empty and a certificate from the network mints it later, as before.
2. The **stakers' fallback is gone**: a round is certified by chip places or by nobody. (It existed for a network
   without any chip place; since 0.128 every device that relays is a place, §30 item 3 had already narrowed it to
   «no place seen in a day», and in both incidents it was exactly the path of the island.)
3. When fewer than two places are around a round (the window s-1..s+1), the places **remembered** from the last day
   join the committee, so a place that lost its links a moment ago is never alone in its own committee either: a
   network of two in which one device goes away waits for it (or for the day to pass, after which both are lone).
4. A node whose checkpoint committee knows **fewer than two places gives no checkpoint vote and collects no
   checkpoint**; with exactly ONE remembered place its committee passes no certificate at all (the 1-of-1 hole
   closed). What a node that remembers NO place accepts from others is still judged by the stake alone (§30 item 4:
   a brand-new node takes its first checkpoint on trust from an own device anyway, docs/NOTARY.md).
5. It waits for a **link** (the neighbour's beacon history brings the places, `Rounds.on_link`) or a **resync**
   (§34, 0.164/0.174). Nothing else changes: the certificate check, the fork choice (§19, §32) and the checkpoint
   quorum of two or more places are as before.

**The network start (the owner's condition).** Nothing special is needed: the first two devices of a network reveal in
round 0, each sees two places (its own and the other's reveal, both chip-signed), the committee of round 0 is 2 of 2
and certifies as soon as both have the body; a device that starts alone waits for the second one and then certifies
round 0 with it (`tests/test_lone_node_0242.py`, `NetworkStartWithTwoDevices`). A network of ONE device mints nothing
by design: that is what the rule says.

**Honest limits.** A round in which two places were cut off from each other stays open for good (each heard the
other's commitment late, the pairwise limit of mesh/rounds.py) and nobody is paid for it; before, each island was paid
for it alone, and one of the two lone certificates won later (§32). A network of TWO places in which one goes away
mints nothing until it is back (the owner's decision of 31.12.2026 over the liveness rule of task b235, §23, under
which the one left certified alone from the third round on); a device alone for a day loses the memory of the others
and is lone from then on: still nothing. A network without any chip place (lab nodes, computers without TPM or
attestation) has no checkpoints at all: every node's checkpoint committee is lone; payments still certify by the
stake committee (receipts need no place), rounds mint nothing there since 0.128 anyway. Old lone certificates (0.178 and earlier) in a node's archive are kept
by that node and never replace a full one; a 0.179 node takes none (the network restarts from zero with this version,
so none exist). The remembered places are a local view; the deterministic certificate check from the body's places
is the separate work of the release watch (run 21, task 0d72) and does not change this rule.

**Tests.** `tests/test_lone_node_0242.py` (7): a network start with exactly two devices certifies rounds 0, 1 and 2
(2 of 2, the same receipts on both) and votes the checkpoint; a device that starts alone certifies nothing until the
second one's reveal arrives, then round 0 certifies; one device with one remembered place and 100 % of its own stake
certifies no round (never the stakers), sets no checkpoint (its vote is refused, and the stake-only committee of 0.178
would have passed it: the proof of the hole); the same after a restart with no place in memory; two devices cut off
and back together certify the rounds after the link again, the rounds of the cut-off stay open on both sides with no
island money; a device that never linked takes the network's certificate of its open round. Adapted:
`tests/test_island_checkpoint_fed9.py` (the stakers' fallback is gone), `tests/test_round_island.py` (threshold table,
the island comes back with nothing minted), `tests/test_islands_4ce2.py` (two islands certify nothing; a full
certificate still beats a lone one of an old node), `tests/test_fork_under_checkpoint.py`.
## §40 The body names its committee: «committee:body» (0.180, task 0d72, release watch run 21, 31.12.2026; the owner's reset decision of 20:02) — built, in every block cut since 0.180

**Found live (network 09261068…, 31.12.2026):** from round 361 on no round was certified for hours. Five chip places took part
(PC, phone A, the tethering phone, the LTE phone, phone B), and every node counted the committee of a round as the places IT had seen
revealing in rounds s-1..s+1 (`rounds.round_committee`, task da90). A certificate with three votes was final at a node that knew four
places (3 of 4) and «pending» for ever at a node that knew five (4 of 5 needed): the PC held 45 pending certificates, derived less
reward, covered fewer stake statements, held another stake view, and the next round had no quorum either (release watch run 20).
The acceptance of a certificate depended on the node, not on the certificate.

**The rule.** With the tag the body of round s names EVERY chip place of its committee in `places`: the places of the closing list and
of every chip-signed account the proposer saw revealing in the window (`Rounds.known_places`). The committee of the certificate is
exactly that set (`PlaceCommittee` over the body's `places`, `round_committee(s, body)`), at least two thirds of it must sign
(ceil(2n/3), §24), the same on every node: a certificate counts everywhere or nowhere.

What stays local is only the VOTE and a delay:

1. A place votes for a body only when its `places` verify here whole (`Rounds.places_mismatch`): every account named is known here with
   the same place (an unknown one: «a place unknown here», the ask carries the attestation records of the body's places,
   `ask_records`), every account of the closing list is named, and no chip place this node saw revealing in the window is left out
   («a chip place seen here is left out»). An honest place never endorses a body that drops a place it knows: that is what keeps an
   island's body from honest votes. A proposer with the fullest view gets every vote; proposers rotate per lap (gp7).
2. A certificate whose body leaves out a place this node saw revealing waits `DOUBT_ROUNDS` (2) after round s for a stronger one
   (`take_round_cert` → `pending`, `retry_pending` every quarter round) and is taken all the same after that. A certificate naming a place
   this node cannot check waits until the record comes (the certificate carries the records of its places, `seal`), never counts before.
3. Two certificates of one round are ranked as before (§24, task dc24/4ce2): more distinct places that signed, then (new) the body that
   names more distinct places, then the smaller digest. A copy of the SAME body with more valid votes replaces the one held (a voter's own
   copy holds the threshold votes only, `_certify_now`); `retry_pending` tries every certificate of a round, so the stronger one replaces
   the first.

**Safety.** With fewer than a third of the places faulty (§24) an attacker's body that leaves honest places out gets no honest vote; it
certifies only with the attacker's own places, which the honest body (more places, more signers) outranks on every node, and the loser's
rule receipts leave every list (`_unmint`, task 4ce2). With `MIN_PLACES` (§39, task 0242) a body of one place certifies nothing.
Padding a body with places that do not vote only raises its own threshold. **Liveness.** As soon as two thirds of the places of any
view agree, the round is certified for everybody: the stall of 31.12.2026 (three to four views, no majority) cannot recur as a stall of
the certificate; a stake-view split still shows in the body's `stakes` and is healed by the resync rules (0.164-0.176).

Tests: `tests/test_committee_body.py` (8): the tag in the name and the command line (`--committee body` default, `seen` = 0.74-0.179);
without the tag the same certificate is final at a node that saw four places and pending for ever at one that saw five (the stall);
with the tag the body names every place the proposer saw and the committee comes from the body on every node; the two nodes that saw a
fifth place give no vote but take the certificate after the doubt; a place a node cannot check gets no vote and the certificate waits
for the record; a body naming a place differently is refused, not held; an island's certificate (2 places) yields to the mainland's
(3 places) on every node, also at a node that heard the island first and at the island's own nodes. Without the tag nothing changes
(the lab blocks of the other tests have none; `test_round_places`, `test_islands_4ce2`, `test_round_island`, `test_audit_dc24_rounds`,
`test_security_3812_rounds`, `test_island_resync`, `test_fork_under_checkpoint`, `test_mainnet_start` … 113 tests green).
