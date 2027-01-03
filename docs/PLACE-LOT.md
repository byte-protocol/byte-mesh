# Place lot: taking part in the control channel is the lot (draft, task 5c88, 21.12.2026)

**Update 26.12.2026 (task b4d1): The owner decided 17:56 that the relay pot follows the receipted traffic instead of a lot; built as the rule tag `pay:traffic`, not applied to any network (docs/REWARD.md §32). The place lot below stays the rule of every network without the tag.**

**Status: variant A DECIDED (owner 21.12.2026 22:41) and built in 0.89/0.90 (task a2db): `lottery.PLACE_LOT`, `lottery.derive`,
`rounds.ticket_amount` default 0, `tests/test_place_lot.py`; the rule as built: `docs/REWARD.md` §18. The money rule holds only in
networks whose genesis name carries the tag `lot:place` (`fairnet.place_lot`, the default of every block since 0.90): generalprobe 6
keeps the start-share rule, the place lot starts with the next network. What follows is the draft of task 5c88 that led to it.** The maintainer's objection of
21.12.2026 20:03: the app shows «Wage tickets · 1 B a round into the relay pot». Relaying must be free; a new device
starts with 0 (the circulation starts at 0, docs/REWARD.md §0) and can pay no ticket, so it would never be in the draw.
Proposal: taking part in the free control channel (passing on and confirming the chain data with a checked chip) is
itself the lot for the round reward, so every device takes part, also one nobody ever used as a data relay.

## 1. What the code does today (0.87, main 998c1dd)

| Piece | Where | What |
|---|---|---|
| Ticket purchase | `mesh/rounds.py` `Rounds.ticket_amount` / `_buy_ticket` (lines 538–558) | once a round, in its second half, the node pays `wage_ticket` units (default `lottery.MIN_LOT` = 1.00 BYTE, 0 = off) INTO the rule account, reference `route:<r>`. **`if led.available() < amount: return None`: a node with 0 balance buys nothing.** No app switch. |
| Who is drawn | `mesh/lottery.py` `route` / `_slots(shared=True)` (398–431) | for every ticket of the round, `seed_{r+1}` draws 3 **places of the closing list** (one account inside each place). The candidates are the closing list, not the ticket payers: **a place needs no ticket to be drawn.** |
| Who takes part | `lottery.taking_part` (477–484), `derive` (509–518) | one account per chip place of the closing list, weight 0; weight only from tickets drawn onto it (`wage_weights`). |
| Pot split | `mesh/reward.py` `rule_receipts` (160–247) | nobody weighs anything → equal share per chip place (role `start`). Otherwise 80 % by wage weight, 20 % by stake; **a side without weight mints nothing, and in a `payout:whole` network its pot goes to the other side** (lines 234–237). |
| Closing list | `rounds.Rounds.closing` (409–414), `_publish` (460) | accounts that revealed in time with the chip signature; published only while `relaying()` (Relay switch on, line 455). |

Run on the real modules (`lottery.derive`, four chip places A–D, round 5, 50 EB reward):

| Round | Result |
|---|---|
| no ticket, no stake (start) | A, B, C, D each 12.5 EB (role start) |
| only A pays one 1-B ticket, no stake, payout:whole | B, C, D each 33–34 units (route) + 16.67 EB (relay); **A gets nothing** |
| A pays one ticket and stakes, payout:whole | A 10 EB (confirm); B, C, D 13.33 EB each |
| **no ticket, A stakes, payout:whole (a quiet round)** | **A takes the whole 50 EB; B, C, D nothing** |
| no ticket, A stakes, older network | A 10 EB; the 40 EB relay pot stays unminted |

So the premise «0 balance = never in the draw» does not hold: a place with 0 balance is drawn like every other place
for the tickets OTHER devices pay (that is the point of the draw: the payer never picks, REWARD.md §9). What does hold:

1. The ticket is the **sender's** payment for wage traffic (stage E2), not a relay fee. Today the node buys one 1-B ticket
   a round for a ride that never happens («the node does not route data over the drawn relays of its ticket yet»,
   rounds.py docstring): a stand-in that looks like «relaying costs 1 B a round». A device with 0 balance skips it and
   loses nothing by that.
2. The real gap: **a round with stake but without any ticket pays the relays nothing** (whole: all to the stakers;
   older networks: unminted). Taking part in the control channel earns only while somebody pays tickets in that round,
   and then only the three drawn places per ticket; with one toy ticket a round the fourth place gets nothing that round.
3. Taking part already IS a free control-channel act: commit + reveal (chip-signed) in time, Relay switch on. Nothing
   is paid for it. The idea is therefore not a new channel but a new **weight** for that participation.

## 2. Fit with the decisions

| Decision | A (minimum lot) | B (equal pot) |
|---|---|---|
| Relay reward only with a checked chip (16.12. 13:52) | unchanged: lot only for chip places of the closing list | unchanged |
| One place per chip (15.12. 23:39) | unchanged: `taking_part` gives one account per place | unchanged |
| 20:80 stakers:relays (15.12. 19:47) | unchanged | unchanged |
| 80 % «by proven relayed traffic» (15.12. 19:47) | kept: traffic weight comes on top of the minimum lot and dominates as soon as real traffic exists | **dropped**: the relay pot is a dividend per device online; tickets only pay the carried data |
| No caps, no phases, no special accounts (15.12. 17:15) | no new constant: `MIN_LOT` (the minimum receipt, 1 BYTE) exists already; same rule from round 0 | none |
| Relays free, no stake, no entry (W25) | strengthened: nothing to pay to take part | same |
| Anonymity | unchanged: beacons are signed with the account key today already; no new message | same |
| Circle traffic must not pay (20:08) | unchanged: tickets are still drawn | tickets give no weight at all, so circle traffic is pointless |

## 3. Fraud risks of «participation is the lot»

| Risk | Today | With A / B |
|---|---|---|
| Faking participation (keys without a device) | 1000 keys without a chip: 0 places, 0 start share (`tests/test_attack_4de8.py`) | same: the lot hangs on the chip place; k accounts on one chip = one lot (`taking_part`) |
| Proof / receipt | the certified round body carries the closing list (chip-signed commit + reveal of the round, audit K3/K4) | the same body is the proof; the reward receipt gets role `place` (A) or reuses `start` (B). No new message, no new receipt type |
| Being «present» without ever carrying data | earns the start share while nobody has weight, afterwards only when drawn | earns the minimum lot (A) / the equal share (B) every round. **Accepted by the maintainer on purpose** («auch wenn sie nie jemand als Daten-Relay benutzt hat») |
| Proposer leaves honest reveals out | fewer than 1/3 of the places (G1: a place refuses a body without its own reveal) | the same limit, now worth money every round: the rest certifies, the left-out places lose one round's lot. Honest limit, documented in REWARD.md §16 |
| Old phone batch = one shared place (pre-RKP) | one lot for the batch | same |
| Device farming (one cheap phone = one place) | the start share already pays per place | B pays per place for ever; A pays per place while traffic is small and by traffic later. A is the weaker farming incentive |

## 4. Two variants

### A. Minimum lot per place (recommended)

Every chip place of the closing list holds **one minimum lot (`MIN_LOT`, 1 BYTE = 100 units) for free** every round;
what its drawn tickets bring comes on top. `lottery.derive`:

```python
part = dict.fromkeys(taking_part(seed_close, r, relays, place_of) if shared else relays, MIN_LOT if shared else 0)
for a, w in wage_weights(payouts).items():
    part[a] = part.get(a, 0) + w
```

Effects: the relay pot is never empty while one chip place is on the list (the «quiet round» above pays B, C, D a third
of 40 EB each instead of nothing); with the toy 1-B tickets of today the four places weigh 133, 133, 133 and 100 of 499
(27/27/27/20 %) instead of 33/33/33/0; with real wage traffic (a 1-MB page = 1'000'000 units) traffic decides, so a
device that carries data earns more than one that only stays online. Role `relay` for everyone (the `start` branch of
`rule_receipts` is then reached only without any chip place). The node's own ticket: default `wage_ticket` 0 (off) until
stage E2 routes real data over the drawn relays; the history card «Wage tickets» disappears with it.

### B. Equal relay pot per place

The 80 % relay pot is split equally among the chip places of the closing list every round (the `start` rule for every
round); wage tickets pay their drawn relays the ticket money (role `route`) and give **no** weight. Simplest reading of
the objection, but it gives up «80 % by relayed traffic» (15.12. 19:47) and makes the issuance a dividend for being
online with a checked chip. `lottery.derive`: `part = dict.fromkeys(taking_part(...), 1)` and no `wage_weights`.

## 5. What would change (not done here)

- `mesh/lottery.py` `derive` (one line each variant); `mesh/rounds.py` `ticket_amount` default 0; REWARD.md §9 table
  rows «Everybody 0» / «One side 0»; `docs/MAINNET.md`; app texts `ui/history.js` (ticket card), `ui/payout.js`.
- Tests: `tests/test_place_lot.py`: four places, one ticket → all four earn; stake without tickets → relays get 80 %;
  1000 keys without chip → 0 (as 4de8); `tests/sim_payout_ratio.py` rerun for 20:80 with the minimum lot.
- A rule change of the money: valid only when confirmers with more than 2/3 of the stake run the new version (15.12.
  18:23), i.e. a new network or a generalprobe reset.
