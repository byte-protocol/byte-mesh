# Drawn confirmer groups (checking groups) — proposal and prototype (task 62b3, 15.12.2026)

**Status:** proposal, NOT decided, NOT wired into the node. Branch `komitee-62b3` only: `mesh/sortition.py`,
`tests/test_sortition.py` (10 tests), `tests/sim_komitee.py` (tables below). Owner request 15.12.2026.

## Problem (measured, task 6d03)

Since 0.39 every confirmer votes on every online payment and every receipt is gossiped to every node. The network
confirms about as many payments as one confirmer can: 4.4 to 10.8 secure payments/s in the lab, 4.9/s with more than
half failing under 180 s of load (`byte/docs/capacity/CAPACITY.md`). More confirmers make it slower, not faster.

## Proposal: every payment is confirmed by the drawn group of its payer

One rule for everybody, no limit, no deadline, no special account (HART 15.12.):

1. **Number of groups** per epoch (10 min) = `floor(effective confirmers / GROUP_TICKETS)`, at least 1. Effective
 confirmers = `(Σ stake)² / Σ stake²` (1000 equal stakes = 1000; today, one PC with 99.8 % = about 1). **One group =
 exactly today's rule** (everybody, exact stake, no draw, no draw risk).
2. **Account → group** = `H(account) mod G`. Independent of the seed: nobody can try accounts until one lands in a
 group he dominates. Every slot (payer, number) of a payer goes to the payer's group, so **both versions of a double
 spend always meet the same confirmers**; a double spend across two groups is impossible by construction.
3. **Members** = `GROUP_TICKETS` tickets drawn with replacement, each landing on a staker with probability stake / total
 (`H(seed, epoch, group, i)`). Vote weight = tickets, threshold unchanged (> 2/3). Splitting a stake over many keys
 does not change the tickets (test `test_split_stake_same_tickets`). A big stake sits in many groups and does the work
 of many groups: work and the 1 % confirmer share of the round reward (task cb7c) both follow the stake.
4. **Seed from the stakers, not from the relays.** Relays are free, so a seed from relay
 commit-reveal (`lottery.py`) can be ground: every withholding relay doubles the attacker's choices (table D: 30
 relays break a 1e-10 group). `seed_{e+1} = H(seed_e, reveal with the lowest -ln(u)/stake)`: a staker can bias only
 when its own reveal wins (probability = its stake share). The reveal must be a **VRF** (RFC 9381 ECVRF); an Ed25519
 signature is not unique (free nonce). The prototype's `reveal_value` is a stand-in.
5. **Handover** at the end of an epoch: the group signs its accounts' state; an honest member signs only if every slot
 it voted for is in it (or marked as conflict = fraud proof against the payer). Certificate (> 2/3) and handover
 (> 2/3) overlap in > 1/3, so with the attacker below 1/3 of the group a certified slot is always handed on.
6. **Incoming money:** the payee's group checks the payer group's certificate (everybody can derive every group) and
 records it as credited once. Receipts go to payer, payee and the payer's group only, not to every node.
7. **Offline payments: unchanged** (trust class, no confirmers).

## Numbers (`python -I -X utf8 tests/sim_komitee.py`, output 15.12.2026)

**A — group size for 1e-9 per group and epoch** (fails = attacker holds > 1/3 of a group's tickets: then he can get two
certificates or block the group):

| bad stake | tickets needed | failure at 400 tickets |
|---|---|---|
| **1/3** | **none** — the draw lands above 1/3 half the time | 0.49 |
| 0.30 | 6,922 | 7.1e-2 |
| 1/4 | 1,030 | 8.7e-5 |
| **1/5** | **367** | **1.8e-10** |
| 0.15 | 172 | 2.5e-20 |
| 0.10 | 88 | 2.2e-37 |

At exactly 1/3 a higher threshold protects against double spends (0.75: 288 tickets, 0.80: 120) but then the attacker
blocks practically every group (0.999). **The honest price of groups: the network tolerates 1/5 bad stake instead of 1/3.**
Over a year with 250 groups, 400 tickets give 4.7e-3 expected failed group-epochs; 1e-9 per year needs about 712.

**B — the real draw** (SHA-256 tickets, 4000 epochs, k = 60, f = 1/4): 2.6 % of the groups above 1/3, formula 3.0 %.

**C — capacity**, equal confirmers, 400 tickets, after the save fix (6d03 proposal A), per confirmer 145 certificates/s
(lab PC, measured 6d03) or 34/s (phone, scaled by measured vote speed 456 vs 1,940):

| confirmers | groups | certificates/s (phones .. PC-class) | payments/s with 3 paid relays (4 certs) | bundled invoices (1 cert) |
|---|---|---|---|---|
| 10 | 1 | 34 .. 145 | 9 .. 36 | 34 .. 145 |
| 100 | 1 | 34 .. 145 | 9 .. 36 | 34 .. 145 |
| 1,000 | 2 | 68 .. 290 | 17 .. 72 | 68 .. 290 |
| 10,000 | 25 | 852 .. 3,625 | 213 .. 906 | 852 .. 3,625 |
| 100,000 | 250 | 8,521 .. 36,250 | 2,130 .. 9,062 | 8,521 .. 36,250 |

Below about 800 confirmers there is one group: **groups change nothing for 10 or 100 confirmers**; there the save fix (A)
and bundled invoices (B) are the levers. Above, capacity grows linearly: one more group (about +145 certificates/s on
PC-class confirmers) per 400 confirmers. With 1/4 bad stake as the design point (1,030 tickets): 1,000 confirmers = 1
group, 10,000 = 9, 100,000 = 97. Rust node: × 5 to 20 per confirmer (6d03 proposal E).

**Recipient cost:** a 400-ticket certificate carries about 220 signatures: 0.36 s on the phone A, 42 ms on the laptop,
about 100 kB (votes 0.47 kB each). Aggregated signatures (BLS, as Ethereum) would make it one check and about 0.2 kB.

**D — seed:** see point 4. **E — year:** see A.

## Models (sources found 15.12.2026; secondary sources where noted)

| System | How | Fit for BYTE |
|---|---|---|
| **Algorand** (Gilad et al. 2017, [paper](https://people.csail.mit.edu/nickolai/papers/gilad-algorand.pdf)) | private sortition by VRF, weighted by stake; step committee 2,000, threshold 0.685, **80 % honest** → safety 1 − 5·10⁻⁹ (as reported by [Dandelion](https://arxiv.org/pdf/2104.15063), [LaKSA](https://arxiv.org/pdf/2006.01427)) | Weighting by stake and the VRF seed: yes. Private (secret) membership: no — the payer would have to ask everybody again, which is exactly today's flood. Same lesson: committees need a margin below 1/3 (Algorand assumes 20 %). |
| **Ethereum** ([eth2book committees](https://eth2book.info/latest/part2/building_blocks/committees/), [preset](https://eth2book.info/altair/part3/config/preset/)) | public shuffle per epoch, committees of 128, RANDAO seed; attacker 1/3 reaching 2/3 of 128: 5.6e-15 (our formula); RANDAO grinding is a known weakness ([note](https://notes.ethereum.org/@fradamt/meb-increase-security)) | Public per-epoch groups: yes (the payer knows whom to ask). Ethereum's committees only attest (the chain orders); BYTE groups decide double spends themselves, so the attacker needs only > 1/3 of a group, not 2/3 → larger groups. Fixed 32-ETH validators: no (stake weight by tickets instead). |
| **Polkadot** ([disputes](https://paritytech.github.io/polkadot/book/protocol-disputes.html), [approval voting](https://paritytech.github.io/polkadot/book/node/approval/approval-voting.html), ELVES [ePrint 2024/961](https://eprint.iacr.org/2024/961.pdf)) | small backing group, then about 30 randomly assigned approval checkers, escalation to all validators on a dispute; «30 approvals → ~4·10⁻¹⁵» (draft page, [validator disabling](https://paritytech-stg.github.io/polkadot-sdk/book/protocol-validator-disabling.html)) | Escalation finds a bad result **afterwards** and punishes; decision of 14.12.: «it must not happen in the first place» → not enough alone. Possible later as an extra check. |
| **NEAR** Nightshade 2.0 ([NEAR blog](https://medium.com/nearprotocol/nightshade-2-0-e870c7a85c03), [ethresear.ch](https://ethresear.ch/t/stateless-validation-in-a-sharded-blockchain/18763)) | per shard, chunk validators sampled randomly per block from a randomness beacon, > 2/3 of the shard's sampled stake endorses | Closest to this proposal (account → shard, sampled validators, > 2/3). Details from secondary sources, not checked in the NEP text. |

## Honest limits

- Tolerated bad stake drops from 1/3 to about 1/5 (or larger groups for 1/4).
- No gain below about 800 equal confirmers; today's stake (PC 99.8 %) gives one group.
- A real VRF is not built (stand-in); handover and credit bookkeeping are described and unit-checked (`handover_ok`) but
 not built into `balance.py`/`node.py`; no network test; recipient cost needs aggregated signatures on phones.
- A group's members are known 10 minutes ahead (public draw): a targeted outage only delays (payment stays offline),
 bribery is answered by slashing (double vote = proof).
